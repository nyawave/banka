use std::env;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use banka_os::socket::{AsyncStream, Listener};

use super::Event;

pub fn init() {}

pub fn spawn_detached(cmd: &mut Command) -> io::Result<std::process::Child> {
    // SAFETY: async-signal-safe.
    unsafe { cmd.pre_exec(|| if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }) };
    cmd.spawn()
}

pub fn kill(pid: u32) -> io::Result<()> {
    // SAFETY: plain syscall.
    if unsafe { libc::kill(pid as i32, libc::SIGKILL) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn end(code: i32) -> ! {
    std::process::exit(code)
}

pub fn die_of(signal: u8) -> ! {
    // SAFETY: plain syscall.
    unsafe { libc::raise(signal.into()) };
    std::process::exit(128 + i32::from(signal))
}

pub fn end_output() {
    // SAFETY: valid path; replaces our end of the pipe by one that swallows everything.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        libc::dup2(null, 1);
    }
}

pub fn log_file() -> Option<ManuallyDrop<File>> {
    // SAFETY: borrows our own standard error, which stays open.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDERR_FILENO) });
    file.metadata().is_ok_and(|m| m.is_file()).then_some(file)
}

/// Never closed, as the handler could be running at any time.
static SIGNALS: OnceLock<(UnixStream, UnixStream)> = OnceLock::new();

extern "C" fn on_signal(sig: libc::c_int) {
    if let Some((_, to)) = SIGNALS.get() {
        let sig = sig as u8;
        // SAFETY: async-signal-safe calls with valid pointers.
        unsafe {
            let errno = *libc::__errno_location();
            libc::write(to.as_raw_fd(), (&raw const sig).cast(), 1);
            *libc::__errno_location() = errno;
        }
    }
}

pub struct Signals {
    old: Vec<(i32, libc::sigaction)>,
    thread: Option<JoinHandle<()>>,
}

impl Signals {
    pub fn handle(mut f: impl FnMut(Event) + Send + 'static) -> Result<Self> {
        if SIGNALS.get().is_none() {
            let (from, to) = UnixStream::pair()?;
            to.set_nonblocking(true)?;
            let _ = SIGNALS.set((from, to));
        }
        let mut from = &SIGNALS.get().context("signals")?.0;
        let thread = thread::spawn(move || {
            let mut sig = [0];
            while from.read_exact(&mut sig).is_ok() && sig[0] != 0 {
                let resized = i32::from(sig[0]) == libc::SIGWINCH;
                f(if resized { Event::Resized } else { Event::Signal(sig[0]) });
            }
        });
        let mut old = Vec::new();
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT, libc::SIGWINCH] {
            // SAFETY: valid structs and a handler that is async-signal-safe.
            unsafe {
                let mut before: libc::sigaction = std::mem::zeroed();
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = on_signal as *const () as usize;
                new.sa_flags = libc::SA_RESTART;
                libc::sigaction(sig, std::ptr::null(), &mut before);
                if before.sa_sigaction != libc::SIG_IGN {
                    libc::sigaction(sig, &new, std::ptr::null_mut());
                    old.push((sig, before));
                }
            }
        }
        Ok(Self { old, thread: Some(thread) })
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for (sig, action) in &self.old {
            // SAFETY: valid struct.
            unsafe { libc::sigaction(*sig, action, std::ptr::null_mut()) };
        }
        if let Some((_, to)) = SIGNALS.get()
            && (&*to).write_all(&[0]).is_ok()
        {
            let _ = self.thread.take().map(JoinHandle::join);
        }
    }
}

pub fn told_to_end() -> io::Result<impl Future<Output = ()>> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move { _ = term.recv().await })
}

pub struct AsyncListener(tokio::net::UnixListener);

impl AsyncListener {
    pub fn new(l: Listener) -> io::Result<Self> {
        let l = l.into_std();
        l.set_nonblocking(true)?;
        Ok(Self(tokio::net::UnixListener::from_std(l)?))
    }

    pub async fn accept(&mut self) -> io::Result<AsyncStream> {
        Ok(self.0.accept().await?.0)
    }
}

pub fn directories() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let home = env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute());
    let home = home.context("$HOME is not set")?;
    // Not in $XDG_RUNTIME_DIR: that disappears at logout, and sandboxes may live on.
    let xdg = |var: &str, default: &str| {
        let dir = env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute());
        dir.unwrap_or_else(|| home.join(default)).join("banka")
    };
    let (data, config) = (xdg("XDG_DATA_HOME", ".local/share"), xdg("XDG_CONFIG_HOME", ".config"));
    Ok((home, data, config))
}

pub fn guest_path(host: &Path) -> Option<String> {
    host.to_str().map(str::to_owned)
}

pub fn git_path(s: &str) -> PathBuf {
    s.into()
}

pub fn split_drive(s: &str) -> (&str, &str) {
    ("", s)
}

pub fn unpack<R: Read>(archive: &mut tar::Archive<R>, dir: &Path) -> io::Result<Vec<String>> {
    archive.set_preserve_permissions(false);
    archive.unpack(dir).map(|()| Vec::new())
}

pub fn open_untrusted(path: &Path) -> io::Result<File> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    File::options().read(true).custom_flags(flags).open(path).map_err(|e| {
        let link = e.raw_os_error() == Some(libc::ELOOP);
        if link { io::Error::other("symbolic links are not supported here") } else { e }
    })
}

/// Opens a directory unless the path is a link. As long as the file is open, the path that comes
/// with it leads to this directory, wherever somebody moves it.
pub fn hold(dir: &Path) -> io::Result<Option<(File, PathBuf)>> {
    if fs::symlink_metadata(dir)?.is_symlink() {
        return Ok(None);
    }
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let file = File::options().read(true).custom_flags(flags).open(dir)?;
    let path = format!("/proc/self/fd/{}", file.as_raw_fd()).into();
    Ok(Some((file, path)))
}

pub fn copy_link(from: &Path, to: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(fs::read_link(from)?, to)
}

/// The new place may belong to a sandbox, which could put a link there at any time.
pub fn move_dir(from: &Path, to: &Path) -> io::Result<()> {
    let (_file, held) = hold(from)?.ok_or(io::ErrorKind::NotADirectory)?;
    let before = fs::metadata(&held)?.permissions();
    make_writable(&held)?;
    let moved = fs::rename(from, to);
    fs::set_permissions(&held, before)?;
    moved
}

pub fn make_writable(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

pub fn host_memory() -> u64 {
    // SAFETY: plain libc calls.
    let (pages, size) = unsafe { (libc::sysconf(libc::_SC_PHYS_PAGES), libc::sysconf(libc::_SC_PAGESIZE)) };
    pages.max(0) as u64 * size.max(0) as u64
}

pub fn free_space(dir: &Path) -> Option<u64> {
    let path = CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: valid pointers.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut s) == 0).then_some(s.f_bavail * s.f_frsize)
    }
}

pub fn time_zone() -> Option<String> {
    let link = fs::canonicalize("/etc/localtime").ok()?;
    let name = link.to_str()?.split_once("/zoneinfo/")?.1;
    Some(name.trim_start_matches("posix/").to_owned())
}

/// Counts like the clock of a guest: not while the host sleeps.
pub fn running_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

#[cfg(test)]
pub fn link_dir(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}
