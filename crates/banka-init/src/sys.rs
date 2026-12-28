use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

pub struct Error(pub String);

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub trait Context<T> {
    fn context(self, what: impl fmt::Display) -> Result<T>;
}

impl<T, E: fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context(self, what: impl fmt::Display) -> Result<T> {
        self.map_err(|e| Error(format!("{what}: {e}")))
    }
}

static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
const MAX_WARNINGS: usize = 100;

pub fn warn(text: impl fmt::Display) {
    let text = text.to_string();
    eprintln!("banka-init: warning: {text}");
    let mut w = WARNINGS.lock().unwrap_or_else(PoisonError::into_inner);
    if w.len() < MAX_WARNINGS && !w.contains(&text) {
        w.push(text);
    }
}

pub fn warnings() -> Vec<String> {
    WARNINGS.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

pub fn fatal(text: impl fmt::Display) {
    eprintln!("banka-init: {}", text.to_string().replace('\n', " "));
    // SAFETY: plain syscall. Waits until the serial port has sent everything.
    unsafe { libc::tcdrain(2) };
}

pub fn check(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 { Err(io::Error::last_os_error()) } else { Ok(ret) }
}

pub fn cstr(s: impl AsRef<[u8]>) -> io::Result<CString> {
    CString::new(s.as_ref()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

pub fn mount(source: &str, target: &str, kind: &str, flags: libc::c_ulong, data: &str) -> Result<()> {
    let run = || {
        let (s, t, k, d) = (cstr(source)?, cstr(target)?, cstr(kind)?, cstr(data)?);
        // SAFETY: valid C strings.
        check(unsafe { libc::mount(s.as_ptr(), t.as_ptr(), k.as_ptr(), flags, d.as_ptr().cast()) })
    };
    run().map(drop).context(format_args!("mount {source} on {target}"))
}

pub fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid))
}

pub fn sync() {
    // SAFETY: no arguments.
    unsafe { libc::sync() };
}

pub fn reboot() -> ! {
    loop {
        // SAFETY: we are init and all data has been synced.
        unsafe {
            libc::reboot(libc::RB_AUTOBOOT);
            libc::pause();
        }
    }
}

pub fn set_time(ns: u64) -> io::Result<()> {
    let ts = libc::timespec { tv_sec: (ns / 1_000_000_000) as i64, tv_nsec: (ns % 1_000_000_000) as i64 };
    // SAFETY: valid timespec.
    check(unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) }).map(drop)
}

pub fn socket(family: i32, kind: i32) -> io::Result<OwnedFd> {
    // SAFETY: the descriptor is new and ours.
    unsafe {
        let fd = check(libc::socket(family, kind | libc::SOCK_CLOEXEC, 0))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

pub fn vsock_listen(port: u32) -> io::Result<OwnedFd> {
    let fd = socket(libc::AF_VSOCK, libc::SOCK_STREAM)?;
    // SAFETY: all-zero is a valid sockaddr_vm.
    let mut a: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    a.svm_family = libc::AF_VSOCK as u16;
    a.svm_port = port;
    a.svm_cid = libc::VMADDR_CID_ANY;
    // SAFETY: valid address of the given size.
    unsafe {
        let len = size_of_val(&a) as u32;
        check(libc::bind(fd.as_raw_fd(), (&raw const a).cast(), len))?;
        check(libc::listen(fd.as_raw_fd(), 128))?;
    }
    Ok(fd)
}

pub fn accept(fd: &OwnedFd) -> io::Result<OwnedFd> {
    loop {
        let (addr, len) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: the peer address is not requested; the descriptor is new and ours.
        let r = check(unsafe { libc::accept4(fd.as_raw_fd(), addr, len, libc::SOCK_CLOEXEC) });
        match r {
            // SAFETY: as above.
            Ok(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

pub fn shutdown_write(fd: &impl AsRawFd) {
    // SAFETY: plain syscall.
    unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR) };
}

pub fn poll_in(fd: &impl AsRawFd, timeout_ms: i32) -> bool {
    poll(fd, libc::POLLIN, timeout_ms)
}

pub fn poll_out(fd: &impl AsRawFd, timeout_ms: i32) -> bool {
    poll(fd, libc::POLLOUT, timeout_ms)
}

fn poll(fd: &impl AsRawFd, events: i16, timeout_ms: i32) -> bool {
    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut p, 1, timeout_ms) > 0 }
}

pub fn set_nonblocking(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: plain syscalls.
    unsafe {
        let flags = check(libc::fcntl(fd.as_raw_fd(), libc::F_GETFL))?;
        check(libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)).map(drop)
    }
}

pub fn freeze(path: &str) -> io::Result<()> {
    const FIFREEZE: libc::c_ulong = 0xc004_5877; // _IOWR('X', 119, int)
    let dir = std::fs::File::open(path)?;
    // SAFETY: the argument is not used.
    check(unsafe { libc::ioctl(dir.as_raw_fd(), FIFREEZE as _, 0) }).map(drop)
}
