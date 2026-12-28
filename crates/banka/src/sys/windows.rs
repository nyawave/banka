use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read};
use std::mem::ManuallyDrop;
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Child, Command};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use banka_os::socket::{AsyncStream, Listener, Stream};
use banka_os::wide;
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, GetHandleInformation, HANDLE_FLAG_INHERIT, SetHandleInformation, TRUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, GetDiskFreeSpaceExW,
};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetStdHandle,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, GetCurrentProcess, OpenProcess,
    PROCESS_TERMINATE, TerminateProcess,
};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
use windows_sys::core::{BOOL, w};

use super::Event;

const SIGHUP: u8 = 1;
const SIGQUIT: u8 = 3;
const STREAMS: [u32; 3] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];

pub fn init() {
    // Processes get copies of all handles marked as inheritable, not only of those that they are
    // to use. With our standard output, a sandbox would keep `banka start | more` from ending.
    for h in STREAMS {
        // SAFETY: plain calls on handles of ours.
        unsafe {
            let (h, mut flags) = (GetStdHandle(h), 0);
            if GetHandleInformation(h, &mut flags) != 0 && flags & HANDLE_FLAG_INHERIT != 0 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
    crate::term::prepare();
}

pub fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
    // Not without any console: then, each program that it starts would open a window.
    let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    // Editors and services end everything they have started together with themselves, if they may.
    match cmd.creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB).spawn() {
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => cmd.creation_flags(flags).spawn(),
        r => r,
    }
}

pub fn kill(pid: u32) -> io::Result<()> {
    // SAFETY: plain calls; the handle is new and ours.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let h = OwnedHandle::from_raw_handle(h);
        if TerminateProcess(h.as_raw_handle(), 1) == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// An ordinary exit lets libraries clean up, which can wait forever for threads that are gone or
/// sleep in the hypervisor.
pub fn end(code: i32) -> ! {
    // SAFETY: plain call for this very process.
    unsafe { TerminateProcess(GetCurrentProcess(), code as u32) };
    std::process::exit(code)
}

pub fn die_of(signal: u8) -> ! {
    std::process::exit(128 + i32::from(signal))
}

pub fn end_output() {
    let Ok(null) = File::options().write(true).open("NUL") else { return };
    // SAFETY: the new handle stays open. Nobody uses the old one, which is ours, any more: the
    // standard library asks for the current one each time.
    unsafe {
        let old = GetStdHandle(STD_OUTPUT_HANDLE);
        let is_ours = !old.is_null() && old != GetStdHandle(STD_ERROR_HANDLE);
        if SetStdHandle(STD_OUTPUT_HANDLE, null.into_raw_handle()) != 0 && is_ours {
            drop(OwnedHandle::from_raw_handle(old));
        }
    }
}

pub fn log_file() -> Option<ManuallyDrop<File>> {
    let err = io::stderr();
    let h = err.as_raw_handle();
    if h.is_null() || err.is_terminal() {
        return None;
    }
    // SAFETY: borrows our own standard error, which stays open.
    let file = ManuallyDrop::new(unsafe { File::from_raw_handle(h) });
    file.metadata().is_ok_and(|m| m.is_file()).then_some(file)
}

static EVENTS: Mutex<Option<Sender<Option<Event>>>> = Mutex::new(None);

unsafe extern "system" fn on_control(kind: u32) -> BOOL {
    let signal = match kind {
        CTRL_C_EVENT => super::SIGINT,
        CTRL_BREAK_EVENT => SIGQUIT,
        _ => SIGHUP,
    };
    if let Some(to) = &*EVENTS.lock().unwrap_or_else(PoisonError::into_inner) {
        let _ = to.send(Some(Event::Signal(signal)));
    }
    if kind == CTRL_CLOSE_EVENT {
        thread::sleep(Duration::from_secs(4));
    }
    TRUE
}

pub struct Signals(Option<JoinHandle<()>>);

impl Signals {
    pub fn handle(mut f: impl FnMut(Event) + Send + 'static) -> Result<Self> {
        let (to, from) = channel();
        let thread = thread::spawn(move || {
            let mut size = crate::term::size();
            loop {
                match from.recv_timeout(Duration::from_millis(200)) {
                    Ok(Some(e)) => f(e),
                    // Consoles report another size only to those who read keys as events, and not
                    // in all cases.
                    Err(RecvTimeoutError::Timeout) => {
                        let now = crate::term::size();
                        if now != size {
                            size = now;
                            f(Event::Resized);
                        }
                    }
                    Ok(None) | Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        *EVENTS.lock().unwrap_or_else(PoisonError::into_inner) = Some(to);
        // SAFETY: a function of the right type.
        if unsafe { SetConsoleCtrlHandler(Some(on_control), 1) } == 0 {
            return Err(io::Error::last_os_error()).context("console");
        }
        Ok(Self(Some(thread)))
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        // SAFETY: added before.
        unsafe { SetConsoleCtrlHandler(Some(on_control), 0) };
        if let Some(to) = EVENTS.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = to.send(None);
        }
        let _ = self.0.take().map(JoinHandle::join);
    }
}

pub fn told_to_end() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
    let (mut close, mut logoff, mut shutdown) = (ctrl_close()?, ctrl_logoff()?, ctrl_shutdown()?);
    Ok(async move {
        tokio::select! {
            _ = close.recv() => {}
            _ = logoff.recv() => {}
            _ = shutdown.recv() => {}
        }
    })
}

pub struct AsyncListener(mpsc::Receiver<io::Result<Stream>>);

impl AsyncListener {
    pub fn new(l: Listener) -> io::Result<Self> {
        let (to, from) = mpsc::channel(1);
        thread::Builder::new().name("accept".into()).spawn(
            move || {
                while to.blocking_send(l.accept()).is_ok() {}
            },
        )?;
        Ok(Self(from))
    }

    pub async fn accept(&mut self) -> io::Result<AsyncStream> {
        let s = self.0.recv().await.ok_or(io::ErrorKind::NotConnected)??;
        s.set_nonblocking(true)?;
        AsyncStream::from_std(s)
    }
}

pub fn directories() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let get = |var: &str| {
        let dir = env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute());
        dir.with_context(|| format!("%{var}% is not set"))
    };
    Ok((get("USERPROFILE")?, get("LOCALAPPDATA")?.join("banka"), get("APPDATA")?.join("banka")))
}

pub fn guest_path(host: &Path) -> Option<String> {
    let mut parts = host.components();
    let Some(Component::Prefix(p)) = parts.next() else { return None };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = p.kind() else { return None };
    let mut out = format!("/{}", drive.to_ascii_lowercase() as char);
    for c in parts {
        if let Component::Normal(c) = c {
            out.push('/');
            out.push_str(c.to_str()?);
        }
    }
    Some(out)
}

pub fn git_path(s: &str) -> PathBuf {
    match s.as_bytes() {
        [b'/', drive, b'/', ..] if drive.is_ascii_alphabetic() => {
            format!("{}:{}", *drive as char, &s[2..]).into()
        }
        _ => s.into(),
    }
}

pub fn split_drive(s: &str) -> (&str, &str) {
    match s.as_bytes() {
        [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => s.split_at(2),
        _ => ("", s),
    }
}

fn host_name(name: &str) -> String {
    let end = name.trim_end_matches(['.', ' ']).len();
    let replace = |(i, c): (usize, char)| match c {
        '\x01'..='\x1f' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\\' => forbidden(c),
        '.' | ' ' if i >= end => forbidden(c),
        c => c,
    };
    name.char_indices().map(replace).collect()
}

fn forbidden(c: char) -> char {
    char::from_u32(0xf000 + u32::from(c)).unwrap_or('_')
}

pub fn unpack<R: Read>(archive: &mut tar::Archive<R>, dir: &Path) -> io::Result<Vec<String>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "the archive is damaged");
    // Names of devices, such as `aux`, are ordinary ones in this form.
    let dir = fs::canonicalize(dir)?;
    // Links could lead out of the directory, even to other computers, so nothing may be written or
    // looked for through one. Therefore only what we have created ourselves is a directory.
    let mut dirs = HashSet::from([dir.clone()]);
    let mut links = Vec::new();
    let mut times = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let mut path = dir.clone();
        for part in name.split('/').filter(|p| !matches!(*p, "" | ".")) {
            if part == ".." {
                return Err(invalid());
            }
            path.push(host_name(part));
        }
        let taken = |e: io::Error| match e.kind() {
            io::ErrorKind::AlreadyExists => io::Error::new(
                e.kind(),
                format!(
                    "{name}: there is something else with this name; Windows ignores the case of letters"
                ),
            ),
            _ => e,
        };
        let kind = entry.header().entry_type();
        if dirs.contains(&path) && kind.is_dir() {
            continue;
        }
        if !path.parent().is_some_and(|p| dirs.contains(p)) {
            return Err(invalid());
        }
        if kind.is_dir() {
            fs::create_dir(&path).map_err(taken)?;
            dirs.insert(path.clone());
        } else if kind.is_file() {
            let mut file = File::options().write(true).create_new(true).open(&path).map_err(taken)?;
            io::copy(&mut entry, &mut file)?;
        } else if kind.is_symlink() {
            let target = entry.link_name_bytes().ok_or_else(invalid)?;
            let target = String::from_utf8_lossy(&target).replace('/', "\\");
            if symlink_file(target, &path).is_err() {
                links.push(name);
            }
            continue;
        } else {
            return Err(invalid());
        }
        times.push((path, entry.header().mtime()?));
    }
    for (path, time) in times {
        if let Some(time) = UNIX_EPOCH.checked_add(Duration::from_secs(time)) {
            let _ = set_modified(&path, time);
        }
    }
    Ok(links)
}

fn set_modified(path: &Path, time: SystemTime) -> io::Result<()> {
    banka_os::open_dir(path)?.set_modified(time)
}

pub fn open_untrusted(path: &Path) -> io::Result<File> {
    // Without the flag, files that a cloud service has not downloaded yet could not be read. So
    // look at first, and check afterwards that nobody has replaced the file in between.
    let look = File::options().access_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    if look.metadata()?.is_symlink() {
        return Err(io::Error::other("symbolic links are not supported here"));
    }
    if !look.metadata()?.is_file() {
        return Ok(look);
    }
    let file = File::open(path)?;
    if banka_os::identity(&file)? != banka_os::identity(&look)? {
        return Err(io::Error::other("the file has just been replaced"));
    }
    Ok(file)
}

/// Opens a directory unless the path is a link. As long as the file is open, nobody can move or
/// replace this directory or one above it.
pub fn hold(dir: &Path) -> io::Result<Option<(File, PathBuf)>> {
    let mut options = File::options();
    options.access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let file = banka_os::patiently(|| options.open(dir))?;
    let meta = file.metadata()?;
    if meta.is_symlink() {
        return Ok(None);
    }
    if !meta.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    // In this form names of devices, such as `aux`, are ordinary ones.
    Ok(Some((file, fs::canonicalize(dir)?)))
}

pub fn copy_link(from: &Path, to: &Path) -> io::Result<()> {
    symlink_file(fs::read_link(from)?, to)
}

pub fn move_dir(from: &Path, to: &Path) -> io::Result<()> {
    banka_os::patiently(|| fs::rename(from, to))
}

pub fn make_writable(_: &Path) -> io::Result<()> {
    Ok(())
}

pub fn host_memory() -> u64 {
    let mut m = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    // SAFETY: valid structure that knows its size.
    unsafe { GlobalMemoryStatusEx(&mut m) };
    m.ullTotalPhys
}

pub fn free_space(dir: &Path) -> Option<u64> {
    let mut free = 0;
    // SAFETY: a string that ends with a zero, and a valid out pointer.
    let ok = unsafe {
        GetDiskFreeSpaceExW(wide(dir).as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut())
    };
    (ok != 0).then_some(free)
}

pub fn time_zone() -> Option<String> {
    type Get = unsafe extern "C" fn(*mut u16, i32, *mut i32) -> i32;
    // SAFETY: a library of the system, and the type of the function as documented.
    let get: Get = unsafe {
        let load = |name| LoadLibraryExW(name, std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        let icu = [w!("icu.dll"), w!("icuin.dll")].into_iter().map(load).find(|l| !l.is_null())?;
        let f = GetProcAddress(icu, windows_sys::s!("ucal_getDefaultTimeZone"))?;
        std::mem::transmute::<unsafe extern "system" fn() -> isize, Get>(f)
    };
    let (mut name, mut error) = ([0; 128], 0);
    // SAFETY: a buffer as long as we say, and a valid pointer.
    let len = unsafe { get(name.as_mut_ptr(), name.len() as i32, &mut error) };
    let name = String::from_utf16(name.get(..usize::try_from(len).ok()?)?).ok()?;
    (error <= 0 && !name.is_empty()).then_some(name)
}

pub fn running_ns() -> u64 {
    let mut t = 0;
    // SAFETY: valid pointer.
    unsafe { QueryUnbiasedInterruptTime(&mut t) };
    t * 100
}

#[cfg(test)]
pub fn link_dir(target: &Path, link: &Path) {
    let o = Command::new("cmd").args(["/c", "mklink", "/J"]).args([link, target]).output().unwrap();
    assert!(o.status.success(), "{o:?}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_paths() {
        assert_eq!(guest_path(Path::new(r"C:\Users\me\x")).unwrap(), "/c/Users/me/x");
        assert_eq!(guest_path(Path::new(r"\\?\d:\x y")).unwrap(), "/d/x y");
        assert_eq!(guest_path(Path::new(r"\\server\share\x")), None);
        assert_eq!(guest_path(Path::new(r"dir\x")), None);
        assert_eq!(split_drive(r"C:\x:/y"), ("C:", r"\x:/y"));
        assert_eq!(split_drive("box:x"), ("", "box:x"));
        assert_eq!(git_path("/d/x"), Path::new(r"d:\x"));
        assert_eq!(git_path(".hooks"), Path::new(".hooks"));
    }

    #[test]
    fn archives_of_the_guest() {
        let dir = env::temp_dir().join(format!("banka-unpack-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let unpack_all = |entries: &[(&str, tar::EntryType)]| {
            let mut b = tar::Builder::new(Vec::new());
            for (name, kind) in entries {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(*kind);
                h.set_mtime(1 << 30);
                h.set_size(if kind.is_file() { 1 } else { 0 });
                h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
                if kind.is_symlink() {
                    h.set_link_name("..").unwrap();
                }
                h.set_cksum();
                b.append(&h, &b"x"[..if kind.is_file() { 1 } else { 0 }]).unwrap();
            }
            unpack(&mut tar::Archive::new(&b.into_inner().unwrap()[..]), &dir)
        };
        use tar::EntryType::{Directory, Regular, Symlink};
        let links =
            unpack_all(&[("x", Directory), ("x/a:b.", Regular), ("x/aux", Regular), ("x/l", Symlink)])
                .unwrap();
        assert!(links.is_empty() || links == ["x/l"]);
        let file = dir.join("x/a\u{f03a}b\u{f02e}");
        assert_eq!(fs::read(&file).unwrap(), b"x");
        assert_eq!(
            fs::metadata(&file).unwrap().modified().unwrap(),
            UNIX_EPOCH + Duration::from_secs(1 << 30)
        );
        assert!(unpack_all(&[("n", Directory), ("n/l", Symlink), ("n/l", Directory)]).is_err());
        assert!(
            unpack_all(&[("m", Directory), ("m", Directory), ("m/f", Regular), ("m/F", Regular)]).is_err()
        );
        for bad in ["../x", "x/../../y", "missing/y"] {
            assert!(unpack_all(&[(bad, Regular)]).is_err(), "{bad}");
        }
        if links.is_empty() {
            assert!(unpack_all(&[("x/l/y", Regular)]).is_err());
        }
        fs::remove_dir_all(fs::canonicalize(&dir).unwrap()).unwrap();
    }
}
