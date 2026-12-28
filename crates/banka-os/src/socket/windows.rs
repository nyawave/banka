use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{
    AsRawSocket, FromRawHandle, FromRawSocket, IntoRawSocket, OwnedHandle, OwnedSocket,
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::ptr::{null, null_mut};
use std::sync::Once;
use std::time::Duration;

use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, INVALID_SOCKET, POLLRDNORM, SOCK_STREAM, SOCKADDR, SOCKADDR_UN, SOCKET,
    WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADATA, WSAEINVAL, WSAENETDOWN, WSAEWOULDBLOCK,
    WSAPOLLFD, WSAPoll, WSASocketW, WSAStartup, accept, bind, connect as connect_to, listen,
};
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::IO::CancelIoEx;

use crate::{random, wide};

pub type Stream = std::net::TcpStream;
#[cfg(feature = "tokio")]
pub type AsyncStream = tokio::net::TcpStream;

fn check(result: i32) -> io::Result<()> {
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn owned(s: SOCKET) -> io::Result<OwnedSocket> {
    if s == INVALID_SOCKET {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new socket that is ours.
    Ok(unsafe { OwnedSocket::from_raw_socket(s as _) })
}

fn socket() -> io::Result<OwnedSocket> {
    static START: Once = Once::new();
    START.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: valid pointer.
        unsafe { WSAStartup(0x202, &mut data) };
    });
    let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
    // SAFETY: no pointer but one that may be null.
    owned(unsafe { WSASocketW(AF_UNIX.into(), SOCK_STREAM, 0, null(), 0, flags) })
}

fn short(dir: &Path) -> Option<PathBuf> {
    let mut buf = vec![0; 1024];
    // SAFETY: a string that ends with a zero and a buffer as long as we say.
    let n = unsafe { GetShortPathNameW(wide(dir).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let name = OsString::from_wide(buf.get(..n).filter(|n| !n.is_empty())?);
    Some(PathBuf::from(name.to_str()?.trim_start_matches(r"\\?\")))
}

fn with_address(path: &Path, f: impl FnOnce(*const SOCKADDR, i32) -> i32) -> io::Result<()> {
    let mut address = SOCKADDR_UN { sun_family: AF_UNIX, ..Default::default() };
    let fits = |p: &Path| p.to_str().is_some_and(|p| p.len() < address.sun_path.len());
    let shorter = match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) if !fits(path) => short(dir).map(|d| d.join(name)),
        _ => None,
    };
    let path = shorter.as_deref().unwrap_or(path);
    let text = path.to_str().filter(|_| fits(path)).ok_or_else(|| {
        io::Error::new(ErrorKind::InvalidFilename, format!("{} is too long for a socket", path.display()))
    })?;
    for (to, from) in address.sun_path.iter_mut().zip(text.bytes()) {
        *to = from as _;
    }
    check(f((&raw const address).cast(), size_of_val(&address) as i32))
}

pub fn connect(path: &Path) -> io::Result<Stream> {
    let s = socket()?;
    // SAFETY: a socket and a valid address.
    with_address(path, |a, len| unsafe { connect_to(s.as_raw_socket() as SOCKET, a, len) })?;
    Ok(s.into())
}

pub fn is_absent(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
        || matches!(e.raw_os_error(), Some(WSAENETDOWN | WSAEINVAL))
}

pub fn hang_up(s: &Stream) {
    let _ = s.shutdown(Shutdown::Both);
    // SAFETY: a handle of ours. All threads wait themselves and have no pointers to lose.
    unsafe { CancelIoEx(s.as_raw_socket() as _, null()) };
}

pub fn is_readable(s: &Stream) -> bool {
    let mut p = WSAPOLLFD { fd: s.as_raw_socket() as SOCKET, events: POLLRDNORM, revents: 0 };
    // SAFETY: one valid structure.
    unsafe { WSAPoll(&mut p, 1, 0) > 0 }
}

pub fn pair() -> io::Result<(Stream, Stream)> {
    let name: String = random::<8>().iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("banka-{name}"));
    let listener = Listener::bind(&path)?;
    let run = || {
        let mut ours = connect(&path)?;
        // Somebody else could have been faster if the directory is not this user's own.
        let secret = random::<16>();
        ours.write_all(&secret)?;
        let mut theirs = listener.accept()?;
        let mut received = [0; 16];
        theirs.set_read_timeout(Some(Duration::from_secs(5)))?;
        theirs.read_exact(&mut received)?;
        theirs.set_read_timeout(None)?;
        if received != secret {
            return Err(io::Error::other("somebody else has connected"));
        }
        Ok((ours, theirs))
    };
    let result = run();
    let _ = fs::remove_file(&path);
    result
}

pub struct Listener(OwnedSocket);

impl Listener {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let s = socket()?;
        let raw = s.as_raw_socket() as SOCKET;
        // SAFETY: a socket and a valid address.
        with_address(path, |a, len| unsafe { bind(raw, a, len) })?;
        // SAFETY: a socket of ours.
        check(unsafe { listen(raw, 128) })?;
        Ok(Self(s))
    }

    pub fn accept(&self) -> io::Result<Stream> {
        // SAFETY: a socket of ours; the address is optional.
        owned(unsafe { accept(self.0.as_raw_socket() as SOCKET, null_mut(), null_mut()) }).map(Into::into)
    }
}

pub fn stdio(s: Stream) -> io::Result<Stdio> {
    // SAFETY: sockets of the system's own providers are handles, and this one is ours. `Stdio`
    // closes it like any other, and passes on a copy.
    Ok(Stdio::from(unsafe { OwnedHandle::from_raw_handle(s.into_raw_socket() as _) }))
}

pub fn from_stdin() -> io::Result<Stream> {
    drop(socket()?);
    // SAFETY: plain getter.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() {
        return Err(ErrorKind::NotConnected.into());
    }
    // SAFETY: passed to us for this purpose. Nobody else uses our standard input.
    let s = unsafe { Stream::from_raw_socket(handle as _) };
    match s.take_error() {
        Err(e) if e.raw_os_error() != Some(WSAEWOULDBLOCK) => {
            let _ = s.into_raw_socket();
            Err(e)
        }
        _ => Ok(s),
    }
}
