use std::fs::File;
use std::io::{self, ErrorKind};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Stdio;

pub type Stream = std::os::unix::net::UnixStream;
#[cfg(feature = "tokio")]
pub type AsyncStream = tokio::net::UnixStream;

/// Addresses of sockets are limited to 107 bytes, paths are not.
fn with_short_path<T>(path: &Path, f: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return f(path) };
    if path.as_os_str().len() < 108 {
        return f(path);
    }
    let dir = File::open(dir)?;
    f(&Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string()).join(name))
}

pub fn connect(path: &Path) -> io::Result<Stream> {
    with_short_path(path, |p| Stream::connect(p))
}

pub fn is_absent(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
}

pub fn hang_up(s: &Stream) {
    let _ = s.shutdown(Shutdown::Both);
}

pub fn is_readable(s: &Stream) -> bool {
    let mut p = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut p, 1, 0) > 0 }
}

pub fn pair() -> io::Result<(Stream, Stream)> {
    Stream::pair()
}

pub struct Listener(UnixListener);

impl Listener {
    pub fn bind(path: &Path) -> io::Result<Self> {
        with_short_path(path, |p| UnixListener::bind(p)).map(Self)
    }

    pub fn accept(&self) -> io::Result<Stream> {
        self.0.accept().map(|(s, _)| s)
    }

    pub fn into_std(self) -> UnixListener {
        self.0
    }
}

pub fn stdio(s: Stream) -> io::Result<Stdio> {
    Ok(Stdio::from(OwnedFd::from(s)))
}

pub fn from_stdin() -> io::Result<Stream> {
    Ok(io::stdin().as_fd().try_clone_to_owned()?.into())
}
