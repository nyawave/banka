use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;

use banka_proto::Size;

pub fn is_available() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn size_of(fd: i32) -> Option<Size> {
    // SAFETY: valid winsize; the call fails cleanly if this is no terminal.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        (libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0)
            .then_some(Size { rows: ws.ws_row, cols: ws.ws_col })
    }
}

pub fn size() -> Option<Size> {
    size_of(1)
}

pub fn width() -> usize {
    size_of(2).map_or(80, |s| s.cols.into())
}

pub const DEFAULTS: &[(&str, &str)] = &[];

pub struct RawMode(libc::termios);

impl RawMode {
    pub fn new() -> io::Result<Self> {
        // SAFETY: the function gets a valid struct.
        Self::change(|t| unsafe { libc::cfmakeraw(t) })
    }

    pub fn hidden() -> io::Result<Self> {
        Self::change(|t| t.c_lflag &= !libc::ECHO)
    }

    fn change(f: impl FnOnce(&mut libc::termios)) -> io::Result<Self> {
        // SAFETY: valid termios structs.
        unsafe {
            let mut old: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut old) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = old;
            f(&mut raw);
            if libc::tcsetattr(0, libc::TCSADRAIN, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(old))
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: valid termios struct.
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &self.0) };
    }
}

pub struct Utf8;

impl Utf8 {
    pub fn new() -> Self {
        Self
    }
}

fn stream(fd: i32) -> ManuallyDrop<File> {
    // SAFETY: never closed, see above.
    ManuallyDrop::new(unsafe { File::from_raw_fd(fd) })
}

pub fn write(error: bool, data: &[u8]) -> io::Result<()> {
    stream(if error { 2 } else { 1 }).write_all(data)
}

pub struct Input {
    stop: UnixStream,
}

pub struct Stop(UnixStream);

pub fn input() -> io::Result<(Input, Stop)> {
    let (a, b) = UnixStream::pair()?;
    Ok((Input { stop: a }, Stop(b)))
}

impl Input {
    pub fn read(&mut self, buf: &mut [u8]) -> Option<io::Result<usize>> {
        loop {
            let mut fds =
                [0, self.stop.as_raw_fd()].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            // SAFETY: valid array.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
                continue;
            }
            if fds[1].revents != 0 {
                return None;
            }
            match stream(0).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return Some(r),
            }
        }
    }
}

impl Stop {
    pub fn join(self, thread: JoinHandle<()>) {
        drop(self.0);
        let _ = thread.join();
    }
}
