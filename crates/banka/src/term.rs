#[cfg(unix)]
#[path = "term/unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "term/windows.rs"]
mod imp;

pub use imp::*;

pub const RESET: &[u8] =
    b"\x1b[?1049l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1006l\x1b[?2004l\x1b[<u\x1b[?25h\x1b[0m\r\n";
