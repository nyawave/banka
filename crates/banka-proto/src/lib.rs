use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

mod archive;
pub use archive::{Packed, causes, pack, read_report, write_report};

pub const CONTROL_PORT: u32 = 1024;
pub const CONFIG_PATH: &str = "/config.json";
pub const FS_TAG: &str = "banka";
pub const LAYER_DIR: &str = "upper";
pub const MAX_MESSAGE: usize = 16 << 20;
pub const MAX_FRAME: usize = 64 << 10;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuestConfig {
    pub hostname: String,
    pub root: Root,
    pub net: Option<Net>,
    pub mounts: Vec<Mount>,
    pub private_dirs: Vec<String>,
    pub chat_dirs: Vec<String>,
    pub replaced: Vec<(String, String)>,
    pub user: User,
    pub env: Vec<(String, String)>,
    pub files: Vec<FileSpec>,
    pub services: Vec<Service>,
    pub time_ns: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Root {
    pub base: String,
    pub layers: Vec<String>,
    pub data: String,
    pub chats: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Net {
    pub address: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
    pub hosts: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mount {
    pub share: String,
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

impl Default for User {
    fn default() -> Self {
        Self { name: "agent".into(), uid: 1000, gid: 1000 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSpec {
    pub path: String,
    pub content: String,
    pub mode: u32,
    pub user: bool,
    pub action: FileAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    Replace,
    Create,
    Append,
    MergeJson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub argv: Vec<String>,
}

/// First message on every connection to [`CONTROL_PORT`], answered with a [`Response`].
///
/// After that come [`Frame`]s until [`Frame::EXIT`] for `Exec`, raw bytes for `Connect`, a tar
/// stream and a [`Packed`] for `Pack`, and a [`Stat`], [`Status`] or [`Stopped`] for the requests of
/// that kind. `Unpack` is followed by a tar stream to the guest, and answered with a second
/// [`Response`], possibly before the stream ends.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Exec(Exec),
    Connect { port: u16 },
    Write { files: Vec<FileSpec> },
    Pack { path: String, name: String },
    Unpack { dir: String },
    Stat { path: String },
    Status,
    SetTime { ns: u64 },
    DropCaches,
    Shutdown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stat {
    pub exists: bool,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub detached: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stopped {
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Exec {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub user: Option<String>,
    pub tty: Option<Size>,
    pub detach: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Size {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub data: Vec<u8>,
}

impl Frame {
    pub const STDIN: u8 = 0;
    pub const STDOUT: u8 = 1;
    pub const STDERR: u8 = 2;
    /// rows: u16, cols: u16
    pub const RESIZE: u8 = 3;
    pub const SIGNAL: u8 = 4;
    /// exit code: i32. 128 + n if killed by signal n, 127 if there is no such program, 126 if it
    /// cannot be run.
    pub const EXIT: u8 = 5;
    /// number of bytes: u32. The process has taken so much of its input.
    pub const CONSUMED: u8 = 6;

    /// How much input the host may send before the process has [`Frame::CONSUMED`] it. More would
    /// have to be stored in the guest, or block the signals behind it.
    pub const STDIN_WINDOW: usize = 1 << 20;

    pub const HEADER: usize = 5;

    pub fn header(kind: u8, len: usize) -> [u8; Self::HEADER] {
        let l = (len as u32).to_le_bytes();
        [kind, l[0], l[1], l[2], l[3]]
    }

    pub fn parse_header(h: [u8; Self::HEADER]) -> io::Result<(u8, usize)> {
        let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized frame"));
        }
        Ok((h[0], len))
    }

    pub fn resize(size: Size) -> [u8; 4] {
        let (r, c) = (size.rows.to_le_bytes(), size.cols.to_le_bytes());
        [r[0], r[1], c[0], c[1]]
    }

    pub fn parse_resize(data: &[u8]) -> Option<Size> {
        let [a, b, c, d] = *data else { return None };
        Some(Size { rows: u16::from_le_bytes([a, b]), cols: u16::from_le_bytes([c, d]) })
    }
}

pub fn encode(message: &impl Serialize) -> io::Result<Vec<u8>> {
    let mut out = vec![0; 4];
    serde_json::to_writer(&mut out, message)?;
    let len = out.len() - 4;
    if len > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
    }
    out[..4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(out)
}

pub fn write_message(w: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    w.write_all(&encode(message)?)
}

pub fn read_message<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> io::Result<T> {
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
    }
    let mut buf = vec![0; len];
    r.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip() {
        let req = Request::Exec(Exec {
            argv: vec!["sh".into()],
            tty: Some(Size { rows: 24, cols: 80 }),
            ..Default::default()
        });
        let mut buf = Vec::new();
        write_message(&mut buf, &req).unwrap();
        let Request::Exec(e) = read_message(&mut &buf[..]).unwrap() else { panic!() };
        assert_eq!((e.argv.len(), e.tty), (1, Some(Size { rows: 24, cols: 80 })));
        assert!(read_message::<Request>(&mut &[255u8; 8][..]).is_err());
    }

    #[test]
    fn frame_headers() {
        let h = Frame::header(Frame::STDOUT, 300);
        assert_eq!(Frame::parse_header(h).unwrap(), (Frame::STDOUT, 300));
        assert!(Frame::parse_header([0, 0, 0, 0, 1]).is_err());
        let s = Size { rows: 1, cols: 513 };
        assert_eq!(Frame::parse_resize(&Frame::resize(s)), Some(s));
    }
}
