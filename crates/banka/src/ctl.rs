use std::io;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use banka_os::socket::{self, Stream};
use banka_proto::{Request, Response, read_message, write_message};
use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::sandbox::Port;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ctl", rename_all = "snake_case")]
pub enum Ctl {
    Guest { request: Request },
    Status,
    Reload,
    Stop,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Reply {
    pub error: Option<String>,
    pub status: Option<Status>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub pid: u32,
    pub started: u64,
    pub sessions: usize,
    pub ports: Vec<Port>,
    pub received: u64,
    pub sent: u64,
    pub logged_in: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Ready {
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

fn connect(paths: &Paths, name: &str) -> Result<Stream> {
    let path = paths.socket(name);
    socket::connect(&path).map_err(|e| {
        if socket::is_absent(&e) {
            return anyhow::anyhow!("{name} is not running");
        }
        anyhow::Error::from(e).context(format!("cannot connect to {}", path.display()))
    })
}

const TIMEOUT: Duration = Duration::from_secs(10);

pub fn is_listening(paths: &Paths, name: &str) -> bool {
    connect(paths, name).is_ok()
}

pub fn call(paths: &Paths, name: &str, request: &Ctl) -> Result<Reply> {
    let mut s = connect(paths, name)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    write_message(&mut s, request)?;
    let r: Reply = read_message(&mut s).map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => anyhow::anyhow!("{name} does not respond"),
        _ => anyhow::Error::from(e).context(format!("{name} has stopped")),
    })?;
    match r.error {
        Some(e) => bail!(e),
        None => Ok(r),
    }
}

pub fn guest(paths: &Paths, name: &str, request: Request) -> Result<Stream> {
    let mut s = connect(paths, name)?;
    write_message(&mut s, &Ctl::Guest { request })?;
    match read_message(&mut s).with_context(|| format!("{name} has stopped"))? {
        Response::Ok => Ok(s),
        Response::Error { message } => bail!(message),
    }
}
