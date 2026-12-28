use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use banka_net::PolicyConfig;
use banka_os::{FileExt, patiently};
use serde::{Deserialize, Serialize};

use crate::creds::Provider;
use crate::paths::Paths;
use crate::util::{self, FileLock, hex, random, read_json, write_json};

pub const TRASH: &str = ".trash-";
pub const SPEC_FILE: &str = "sandbox.json";
pub const DATA_DISK: &str = "data.ext4";
pub const NETWORK_LOG: &str = "network.jsonl";
pub const SUPERVISOR_LOG: &str = "supervisor.log";
pub const CONSOLE_LOG: &str = "console.log";
pub const GUEST_ID: u32 = 1000;
pub const GUEST_USER: &str = "agent";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Image {
    pub reference: String,
    pub digest: String,
    pub rootfs: PathBuf,
    pub env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Share {
    pub path: PathBuf,
    pub target: String,
    pub read_only: bool,
    #[serde(default)]
    pub rules: ShareRules,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShareRules {
    pub defaults: bool,
    pub hide: Vec<String>,
    pub read_only: Vec<String>,
    pub only: Vec<String>,
    pub never: Vec<String>,
    pub project_files: bool,
    pub protect_git: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Port {
    pub address: IpAddr,
    pub host: u16,
    pub guest: u16,
}

impl FromStr for Port {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = |_| format!("bad port {s:?}, expected [[ADDRESS:]HOST:]GUEST");
        let mut parts = s.rsplitn(3, ':');
        let guest = parts.next().unwrap_or_default().parse::<u16>().map_err(bad)?;
        let host = parts.next().map_or(Ok(guest), str::parse).map_err(bad)?;
        let address = match parts.next() {
            Some(a) => a.trim_matches(['[', ']']).parse().map_err(|_| format!("bad address in {s:?}"))?,
            None => Ipv4Addr::LOCALHOST.into(),
        };
        if guest == 0 {
            return Err(format!("bad port {s:?}"));
        }
        Ok(Self { address, host, guest })
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}", std::net::SocketAddr::new(self.address, self.host), self.guest)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    pub name: String,
    pub created: u64,
    pub agent: String,
    pub placeholder: String,
    pub image: Image,
    pub layers: Vec<String>,
    pub disk: u64,
    pub cpus: u8,
    pub memory: u64,
    pub shares: Vec<Share>,
    pub private: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub network: PolicyConfig,
    pub ports: Vec<Port>,
    pub credentials: Vec<Provider>,
    pub secrets: Vec<String>,
    #[serde(default)]
    pub chats: Option<String>,
    pub safe: bool,
    pub docker: bool,
    pub idle_timeout: u64,
    #[serde(default)]
    pub fresh_login: bool,
    #[serde(default)]
    pub build: bool,
}

/// Names double as host names and file names. Internal ones start with a dot.
pub fn check_name(name: &str) -> Result<()> {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let edge = |c: char| c != '-';
    ensure!(
        (1..=63).contains(&name.len())
            && name.chars().all(ok)
            && name.starts_with(edge)
            && name.ends_with(edge),
        "bad name {name:?}: use up to 63 lower case letters, digits and dashes"
    );
    Ok(())
}

impl Spec {
    pub fn load(paths: &Paths, name: &str) -> Result<Self> {
        let dir = paths.sandbox(name);
        if !dir.join(SPEC_FILE).exists() {
            bail!("no sandbox named {name}; `banka ls` shows what there is");
        }
        read_json(&dir.join(SPEC_FILE))
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        write_json(&paths.sandbox(&self.name).join(SPEC_FILE), self)
    }

    pub fn workdir(&self) -> Option<&str> {
        let first = self.shares.first()?;
        if first.path.is_dir() { Some(&first.target) } else { None }
    }

    pub fn project(&self) -> Option<&Path> {
        self.shares.first().map(|s| s.path.as_path())
    }
}

pub fn list(paths: &Paths) -> Result<Vec<Spec>> {
    let mut out = Vec::new();
    for name in names(paths)? {
        if name.starts_with('.') {
            continue;
        }
        match Spec::load(paths, &name) {
            Ok(s) => out.push(s),
            Err(e) => crate::ui::warn(format!("{e:#}")),
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn names(paths: &Paths) -> Result<Vec<String>> {
    let dir = fs::read_dir(&paths.sandboxes).context("cannot list sandboxes")?;
    let dirs = dir.flatten().filter(|e| e.path().join(SPEC_FILE).exists());
    Ok(dirs.filter_map(|e| e.file_name().into_string().ok()).collect())
}

pub fn try_lock(paths: &Paths, name: &str) -> Result<Option<FileLock>> {
    let path = paths.sandbox(name).join("lock");
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let lock = FileLock::try_acquire(&path, true)?;
        if lock.is_some() || Instant::now() > deadline {
            return Ok(lock);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn supervisor(paths: &Paths, name: &str) -> Option<u32> {
    let pid = fs::read_to_string(paths.sandbox(name).join("lock")).ok()?.trim().parse().ok()?;
    (pid > 1 && is_running(paths, name)).then_some(pid)
}

pub fn needs_recovery(paths: &Paths, name: &str) -> Result<bool> {
    let f = fs::File::open(paths.sandbox(name).join(DATA_DISK)).context("data disk")?;
    let mut incompat = [0; 4];
    f.read_exact_at(&mut incompat, 1024 + 0x60)?;
    Ok(u32::from_le_bytes(incompat) & 4 != 0)
}

pub fn is_running(paths: &Paths, name: &str) -> bool {
    let lock = paths.sandbox(name).join("lock");
    lock.exists() && matches!(FileLock::try_acquire(&lock, false), Ok(None))
}

pub fn change_lock(paths: &Paths, name: &str) -> Result<FileLock> {
    let path = paths.sandboxes.join(format!("{name}.lock"));
    util::lock(&path, true, name)
}

/// Windows does not move a directory while a file in it is open, but it can delete most such files.
fn remove_in_place(dir: &Path) -> bool {
    if cfg!(unix) {
        return false;
    }
    match patiently(|| fs::remove_file(dir.join(DATA_DISK))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return false,
        _ => {}
    }
    let _ = patiently(|| fs::remove_dir_all(dir));
    !dir.join(SPEC_FILE).exists()
}

fn in_use(dir: &Path) -> String {
    let files: Vec<_> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    match &banka_os::users_of(&files)[..] {
        [] => String::new(),
        users => format!("; in use by {}", users.join(", ")),
    }
}

pub fn remove(paths: &Paths, name: &str) -> Result<()> {
    ensure!(!is_running(paths, name), "{name} is running");
    let dir = paths.sandbox(name);
    let trash = paths.sandboxes.join(format!("{TRASH}{}", hex(&random::<8>())));
    if let Err(e) = patiently(|| fs::rename(&dir, &trash))
        && !remove_in_place(&dir)
    {
        return Err(e).with_context(|| format!("cannot remove {}{}", dir.display(), in_use(&dir)));
    }
    crate::creds::store::forget_sandbox(paths, name)?;
    match patiently(|| fs::remove_dir_all(&trash)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            crate::ui::warn(format!("some files of {name} will be deleted later{}", in_use(&trash)));
            tracing::debug!("cannot remove {}: {e}", trash.display());
        }
        _ => {}
    }
    let _ = fs::remove_file(paths.socket(name));
    let _ = fs::remove_file(paths.sandboxes.join(format!("{name}.lock")));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        let p = |s: &str| s.parse::<Port>().map(|p| p.to_string());
        assert_eq!(p("3000").unwrap(), "127.0.0.1:3000 -> 3000");
        assert_eq!(p("8080:80").unwrap(), "127.0.0.1:8080 -> 80");
        assert_eq!(p("0.0.0.0:0:80").unwrap(), "0.0.0.0:0 -> 80");
        assert_eq!(p("[::1]:1:2").unwrap(), "[::1]:1 -> 2");
        for bad in ["", "0", "x:1", "1:70000", "nowhere:1:2"] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn open_files_do_not_keep_a_sandbox() {
        let dir = std::env::temp_dir().join(format!("banka-remove-{}", std::process::id()));
        let paths = Paths::in_dirs(&dir, &dir);
        let sandbox = paths.sandbox("box");
        let create = || {
            fs::create_dir_all(&sandbox).unwrap();
            for f in [SPEC_FILE, DATA_DISK, SUPERVISOR_LOG] {
                fs::write(sandbox.join(f), "x").unwrap();
            }
        };
        create();
        let open = [DATA_DISK, SUPERVISOR_LOG].map(|f| fs::File::open(sandbox.join(f)).unwrap());
        remove(&paths, "box").unwrap();
        assert!(!sandbox.join(SPEC_FILE).exists());
        drop(open);
        create();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let alone = fs::File::options().read(true).share_mode(1).open(sandbox.join(DATA_DISK)).unwrap();
            let e = format!("{:#}", remove(&paths, "box").unwrap_err());
            assert!(e.contains(&format!("(process {})", std::process::id())), "{e}");
            assert!(sandbox.join(SPEC_FILE).exists());
            drop(alone);
        }
        remove(&paths, "box").unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn valid_names() {
        assert!(check_name("my-app-2").is_ok());
        for bad in ["", "-a", "a-", "A", "a/b", "..", ".x", &"a".repeat(64)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
