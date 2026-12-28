use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use anyhow::{Context, Result};
use banka_net::Rule;
use banka_net::policy::{Pattern, Policy, PolicyConfig, Preset};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

use crate::paths::Paths;
use crate::sys::{self, host_memory};
use crate::util::parse_size;

pub const DEFAULT_IMAGE: &str = "public.ecr.aws/docker/library/debian:trixie";
const DEFAULT_DISK: u64 = 64 << 30;
pub const MIN_MEMORY: u64 = 256 << 20;
const DEFAULT_IDLE: u64 = 600;
pub const IGNORE_FILE: &str = ".bankaignore";
pub const PROJECT_FILE: &str = "banka.toml";
const MAX_UNTRUSTED: u64 = 1 << 20;

fn size<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Text(String),
        Bytes(u64),
    }
    match Raw::deserialize(d)? {
        Raw::Text(s) => parse_size(&s).map(Some).map_err(serde::de::Error::custom),
        Raw::Bytes(n) => Ok(Some(n)),
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub cpus: Option<u8>,
    #[serde(deserialize_with = "size")]
    pub memory: Option<u64>,
    #[serde(deserialize_with = "size")]
    pub disk: Option<u64>,
    pub image: Option<String>,
    pub docker: bool,
    pub idle_timeout: Option<u64>,
    pub network: Option<Preset>,
    pub allow: Vec<Rule>,
    pub deny: Vec<Rule>,
    pub hide: Vec<String>,
    pub read_only: Vec<String>,
    pub private: Vec<String>,
    pub no_default_hide: bool,
    pub unprotected_git: bool,
    pub secrets: Vec<String>,
    pub keep_chats: Option<bool>,
    pub env: BTreeMap<String, String>,
}

/// The project is not trusted: nothing in here can give the sandbox access to more than the user's
/// configuration does.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Project {
    pub cpus: Option<u8>,
    #[serde(deserialize_with = "size")]
    pub memory: Option<u64>,
    pub image: Option<String>,
    pub docker: Option<bool>,
    pub setup: Option<String>,
    pub hide: Vec<String>,
    pub read_only: Vec<String>,
    pub private: Vec<String>,
    pub network: Option<Preset>,
    pub allow: Vec<Rule>,
    pub env: BTreeMap<String, String>,
}

/// The file could be a pipe that blocks us, a link to something endless, or simply huge.
pub fn read_untrusted(path: &Path) -> io::Result<String> {
    let data = read_untrusted_data(path, MAX_UNTRUSTED)?;
    String::from_utf8(data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.utf8_error()))
}

pub fn read_untrusted_data(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = sys::open_untrusted(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut data = Vec::new();
    if file.take(max + 1).read_to_end(&mut data)? as u64 > max {
        return Err(io::Error::other(format!("larger than {} MiB", max >> 20)));
    }
    Ok(data)
}

fn parse_toml<T: DeserializeOwned + Default>(path: &Path, text: io::Result<String>) -> Result<T> {
    match text {
        Ok(text) => toml::from_str(&text).with_context(|| format!("error in {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

pub fn host_cpus() -> u8 {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(64) as u8)
}

impl Config {
    pub fn load(paths: &Paths) -> Result<Self> {
        let path = paths.config.join("config.toml");
        parse_toml(&path, fs::read_to_string(&path))
    }

    pub fn cpus(&self) -> u8 {
        self.cpus.unwrap_or_else(|| host_cpus().min(16))
    }

    pub fn memory(&self) -> u64 {
        let memory = self.memory.unwrap_or_else(|| (host_memory() / 2).clamp(1 << 30, 16 << 30));
        memory.max(MIN_MEMORY) >> 21 << 21
    }

    pub fn disk(&self) -> u64 {
        self.disk.unwrap_or(DEFAULT_DISK)
    }

    pub fn image(&self) -> String {
        self.image.clone().unwrap_or_else(|| DEFAULT_IMAGE.into())
    }

    pub fn idle_timeout(&self) -> u64 {
        self.idle_timeout.unwrap_or(DEFAULT_IDLE)
    }

    pub fn policy(&self) -> PolicyConfig {
        PolicyConfig {
            preset: self.network.unwrap_or(Preset::Balanced),
            allow: self.allow.clone(),
            deny: self.deny.clone(),
        }
    }
}

fn granted(rule: &Rule, policy: &Policy) -> Vec<Rule> {
    let Pattern::Name(name) = &rule.pattern else { return Vec::new() };
    if policy.config().preset == Preset::Open {
        return vec![rule.clone()];
    }
    // If a name that nobody uses is allowed, all others are, too.
    let example = name.to_string().replace('*', "banka-any-name");
    let allowed = |p: &u16| rule.ports.contains(*p) && policy.check_name(&example, *p).allow;
    let ports = [443, 80, 22].into_iter().filter(allowed);
    ports.filter_map(|p| format!("{name}:{p}").parse().ok()).collect()
}

fn strictness(p: Preset) -> u8 {
    match p {
        Preset::Open => 0,
        Preset::Balanced => 1,
        Preset::Locked => 2,
    }
}

impl Project {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(PROJECT_FILE);
        parse_toml(&path, read_untrusted(&path))
    }

    pub fn tighten(&self, policy: &mut PolicyConfig) {
        let Some(preset) = self.network.filter(|p| strictness(*p) > strictness(policy.preset)) else {
            return;
        };
        let before = Policy::new(policy.clone());
        policy.allow.extend(self.allow.iter().flat_map(|r| granted(r, &before)));
        policy.preset = preset;
    }

    pub fn refused(&self, policy: &PolicyConfig) -> Vec<String> {
        let compiled = Policy::new(policy.clone());
        let refused = |r: &&Rule| !policy.allow.contains(r) && granted(r, &compiled).is_empty();
        self.allow.iter().filter(refused).map(Rule::to_string).collect()
    }
}

pub fn ignore_file(dir: &Path) -> Result<Vec<String>> {
    let path = dir.join(IGNORE_FILE);
    match read_untrusted(&path) {
        Ok(text) => Ok(text.lines().map(str::to_owned).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_files_cannot_block() {
        let dir = std::env::temp_dir().join(format!("banka-untrusted-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            let fifo = dir.join("fifo");
            let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            // SAFETY: valid string.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            assert!(read_untrusted(&fifo).is_err());
            std::os::unix::fs::symlink("/dev/zero", dir.join(IGNORE_FILE)).unwrap();
            assert!(ignore_file(&dir).is_err());
        }
        fs::create_dir(dir.join("dir")).unwrap();
        assert!(read_untrusted(&dir.join("dir")).is_err());
        fs::write(dir.join("big"), vec![b'x'; MAX_UNTRUSTED as usize + 1]).unwrap();
        assert!(read_untrusted(&dir.join("big")).is_err());
        assert!(Project::load(&dir).unwrap().hide.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn projects_can_only_restrict() {
        let project: Project = toml::from_str(
            "network = \"locked\"\nallow = [\"example.com\", \"10.0.0.0/8\", \"host:80\", \"*\"]",
        )
        .unwrap();
        let mut open = PolicyConfig { preset: Preset::Open, ..Default::default() };
        project.tighten(&mut open);
        assert_eq!(open.preset, Preset::Locked);
        assert_eq!(open.allow, ["example.com".parse().unwrap()]);

        let mut balanced = PolicyConfig { preset: Preset::Balanced, ..Default::default() };
        project.tighten(&mut balanced);
        assert_eq!(balanced.preset, Preset::Locked);
        assert_eq!(balanced.allow, ["example.com:443", "example.com:80"].map(|r| r.parse().unwrap()));

        let loose: Project = toml::from_str("network = \"open\"\nallow = [\"example.com\"]").unwrap();
        let before = balanced.clone();
        loose.tighten(&mut balanced);
        assert_eq!(balanced, before);
    }

    #[test]
    fn projects_get_what_the_user_has() {
        let allow = r#"["registry.npmjs.org", "*.npmjs.com:443", "*.npmjs.org", "evil.com", "mine.com", "github.com:22", "1.2.3.4"]"#;
        let project: Project = toml::from_str(&format!("network = \"locked\"\nallow = {allow}")).unwrap();
        let mine =
            || PolicyConfig { allow: vec!["mine.com:443".parse().unwrap()], ..Config::default().policy() };
        let mut p = mine();
        assert_eq!(p.preset, Preset::Balanced);
        project.tighten(&mut p);
        let rules: Vec<String> = p.allow.iter().map(Rule::to_string).collect();
        assert_eq!(
            rules,
            [
                "mine.com:443",
                "registry.npmjs.org:443",
                "registry.npmjs.org:80",
                "*.npmjs.com:443",
                "mine.com:443",
                "github.com:22"
            ]
        );
        assert_eq!(project.refused(&p), ["*.npmjs.org", "evil.com", "1.2.3.4"]);
        assert_eq!(project.refused(&mine()), ["*.npmjs.org", "evil.com", "1.2.3.4"]);
        let open = PolicyConfig { preset: Preset::Open, ..Default::default() };
        assert_eq!(project.refused(&open), ["1.2.3.4"]);
    }

    #[test]
    fn sizes_in_config() {
        let c: Config = toml::from_str("memory = \"4G\"\ndisk = 1073741824").unwrap();
        assert_eq!((c.memory(), c.disk()), (4 << 30, 1 << 30));
        assert!(toml::from_str::<Config>("memroy = 1").is_err());
        assert!(Config::default().memory() >= 1 << 30);
    }
}
