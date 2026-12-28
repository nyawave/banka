use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::sys;

#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub config: PathBuf,
    pub images: PathBuf,
    pub templates: PathBuf,
    pub sandboxes: PathBuf,
    pub chats: PathBuf,
    pub kernels: PathBuf,
    pub credentials: PathBuf,
    pub ca: PathBuf,
    pub run: PathBuf,
    pub empty: PathBuf,
}

pub fn resolve(path: &Path) -> PathBuf {
    if let Ok(p) = banka_os::canonicalize(path) {
        return p;
    }
    resolve_parent(path)
}

fn resolve_parent(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) => resolve(dir).join(name),
        _ => path.to_owned(),
    }
}

pub fn private_dir(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    banka_os::create_private_dir(path).with_context(|| format!("cannot create {}", path.display()))
}

impl Paths {
    pub fn new() -> Result<Self> {
        let (home, mut data, mut config) = sys::directories()?;
        if let Some(dir) = env::var_os("BANKA_HOME").filter(|p| !p.is_empty()) {
            data = std::path::absolute(PathBuf::from(dir))?;
            config = data.join("config");
        }
        let p = Self {
            home,
            config,
            images: data.join("images"),
            templates: data.join("templates"),
            sandboxes: data.join("sandboxes"),
            chats: data.join("chats"),
            kernels: data.join("kernels"),
            credentials: data.join("credentials"),
            ca: data.join("ca"),
            run: data.join("run"),
            empty: data.join("empty"),
        };
        for dir in
            [&data, &p.templates, &p.sandboxes, &p.chats, &p.kernels, &p.credentials, &p.ca, &p.run, &p.empty]
        {
            private_dir(dir)?;
        }
        // They may have existed before. Somebody else could have created them for us.
        for dir in [&p.run, &p.credentials, &p.ca, &p.chats] {
            banka_os::check_private_dir(dir)?;
        }
        for dir in [&data, &p.images, &p.sandboxes, &p.templates, &p.kernels, &p.config] {
            if dir.exists() {
                banka_os::check_own_dir(dir)?;
            }
        }
        Ok(p)
    }

    #[cfg(test)]
    pub fn in_dirs(home: &Path, data: &Path) -> Self {
        Self {
            home: home.to_owned(),
            config: data.join("config"),
            images: data.join("images"),
            templates: data.join("templates"),
            sandboxes: data.join("sandboxes"),
            chats: data.join("chats"),
            kernels: data.join("kernels"),
            credentials: data.join("credentials"),
            ca: data.join("ca"),
            run: data.join("run"),
            empty: data.join("empty"),
        }
    }

    /// Without symbolic links, like the paths of shares.
    pub fn off_limits(&self) -> Vec<PathBuf> {
        let data =
            [&self.config, &self.images, &self.templates, &self.sandboxes, &self.kernels, &self.credentials];
        let mut out: Vec<PathBuf> =
            data.into_iter().chain([&self.chats, &self.ca, &self.run]).cloned().collect();
        out.extend(crate::creds::Provider::ALL.map(|p| crate::creds::store::host_path(p, &self.home)));
        // Whoever creates it keeps the host from refreshing the login.
        out.push(
            crate::creds::store::host_path(crate::creds::Provider::Claude, &self.home)
                .with_file_name(".oauth_refresh.lock"),
        );
        out = out.iter().flat_map(|p| [resolve(p), resolve_parent(p)]).collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn sandbox(&self, name: &str) -> PathBuf {
        self.sandboxes.join(name)
    }

    pub fn socket(&self, name: &str) -> PathBuf {
        self.run.join(format!("{name}.sock"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn resolves_links_and_missing_files() {
        let dir = env::temp_dir().join(format!("banka-paths-{}", std::process::id()));
        fs::create_dir_all(dir.join("real")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();
        fs::write(dir.join("real/target"), "").unwrap();
        std::os::unix::fs::symlink("target", dir.join("real/file")).unwrap();
        assert_eq!(resolve(&dir.join("link/a/b")), dir.join("real/a/b"));
        assert_eq!(resolve(&dir.join("link/file")), dir.join("real/target"));
        assert_eq!(resolve_parent(&dir.join("link/file")), dir.join("real/file"));
        fs::remove_dir_all(dir).unwrap();
    }
}
