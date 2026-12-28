use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, ensure};
use banka_image::ext4;
use banka_os::patiently;
use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::sandbox::{self, Spec};
use crate::util::{now, read_json_opt, sha256, write_json};

const SIZE: u64 = 16 << 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub name: String,
    pub agent: String,
    pub project: Option<PathBuf>,
    pub created: u64,
}

pub struct Chats {
    pub id: String,
    pub record: Record,
}

pub fn id(name: &str, agent: &str, project: Option<&Path>) -> String {
    let project = project.map(|p| p.as_os_str().as_encoded_bytes()).unwrap_or_default();
    sha256(&[name.as_bytes(), agent.as_bytes(), project])[..32].to_owned()
}

pub fn disk(paths: &Paths, id: &str) -> PathBuf {
    paths.chats.join(format!("{id}.ext4"))
}

fn record(paths: &Paths, id: &str) -> PathBuf {
    paths.chats.join(format!("{id}.json"))
}

pub fn prepare(paths: &Paths, spec: &Spec) -> Result<bool> {
    let Some(id) = &spec.chats else { return Ok(false) };
    let disk = disk(paths, id);
    if disk.exists() {
        return Ok(true);
    }
    let r = Record {
        name: spec.name.clone(),
        agent: spec.agent.clone(),
        project: spec.project().map(Path::to_owned),
        created: now(),
    };
    write_json(&record(paths, id), &r)?;
    let new = disk.with_extension("new");
    let _ = fs::remove_file(&new);
    ext4::format(&new, SIZE, &ext4::Options { label: "banka-chats".into(), ..Default::default() })?;
    patiently(|| fs::rename(&new, &disk)).context("cannot create the disk for chats")?;
    Ok(false)
}

pub fn list(paths: &Paths) -> Result<Vec<Chats>> {
    let mut out = Vec::new();
    for e in fs::read_dir(&paths.chats).context("cannot list chats")?.flatten() {
        let path = e.path();
        let id = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".ext4"));
        if let Some(id) = id
            && let Some(record) = read_json_opt(&record(paths, id))?
        {
            out.push(Chats { id: id.to_owned(), record });
        }
    }
    out.sort_by(|a: &Chats, b| (&a.record.name, &a.id).cmp(&(&b.record.name, &b.id)));
    Ok(out)
}

pub fn in_use(paths: &Paths, c: &Chats) -> bool {
    paths.sandbox(&c.record.name).join(sandbox::SPEC_FILE).exists()
        && !Spec::load(paths, &c.record.name).is_ok_and(|s| s.chats.as_ref() != Some(&c.id))
}

pub fn last_used(paths: &Paths, id: &str) -> Option<u64> {
    let time = fs::metadata(disk(paths, id)).ok()?.modified().ok()?;
    Some(time.duration_since(UNIX_EPOCH).ok()?.as_secs())
}

pub fn delete(paths: &Paths, id: &str) -> Result<()> {
    for path in [disk(paths, id), record(paths, id)] {
        match patiently(|| fs::remove_file(&path)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            r => r.with_context(|| format!("cannot remove {}", path.display()))?,
        }
    }
    Ok(())
}

pub fn remove(paths: &Paths, c: &Chats) -> Result<()> {
    let name = &c.record.name;
    let _lock = sandbox::change_lock(paths, name)?;
    ensure!(!in_use(paths, c), "{name} still exists; delete it with its chats: banka rm --chats {name}");
    delete(paths, &c.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn belong_to_name_agent_and_project() {
        let a = id("shop-claude", "claude", Some(Path::new("/a/shop")));
        assert_eq!(a, id("shop-claude", "claude", Some(Path::new("/a/shop"))));
        assert_eq!(a.len(), 32);
        for other in [
            id("shop-claude", "claude", Some(Path::new("/b/shop"))),
            id("shop-claude", "claude", None),
            id("shop-claude", "codex", Some(Path::new("/a/shop"))),
            id("shop-claude2", "claude", Some(Path::new("/a/shop"))),
            id("shop-claudec", "laude", Some(Path::new("/a/shop"))),
        ] {
            assert_ne!(a, other);
        }
    }

    #[test]
    fn outlive_the_sandbox() {
        let dir = std::env::temp_dir().join(format!("banka-chats-{}", std::process::id()));
        let paths = Paths::in_dirs(&dir, &dir);
        fs::create_dir_all(paths.sandbox("box")).unwrap();
        fs::create_dir_all(&paths.chats).unwrap();
        let spec = |id: Option<&str>| {
            let v = serde_json::json!({
                "name": "box", "created": 1, "agent": "claude", "placeholder": "x",
                "image": {"reference": "i", "digest": "", "rootfs": "", "env": []},
                "layers": [], "disk": 0, "cpus": 1, "memory": 0, "shares": [], "private": [], "env": {},
                "network": {}, "ports": [], "credentials": [], "secrets": [], "chats": id,
                "safe": false, "docker": false, "idle_timeout": 0,
            });
            serde_json::from_value::<Spec>(v).unwrap()
        };
        assert!(!prepare(&paths, &spec(None)).unwrap() && list(&paths).unwrap().is_empty());
        let mine = spec(Some("one"));
        assert!(!prepare(&paths, &mine).unwrap());
        assert!(fs::metadata(disk(&paths, "one")).unwrap().len() == SIZE);
        fs::write(disk(&paths, "one"), "chats").unwrap();
        assert!(prepare(&paths, &mine).unwrap());
        assert_eq!(fs::read(disk(&paths, "one")).unwrap(), b"chats");
        assert!(last_used(&paths, "one").unwrap() + 100 > now());

        mine.save(&paths).unwrap();
        let all = list(&paths).unwrap();
        assert_eq!(
            (all.len(), all[0].record.name.as_str(), all[0].record.agent.as_str()),
            (1, "box", "claude")
        );
        assert!(in_use(&paths, &all[0]) && remove(&paths, &all[0]).is_err());
        spec(Some("two")).save(&paths).unwrap();
        assert!(!in_use(&paths, &all[0]));
        fs::write(paths.sandbox("box").join(sandbox::SPEC_FILE), "{").unwrap();
        assert!(in_use(&paths, &all[0]) && remove(&paths, &all[0]).is_err());
        fs::remove_dir_all(paths.sandbox("box")).unwrap();
        remove(&paths, &all[0]).unwrap();
        assert!(list(&paths).unwrap().is_empty() && !disk(&paths, "one").exists());
        remove(&paths, &all[0]).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
