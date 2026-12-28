use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
pub use banka_os::{FileLock, random};
use banka_os::{OpenOptionsExt, patiently};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let run = || {
        // Starts with the name of the file, so that patterns can cover both.
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(".tmp-{}-{}", std::process::id(), hex(&random::<4>())));
        let mut f = File::options().write(true).create_new(true).private().open(&tmp)?;
        let r = f.write_all(data).and_then(|()| f.sync_all());
        drop(f);
        let r = r.and_then(|()| patiently(|| fs::rename(&tmp, path)));
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r
    };
    run().with_context(|| format!("cannot write {}", path.display()))
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_private(path, &serde_json::to_vec_pretty(value)?)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&data).with_context(|| format!("{} is damaged", path.display()))
}

pub fn read_json_opt<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    if path.exists() { read_json(path).map(Some) } else { Ok(None) }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(parts: &[&[u8]]) -> String {
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    hex(h.finish().as_ref())
}

pub fn lock(path: &Path, exclusive: bool, what: &str) -> Result<FileLock> {
    let run = || {
        for pause in [0, 300] {
            std::thread::sleep(std::time::Duration::from_millis(pause));
            if let Some(l) = FileLock::try_acquire(path, exclusive)? {
                return Ok(l);
            }
        }
        eprintln!("Waiting for another banka process ({what})");
        FileLock::acquire(path, exclusive)
    };
    run().with_context(|| format!("cannot lock {}", path.display()))
}

pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().trim_end_matches(['b', 'B']).trim_end_matches(['i', 'I']);
    let (num, shift) = match t.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&t[..t.len() - 1], 10),
        Some('M') => (&t[..t.len() - 1], 20),
        Some('G') => (&t[..t.len() - 1], 30),
        Some('T') => (&t[..t.len() - 1], 40),
        _ => (t, 0),
    };
    let n: f64 = num.trim().parse().map_err(|_| format!("bad size {s:?}, expected e.g. 4G"))?;
    let bytes = n * (1u64 << shift) as f64;
    if !(1.0..1e18).contains(&bytes) {
        return Err(format!("size {s:?} is out of range"));
    }
    Ok(bytes as u64)
}

pub fn format_size(bytes: u64) -> String {
    let (mut v, mut unit) = (bytes as f64, "B");
    for u in ["KiB", "MiB", "GiB", "TiB"] {
        if v < 1024.0 {
            break;
        }
        (v, unit) = (v / 1024.0, u);
    }
    if unit == "B" || v >= 100.0 { format!("{v:.0} {unit}") } else { format!("{v:.1} {unit}") }
}

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.truncate(40);
    out.trim_end_matches('-').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4G"), Ok(4 << 30));
        assert_eq!(parse_size("1.5GiB"), Ok(3 << 29));
        assert_eq!(parse_size("512mb"), Ok(512 << 20));
        assert!(parse_size("many").is_err());
        assert!(parse_size("-1G").is_err());
        assert_eq!(format_size(1536 << 20), "1.5 GiB");
        assert_eq!(format_size(12), "12 B");
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("My Project_2!"), "my-project-2");
        assert_eq!(slug("--"), "");
    }
}
