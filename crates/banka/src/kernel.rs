use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use crate::paths::Paths;
use crate::util::{sha256, write_private};

include!(concat!(env!("OUT_DIR"), "/kernel.rs"));

pub const VERSION: &str = env!("BANKA_KERNEL_VERSION");

pub fn find(paths: &Paths) -> Result<PathBuf> {
    if let Some(p) = env::var_os("BANKA_KERNEL").filter(|p| !p.is_empty()) {
        let p = banka_os::canonicalize(Path::new(&p))
            .with_context(|| format!("BANKA_KERNEL={}", Path::new(&p).display()))?;
        return Ok(p);
    }
    if let Some(packed) = KERNEL {
        let path = paths.kernels.join(format!("vmlinux-{VERSION}-{}", &sha256(&[packed])[..12]));
        if !path.exists() {
            let raw = zstd::decode_all(packed).context("embedded kernel")?;
            write_private(&path, &raw)?;
            remove_others(&paths.kernels, &path);
        }
        return Ok(path);
    }
    let exe = env::current_exe().context("current executable")?;
    let dir = exe.parent().context("current executable")?;
    let candidates = [
        dir.join("vmlinux"),
        dir.join("../lib/banka/vmlinux"),
        paths.kernels.join("vmlinux"),
        dir.join("../../dist/vmlinux"),
    ];
    for c in &candidates {
        if c.is_file() {
            return banka_os::canonicalize(c).context("kernel");
        }
    }
    bail!(
        "no guest kernel found. Releases of banka contain one; for builds from source run \
         kernel/build.sh, which puts it into dist/, or set BANKA_KERNEL"
    )
}

fn remove_others(dir: &Path, keep: &Path) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = e.file_name().to_string_lossy().starts_with("vmlinux-");
        if old && e.path() != keep {
            let _ = fs::remove_file(e.path());
        }
    }
}

pub fn read(path: &Path) -> Result<Vec<u8>> {
    let k = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    ensure!(k.starts_with(b"\x7fELF"), "{} is not an uncompressed ELF kernel", path.display());
    Ok(k)
}
