#![cfg(target_os = "linux")]

mod common;

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use banka_image::ext4::{self, Options};
use common::{Mount, tool};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn fsck(path: &Path) -> bool {
    let Some((ok, text)) = tool("e2fsck", &[&"-fn", &path]) else {
        return false;
    };
    let complaints: Vec<&str> = text
        .lines()
        .filter(|l| !(l.starts_with("e2fsck ") || l.starts_with("Pass ") || l.contains(" files (")))
        .collect();
    assert!(ok && complaints.is_empty(), "{}:\n{text}", path.display());
    true
}

#[test]
fn passes_e2fsck_in_all_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk");
    let group = 128 * MIB;
    for size in [
        16 * MIB,
        17 * MIB + 5000,
        64 * MIB,
        group - 4096,
        group,
        group + 4096,
        group + 2 * MIB + 200 * 1024,
        group + 2 * MIB + 260 * 1024,
        2 * group + 4 * MIB,
        GIB,
        2 * GIB,
        2 * GIB + 30 * MIB,
        10 * GIB,
        64 * GIB,
        100 * GIB + 777 * MIB,
    ] {
        ext4::format(&path, size, &Options::default()).unwrap();
        let meta = path.metadata().unwrap();
        assert_eq!(meta.len(), size);
        assert!(meta.blocks() * 512 < 4 * MIB, "{size}: not sparse");
        if !fsck(&path) {
            return;
        }
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn passes_e2fsck_with_unusual_parameters() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk");
    for (size, options) in [
        (5 * GIB, Options { inode_ratio: 4096, ..Options::default() }),
        (3 * GIB, Options { inode_ratio: 1 << 26, journal_size: Some(256 * MIB), ..Options::default() }),
        (
            GIB,
            Options {
                label: "sixteen-bytes-xx".into(),
                uuid: Some([0xab; 16]),
                reserved_percent: 5,
                root_uid: 70_000,
                root_gid: 80_000,
                root_mode: 0o1777,
                journal_size: Some(4 * MIB),
                time: Some(UNIX_EPOCH + Duration::from_secs(5_000_000_000)),
                ..Options::default()
            },
        ),
    ] {
        ext4::format(&path, size, &options).unwrap();
        if !fsck(&path) {
            return;
        }
        if !options.label.is_empty() {
            let (_, text) = tool("dumpe2fs", &[&"-h", &path]).unwrap();
            for want in ["sixteen-bytes-xx", "abababab-abab-abab-abab-abababababab"] {
                assert!(text.contains(want), "no {want} in:\n{text}");
            }
        }
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn one_tebibyte_is_cheap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk");
    let start = std::time::Instant::now();
    ext4::format(&path, 1 << 40, &Options::default()).unwrap();
    let elapsed = start.elapsed();
    let on_disk = path.metadata().unwrap().blocks() * 512;
    assert!(on_disk < 16 * MIB, "{on_disk} bytes written");
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    eprintln!("1 TiB: {elapsed:?}, {on_disk} bytes on disk");
    fsck(&path);
}

#[test]
fn works_when_mounted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk");
    for size in [64 * MIB, 3 * GIB, 1024 * GIB] {
        let options = Options { root_uid: 1000, ..Options::default() };
        ext4::format(&path, size, &options).unwrap();
        let Some(mount) = Mount::new(&path, &dir.path().join("mnt"), "rw") else {
            return;
        };
        let root = mount.path();
        assert_eq!(root.metadata().unwrap().uid(), 1000);
        for d in ["lower", "upper", "work", "merged"] {
            fs::create_dir(root.join(d)).unwrap();
        }
        for i in 0..3000 {
            fs::write(root.join(format!("lower/file-{i}")), format!("{i}")).unwrap();
        }
        fs::write(root.join("big"), vec![0x5a; 20 << 20]).unwrap();
        symlink("big", root.join("link")).unwrap();
        fs::set_permissions(root.join("big"), PermissionsExt::from_mode(0o4755)).unwrap();
        let r = |d: &str| root.join(d).display().to_string();
        let layers = format!("lowerdir={},upperdir={},workdir={}", r("lower"), r("upper"), r("work"));
        let merged = root.join("merged");
        let (ok, text) = tool("mount", &[&"-t", &"overlay", &"overlay", &"-o", &layers, &merged]).unwrap();
        if ok {
            fs::remove_file(merged.join("file-7")).unwrap();
            fs::write(merged.join("file-8"), "changed").unwrap();
            assert_eq!(fs::read_dir(&merged).unwrap().count(), 2999);
            assert!(tool("umount", &[&merged]).unwrap().0);
            assert_eq!(fs::read_to_string(root.join("upper/file-8")).unwrap(), "changed");
        } else {
            eprintln!("skipped: no overlay: {text}");
        }
        drop(mount);
        fsck(&path);
        let mount = Mount::new(&path, &dir.path().join("mnt"), "ro").unwrap();
        assert_eq!(fs::read(mount.path().join("link")).unwrap(), vec![0x5a; 20 << 20]);
        assert_eq!(fs::read_to_string(mount.path().join("lower/file-2999")).unwrap(), "2999");
        drop(mount);
        fs::remove_file(&path).unwrap();
    }
}
