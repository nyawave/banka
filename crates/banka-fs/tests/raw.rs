mod common;

use std::fs;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use banka_fs::{RuleSet, Rules};
use banka_os::iovec;
use common::*;

#[test]
fn creating_and_renaming_do_not_race() {
    let dir = Dir::new();
    let server = serve(&dir, rules(&[], &["/.git/config"], &[]), false);
    let (mut g, root) = Guest::new(&server);
    for i in 0..300 {
        let name = format!("g{i}");
        let node = g.mkdir(root, &name).unwrap();
        let start = Arc::new(Barrier::new(2));
        let creator = std::thread::spawn({
            let (server, start) = (server.clone(), start.clone());
            move || {
                let mut g = Guest::new(&server).0;
                start.wait();
                g.create(node, "config").is_ok()
            }
        });
        start.wait();
        let renamed = g.rename(root, &name, root, ".git").is_ok();
        let created = creator.join().unwrap();
        assert!(!(renamed && created), "round {i}");
        assert!(!dir.join(".git/config").exists(), "round {i}");
        let _ = fs::remove_dir_all(dir.join(".git"));
        let _ = fs::remove_dir_all(dir.join(name));
    }
}

#[test]
fn new_rules_apply_to_lookups_in_flight() {
    let dir = Dir::new();
    for i in 0..1500 {
        fs::write(dir.join(format!("f{i}")), b"").unwrap();
    }
    fs::write(dir.join("secret"), b"s3cret").unwrap();
    let server = serve(&dir, rules(&[], &[], &[]), false);
    let mut found = 0;
    for i in 0..40 {
        server.set_rules(0, rules(&[], &[], &[]));
        let reader = std::thread::spawn({
            let server = server.clone();
            move || {
                let (mut g, root) = Guest::new(&server);
                let (mut off, mut secret) = (0, None);
                loop {
                    let head = [&[0; 8][..], &u64::to_le_bytes(off), &(1u32 << 20).to_le_bytes(), &[0; 20]];
                    let list = g.call(READDIRPLUS, root, &[&head.concat()]).unwrap();
                    let mut e = &list[..];
                    while !e.is_empty() {
                        let len = u64_at(e, 144) as u32 as usize;
                        off = u64_at(e, 136);
                        if &e[152..152 + len] == b"secret" {
                            secret = Some(u64_at(e, 0));
                        }
                        e = &e[(152 + len).next_multiple_of(8)..];
                    }
                    if list.is_empty() {
                        return (g, secret);
                    }
                }
            }
        });
        std::thread::sleep(Duration::from_micros(i * 100));
        server.set_rules(0, rules(&["secret"], &[], &[]));
        let (mut g, secret) = reader.join().unwrap();
        if let Some(node) = secret {
            found += 1;
            assert_eq!(g.read(node), Err(errno::EACCES), "round {i}");
            g.call(FORGET, node, &[&u64::MAX.to_le_bytes()]).unwrap();
        }
    }
    assert!(found > 0, "never overlapped");
}

#[test]
fn hidden_and_missing_look_the_same_in_a_read_only_share() {
    let dir = Dir::new();
    fs::write(dir.join(".env"), b"").unwrap();
    fs::create_dir(dir.join("vault")).unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[".env*", "vault*"], &[], &[]), true));
    assert_eq!(g.name(UNLINK, root, ".env"), g.name(UNLINK, root, ".env2"));
    assert_eq!(g.name(RMDIR, root, "vault"), g.name(RMDIR, root, "vault2"));
    assert_eq!(g.rename(root, ".env", root, "x"), g.rename(root, ".env2", root, "x"));
}

#[cfg(unix)]
#[test]
fn only_files_and_directories_are_ever_opened() {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = Dir::new();
    let pipe = dir.join("pipe");
    let c = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
    // SAFETY: valid C string.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[], &[], &[]), false));
    let node = g.lookup(root, "pipe").unwrap();
    let writer = std::thread::spawn(move || drop(fs::File::options().write(true).open(pipe)));
    std::thread::sleep(Duration::from_millis(50));
    for op in [FSYNC, SYNCFS, OPEN, READ, WRITE] {
        assert_eq!(g.call(op, node, &[&[1; 64]]), Err(errno::EINVAL), "{op}");
    }
    assert!(!writer.is_finished(), "somebody opened the other end");
    drop(fs::File::options().read(true).custom_flags(libc::O_NONBLOCK).open(dir.join("pipe")).unwrap());
    writer.join().unwrap();
    g.call(FSYNC, root, &[&[0; 16]]).unwrap();
}

#[test]
fn renaming_a_wide_tree_needs_few_descriptors() {
    let dir = Dir::new();
    for i in 0..1000 {
        fs::create_dir_all(dir.join(format!("a/{i}/8"))).unwrap();
    }
    let (mut g, root) = Guest::new(&serve(&dir, rules(&["/a/x", "/a/7/8/secret"], &[], &[]), false));
    let count = {
        let dir = dir.to_path_buf();
        move || {
            let Ok(fds) = fs::read_dir("/proc/self/fd") else { return 0 };
            fds.flatten().filter(|e| fs::read_link(e.path()).is_ok_and(|t| t.starts_with(&dir))).count()
        }
    };
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peak = std::thread::spawn({
        let done = done.clone();
        move || {
            let mut peak = 0;
            while !done.load(Ordering::Relaxed) {
                peak = peak.max(count());
            }
            peak
        }
    });
    for i in 0..10 {
        let (from, to) = if i % 2 == 0 { ("a", "b") } else { ("b", "a") };
        g.rename(root, from, root, to).unwrap();
    }
    done.store(true, Ordering::Relaxed);
    let peak = peak.join().unwrap();
    assert!(peak < 10, "{peak}");
    fs::write(dir.join("a/7/8/secret"), b"").unwrap();
    assert_eq!(g.rename(root, "a", root, "b"), Err(errno::EACCES));
}

#[test]
fn forgetting_is_bounded_and_spares_the_share() {
    let dir = Dir::new();
    fs::write(dir.join("f"), b"").unwrap();
    let server = serve(&dir, rules(&[], &[], &[]), false);
    let (mut g, root) = Guest::new(&server);
    let node = g.lookup(root, "f").unwrap();
    let entries: Vec<u8> = [(root, u64::MAX), (999, 1), (node, 1)]
        .into_iter()
        .flat_map(|(id, n)| [id.to_le_bytes(), n.to_le_bytes()].concat())
        .collect();
    let mut head = vec![0u8; 48];
    head[4..8].copy_from_slice(&BATCH_FORGET.to_le_bytes());
    head[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    head.extend_from_slice(&entries);
    let mut page = vec![0u8; 1 << 20];
    let iov = |b: &mut [u8]| iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() };
    let mut input = vec![iov(&mut head)];
    input.extend((0..1023).map(|_| iov(&mut page)));
    let peak = || {
        let Ok(status) = fs::read_to_string("/proc/self/status") else { return 0 };
        let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap();
        line.trim().trim_end_matches(" kB").parse::<usize>().unwrap()
    };
    let before = peak();
    // SAFETY: live buffers that are only read.
    unsafe { server.handle(&mut g.worker, &input, &[]) };
    assert!(peak() < before + (100 << 10), "{} kB", peak() - before);
    assert_eq!(g.read(node), Err(errno::ESTALE));
    assert_eq!(g.lookup(ROOT, "w"), Ok(root));
    g.lookup(root, "f").unwrap();
}

#[test]
fn a_shared_file_may_be_replaced() {
    let dir = Dir::new();
    let file = dir.join("f");
    fs::write(&file, b"old").unwrap();
    let (mut g, node) = Guest::new(&serve(&file, rules(&[], &[], &[]), false));
    assert_eq!(g.read(node).unwrap(), b"old");
    for text in ["new", "newer"] {
        fs::write(dir.join("tmp"), text).unwrap();
        fs::rename(dir.join("tmp"), &file).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(g.read(node).unwrap(), text.as_bytes());
    }
    fs::rename(&file, dir.join("f~")).unwrap();
    fs::write(&file, b"4567").unwrap();
    std::thread::sleep(Duration::from_millis(10));
    g.write(node, 0, b"guest").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"guest");
    assert_eq!(fs::read(dir.join("f~")).unwrap(), b"newer");
    assert_eq!(g.lookup(ROOT, "w"), Ok(node));
    fs::remove_file(&file).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("f~", &file).unwrap();
    #[cfg(windows)]
    if std::os::windows::fs::symlink_file("f~", &file).is_err() {
        return;
    }
    std::thread::sleep(Duration::from_millis(10));
    assert_ne!(g.read(node).as_deref(), Ok(&b"newer"[..]));
}

#[test]
fn only_leaves_room_for_directories() {
    let dir = Dir::new();
    fs::create_dir(dir.join("old")).unwrap();
    fs::write(dir.join("README"), b"").unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[], &[], &["*.rs"]), false));
    let new = g.mkdir(root, "new").unwrap();
    g.create(new, "a.rs").unwrap();
    assert_eq!(g.create(new, "a.c"), Err(errno::EACCES));
    assert_eq!(g.mkdir(root, "README"), Err(errno::EACCES));
    assert_eq!(g.mkdir(root, "old"), Err(errno::EEXIST));
    assert_eq!(g.name(RMDIR, root, "old"), Ok(()));
}

#[test]
fn names_that_some_filesystems_treat_specially() {
    let dir = Dir::new();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[".env"], &[], &[]), false));
    for name in ["a~", "x:y", "dot.", "привет", "ſsh"] {
        assert_eq!(g.lookup(root, name), Err(errno::ENOENT));
        g.create(root, name).unwrap();
        g.lookup(root, name).unwrap();
        g.name(UNLINK, root, name).unwrap();
    }
    assert_eq!(g.create(root, ".ENV"), Err(errno::EACCES));
}

#[test]
fn directories_do_not_move_into_view() {
    let dir = Dir::new();
    fs::create_dir(dir.join("src")).unwrap();
    fs::write(dir.join("src/secret.txt"), "s3cret").unwrap();
    let server = serve(&dir, rules(&[], &[], &["*.rs"]), false);
    let (mut g, root) = Guest::new(&server);
    assert!(g.rename(root, "src", root, "x.rs").is_err());
    let d = g.mkdir(root, "y.rs").unwrap();
    assert!(g.rename(root, "src", d, "src").is_err());
    assert!(dir.join("src/secret.txt").exists());
}

#[test]
fn repositories_cannot_be_faked() {
    let dir = Dir::new();
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/.git"), "gitdir: ../real").unwrap();
    let set = RuleSet { also_read_only: vec!["**/.git".into(), "!**/.git/".into()], ..Default::default() };
    let server = serve(&dir, Rules::new(&set).unwrap(), false);
    let (mut g, root) = Guest::new(&server);
    let evil = g.mkdir(root, "evil").unwrap();
    assert!(g.create(evil, "config").is_ok());
    let sub = g.lookup(root, "sub").unwrap();
    for parent in [root, evil, sub] {
        assert!(g.create(parent, ".git").is_err());
        assert!(g.mkdir(parent, ".git").is_err());
        assert!(g.call(SYMLINK, parent, &[b".git\0evil\0"]).is_err());
    }
    assert!(g.rename(root, "evil", sub, ".git").is_err());
    assert!(g.rename(root, "evil", root, ".git").is_err());
    assert!(g.name(UNLINK, sub, ".git").is_err());
}

#[test]
fn patterns_with_alternatives_hold_when_directories_move() {
    let dir = Dir::new();
    fs::create_dir(dir.join("a")).unwrap();
    fs::write(dir.join("a/secret"), "s3cret").unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&["/{a,b}/secret"], &[], &[]), false));
    assert_eq!(g.rename(root, "a", root, "x"), Err(errno::EACCES));
    let a = g.lookup(root, "a").unwrap();
    assert_eq!(g.lookup(a, "secret"), Err(errno::ENOENT));
}

#[test]
fn numbers_that_make_no_sense() {
    let dir = Dir::new();
    fs::write(dir.join("a"), "content").unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[], &[], &[]), false));
    let a = g.lookup(root, "a").unwrap();
    let fh = g.open(a, 2).unwrap();
    for off in [u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1] {
        assert_eq!(g.write_at(a, fh, off, 0, b"xx"), Err(errno::EINVAL), "{off:#x}");
        assert_eq!(g.read_at(a, fh, off, 2), Err(errno::EINVAL), "{off:#x}");
        assert_eq!(g.truncate(a, off | 1 << 63).map(drop), Err(errno::EINVAL), "{off:#x}");
        let copy = |from: u64, to: u64| [0, from, a, fh, to, 4096, 0].map(u64::to_le_bytes).concat();
        assert!(g.call(COPY_FILE_RANGE, a, &[&copy(0, off)]).is_err());
        assert!(g.call(COPY_FILE_RANGE, a, &[&copy(off, 0)]).is_err());
        assert!(g.fallocate(a, fh, 0, off, 4096).is_err());
    }
    assert_eq!(fs::read(dir.join("a")).unwrap(), b"content");
}

fn outer() -> Dir {
    let outer = Dir::new();
    fs::create_dir_all(outer.join("share/sub")).unwrap();
    fs::write(outer.join("share/f"), "inside").unwrap();
    fs::write(outer.join("outside"), "s3cret").unwrap();
    outer
}

fn entries(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<_> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

#[test]
fn names_cannot_leave_a_directory() {
    let outer = outer();
    let (mut g, root) = Guest::new(&serve(&outer.join("share"), rules(&[], &[], &[]), false));
    let file = g.lookup(root, "f").unwrap();
    let absolute = outer.join("outside").to_str().unwrap().replace('\\', "/");
    for name in ["", ".", "..", "../outside", "../new", "sub/x", "sub/../../outside", "/", &absolute] {
        let results = [
            g.lookup(root, name).map(drop),
            g.create(root, name).map(drop),
            g.create_or_open(root, name, true).map(drop),
            g.mkdir(root, name).map(drop),
            g.mknod(root, name, 0o100_644).map(drop),
            g.symlink(root, name, "f").map(drop),
            g.link(file, root, name).map(drop),
            g.name(UNLINK, root, name),
            g.name(RMDIR, root, name),
            g.rename(root, name, root, "stolen"),
            g.rename(root, "f", root, name),
            g.rename2(root, name, "stolen", 0),
            g.rename2(root, "f", name, 0),
        ];
        assert_eq!(results, [Err(errno::EINVAL); 13], "{name:?}");
    }
    assert_eq!(entries(&outer), ["outside", "share"]);
    assert_eq!(entries(&outer.join("share")), ["f", "sub"]);
    assert_eq!(fs::read(outer.join("outside")).unwrap(), b"s3cret");
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_on_the_host() {
    use std::os::unix::fs::symlink;
    let outer = outer();
    symlink("..", outer.join("share/up")).unwrap();
    symlink("../outside", outer.join("share/file")).unwrap();
    let (mut g, root) = Guest::new(&serve(&outer.join("share"), rules(&[], &[], &[]), false));
    let up = g.lookup(root, "up").unwrap();
    assert!(g.lookup(up, "outside").is_err());
    assert!(g.create(up, "new").is_err());
    assert!(g.mkdir(up, "new").is_err());
    assert!(g.name(UNLINK, up, "outside").is_err());
    assert!(g.rename(up, "outside", root, "stolen").is_err());
    let file = g.lookup(root, "file").unwrap();
    let fh = g.open(file, 0).unwrap_or(0);
    assert!(g.read(file).is_err() && g.read_at(file, fh, 0, 100).is_err());
    assert!(g.open(file, 1).is_err() && g.write(file, 0, b"x").is_err());
    assert!(g.truncate(file, 0).is_err());
    assert!(g.create_or_open(root, "file", true).is_err());

    let sub = g.lookup(root, "sub").unwrap();
    fs::remove_dir(outer.join("share/sub")).unwrap();
    symlink("..", outer.join("share/sub")).unwrap();
    assert!(g.lookup(sub, "outside").is_err());
    assert!(g.create(sub, "new").is_err());
    assert_eq!(entries(&outer), ["outside", "share"]);
    assert_eq!(fs::read(outer.join("outside")).unwrap(), b"s3cret");
}

#[test]
fn what_the_host_moves_out_is_out_of_reach() {
    let outer = outer();
    let (mut g, root) = Guest::new(&serve(&outer.join("share"), rules(&[], &[], &[]), false));
    let file = g.lookup(root, "f").unwrap();
    let fh = g.open(file, 2).unwrap();
    assert_eq!(g.read_at(file, fh, 0, 100).unwrap(), b"inside");
    fs::rename(outer.join("share/f"), outer.join("f")).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(g.read_at(file, fh, 0, 100), Err(errno::EACCES));
    assert_eq!(g.write_at(file, fh, 0, 0, b"x"), Err(errno::EACCES));
    assert!(g.open(file, 1).is_err() && g.truncate(file, 0).is_err());
    assert_eq!(fs::read(outer.join("f")).unwrap(), b"inside");
}
