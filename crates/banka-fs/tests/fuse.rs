#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use banka_fs::{DEFAULT_HIDDEN, RuleSet, Rules, Server, ServerConfig, Share};

struct Mount {
    dir: PathBuf,
    host: PathBuf,
    mnt: PathBuf,
    server: Arc<Server>,
}

fn rules(hide: &[&str], read_only: &[&str]) -> Rules {
    let v = |s: &[&str]| s.iter().map(|s| s.to_string()).collect();
    Rules::new(&RuleSet { hide: v(hide), read_only: v(read_only), ..Default::default() }).unwrap()
}

fn mount(rules: Rules, read_only: bool, ttl: Duration) -> Option<Mount> {
    mount_part("", rules, read_only, ttl)
}

fn mount_part(part: &str, rules: Rules, read_only: bool, ttl: Duration) -> Option<Mount> {
    static N: AtomicU32 = AtomicU32::new(0);
    // SAFETY: trivial getter.
    let root = unsafe { libc::geteuid() } == 0;
    let Ok(dev) = File::options().read(true).write(true).open("/dev/fuse") else {
        eprintln!("skipped: no /dev/fuse");
        return None;
    };
    if !root {
        eprintln!("skipped: not root");
        return None;
    }
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("banka-fs-{}-{n}", std::process::id()));
    fs::create_dir_all(dir.join("host")).unwrap();
    fs::create_dir_all(dir.join("mnt")).unwrap();
    let dir = dir.canonicalize().unwrap();
    let (host, mnt) = (dir.join("host"), dir.join("mnt"));
    let path = if part.is_empty() { host.clone() } else { host.join(part) };
    if !path.exists() {
        fs::write(&path, b"").unwrap();
    }
    let server = Server::new(ServerConfig {
        shares: vec![Share { name: "w".into(), path, read_only, rules }],
        guest_uid: 1000,
        guest_gid: 1000,
        cache_ttl: ttl,
    })
    .unwrap();
    let opts =
        format!("fd={},rootmode=40000,user_id=0,group_id=0,default_permissions,allow_other", dev.as_raw_fd());
    let (target, opts) = (CString::new(mnt.as_os_str().as_bytes()).unwrap(), CString::new(opts).unwrap());
    // SAFETY: valid C strings.
    let r = unsafe {
        let fuse = c"fuse".as_ptr();
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        libc::mount(fuse, target.as_ptr(), fuse, flags, opts.as_ptr().cast())
    };
    if r != 0 {
        eprintln!("skipped: cannot mount: {}", std::io::Error::last_os_error());
        return None;
    }
    let dev = Arc::new(dev);
    for _ in 0..4 {
        let (server, dev) = (server.clone(), dev.clone());
        std::thread::spawn(move || {
            let mut w = server.worker();
            let (mut i, mut o) = (vec![0u8; 2 << 20], vec![0u8; 2 << 20]);
            loop {
                let n = match (&*dev).read(&mut i) {
                    Ok(n) => n,
                    Err(e) if matches!(e.raw_os_error(), Some(libc::EINTR | libc::ENOENT)) => {
                        continue;
                    }
                    Err(_) => return,
                };
                let iov = |b: &mut [u8]| libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() };
                // SAFETY: both buffers are live and exclusively ours.
                let n = unsafe { server.handle(&mut w, &[iov(&mut i[..n])], &[iov(&mut o)]) };
                if n > 0 {
                    let _ = (&*dev).write(&o[..n]);
                }
            }
        });
    }
    let mnt = mnt.join("w");
    Some(Mount { dir, host, mnt, server })
}

impl Drop for Mount {
    fn drop(&mut self) {
        let t = CString::new(self.dir.join("mnt").as_os_str().as_bytes()).unwrap();
        // SAFETY: valid C string.
        unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) };
        let _ = fs::remove_dir_all(self.dir.join("host"));
        let _ = fs::remove_dir(self.dir.join("mnt"));
        let _ = fs::remove_dir(&self.dir);
    }
}

fn names(p: &Path) -> Vec<String> {
    let mut v: Vec<_> =
        fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn errno<T: std::fmt::Debug>(r: std::io::Result<T>) -> i32 {
    r.unwrap_err().raw_os_error().unwrap()
}

#[test]
fn everyday_operations() {
    let Some(m) = mount(rules(&[], &[]), false, Duration::from_secs(1)) else {
        return;
    };
    let p = |s: &str| m.mnt.join(s);
    fs::write(p("a"), b"hello").unwrap();
    assert_eq!(fs::read(m.host.join("a")).unwrap(), b"hello");
    assert_eq!(fs::read(p("a")).unwrap(), b"hello");
    fs::write(p("a"), b"hi").unwrap();
    assert_eq!(fs::read(m.host.join("a")).unwrap(), b"hi", "O_TRUNC must truncate");
    let meta = fs::metadata(p("a")).unwrap();
    assert_eq!((meta.uid(), meta.gid(), meta.len()), (1000, 1000, 2));

    File::options().append(true).open(p("a")).unwrap().write_all(b"!!").unwrap();
    assert_eq!(fs::read(p("a")).unwrap(), b"hi!!");

    fs::create_dir_all(p("d/e/f")).unwrap();
    fs::rename(p("a"), p("d/e/b")).unwrap();
    assert_eq!(names(&p("d/e")), ["b", "f"]);
    fs::hard_link(p("d/e/b"), p("d/link")).unwrap();
    assert_eq!(fs::metadata(p("d/link")).unwrap().nlink(), 2);
    symlink("e/b", p("d/sym")).unwrap();
    assert_eq!(fs::read(p("d/sym")).unwrap(), b"hi!!");
    fs::set_permissions(p("d/link"), fs::Permissions::from_mode(0o4755)).unwrap();
    let mode = fs::metadata(m.host.join("d/link")).unwrap().mode();
    assert_eq!(mode & 0o7777, 0o755, "setuid must not reach the host");
    std::os::unix::fs::chown(p("d/link"), Some(0), Some(0)).unwrap();

    let mut f = File::options().read(true).write(true).open(p("d/link")).unwrap();
    fs::remove_file(p("d/link")).unwrap();
    fs::remove_file(p("d/e/b")).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(b"ghost").unwrap();
    let mut s = String::new();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "ghost");
    assert_eq!(f.metadata().unwrap().nlink(), 0);
    f.set_len(1).unwrap();
    drop(f);
    fs::remove_dir_all(p("d")).unwrap();
    assert!(names(&m.host).is_empty());
}

#[test]
fn read_only_mode_file_is_writable_by_its_creator() {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(m) = mount(rules(&[], &[]), false, Duration::from_secs(1)) else {
        return;
    };
    let mut o = File::options();
    let mut f = o.write(true).create_new(true).mode(0o444).open(m.mnt.join("obj")).unwrap();
    f.write_all(b"blob").unwrap();
    f.sync_all().unwrap();
    drop(f);
    assert_eq!(fs::read(m.host.join("obj")).unwrap(), b"blob");
    assert_eq!(fs::metadata(m.host.join("obj")).unwrap().mode() & 0o777, 0o444);
}

fn descriptors(dir: &Path) -> (usize, usize) {
    let (mut all, mut writable) = (0, 0);
    for e in fs::read_dir("/proc/self/fd").unwrap().flatten() {
        if !fs::read_link(e.path()).is_ok_and(|t| t.starts_with(dir)) {
            continue;
        }
        let info =
            fs::read_to_string(e.path().to_str().unwrap().replace("/fd/", "/fdinfo/")).unwrap_or_default();
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:")).unwrap_or("0").trim();
        let flags = libc::c_int::from_str_radix(flags, 8).unwrap();
        all += 1;
        writable += usize::from(flags & libc::O_PATH == 0 && flags & libc::O_ACCMODE != libc::O_RDONLY);
    }
    (all, writable)
}

fn eventually(mut f: impl FnMut() -> bool) -> bool {
    (0..200).any(|_| {
        f() || {
            std::thread::sleep(Duration::from_millis(10));
            false
        }
    })
}

#[test]
fn closed_files_leave_no_descriptor() {
    let Some(m) = mount(rules(&[], &[]), false, Duration::from_secs(1)) else {
        return;
    };
    fs::write(m.host.join("old"), b"x").unwrap();
    fs::read(m.mnt.join("old")).unwrap();
    for i in 0..300 {
        fs::write(m.mnt.join(format!("f{i}")), b"x").unwrap();
    }
    fs::write(m.mnt.join("old"), b"y").unwrap();
    assert!(eventually(|| descriptors(&m.host).1 == 0), "{:?}", descriptors(&m.host));
    fs::copy("/bin/true", m.mnt.join("tool")).unwrap();
    fs::set_permissions(m.mnt.join("tool"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(eventually(|| std::process::Command::new(m.host.join("tool")).status().is_ok()));
}

#[test]
fn files_open_for_writing_keep_their_descriptor() {
    let Some(m) = mount(rules(&[], &["/fixed"]), false, Duration::from_secs(1)) else {
        return;
    };
    for f in ["f", "fixed"] {
        fs::write(m.host.join(f), b"abc").unwrap();
    }
    let f = File::options().write(true).open(m.mnt.join("f")).unwrap();
    assert_eq!(descriptors(&m.host).1, 1);
    f.write_all_at(b"X", 1).unwrap();
    assert_eq!(fs::read(m.host.join("f")).unwrap(), b"aXc");
    assert_eq!(errno(File::options().write(true).open(m.mnt.join("fixed"))), libc::EROFS);
}

#[test]
fn mapped_writes_to_an_append_only_file_stay_in_place() {
    let Some(m) = mount(rules(&[], &[]), false, Duration::from_millis(50)) else {
        return;
    };
    let mut o = File::options();
    let mut f = o.read(true).append(true).create_new(true).open(m.mnt.join("log")).unwrap();
    f.write_all(&[b'a'; 4096]).unwrap();
    // SAFETY: a mapping of a file that nobody truncates.
    unsafe {
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        let p = libc::mmap(std::ptr::null_mut(), 4096, prot, libc::MAP_SHARED, f.as_raw_fd(), 0);
        assert_ne!(p, libc::MAP_FAILED);
        p.cast::<u8>().write(b'Z');
        assert_eq!(libc::msync(p, 4096, libc::MS_SYNC), 0);
        libc::munmap(p, 4096);
    }
    let got = fs::read(m.host.join("log")).unwrap();
    assert_eq!((got.len(), got[0]), (4096, b'Z'));
    File::options().append(true).open(m.host.join("log")).unwrap().write_all(b"host").unwrap();
    f.write_all(b"guest").unwrap();
    assert_eq!(&fs::read(m.host.join("log")).unwrap()[4096..], b"hostguest");
}

#[test]
fn large_files_and_directories() {
    let Some(m) = mount(rules(&["hidden*"], &[]), false, Duration::from_secs(1)) else {
        return;
    };
    let data: Vec<u8> = (0..5_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    fs::write(m.mnt.join("big"), &data).unwrap();
    assert!(fs::read(m.host.join("big")).unwrap() == data);
    fs::copy(m.host.join("big"), m.host.join("big2")).unwrap();
    assert!(fs::read(m.mnt.join("big2")).unwrap() == data);
    let f = File::options().read(true).write(true).open(m.mnt.join("big2")).unwrap();
    f.write_all_at(b"xyz", 4_099_999).unwrap();
    let mut b = [0; 5];
    f.read_exact_at(&mut b, 4_099_998).unwrap();
    assert_eq!(b, [data[4_099_998], b'x', b'y', b'z', data[4_100_002]]);

    fs::create_dir(m.host.join("many")).unwrap();
    for i in 0..3000 {
        fs::write(m.host.join(format!("many/file-{i:05}")), b"").unwrap();
        fs::write(m.host.join(format!("many/hidden-{i:05}")), b"").unwrap();
    }
    let got = names(&m.mnt.join("many"));
    assert_eq!(got.len(), 3000);
    assert!(got.iter().all(|n| n.starts_with("file-")));
    let n = fs::read_dir(m.mnt.join("many"))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().metadata().unwrap().is_file())
        .count();
    assert_eq!(n, 3000);
}

#[test]
fn hidden_files_do_not_exist() {
    let hide: Vec<&str> = DEFAULT_HIDDEN.iter().copied().chain(["/conf/secret.yml", "vault/"]).collect();
    let Some(m) = mount(rules(&hide, &[]), false, Duration::from_millis(100)) else {
        return;
    };
    let h = |s: &str| m.host.join(s);
    let p = |s: &str| m.mnt.join(s);
    fs::create_dir_all(h("conf")).unwrap();
    fs::create_dir_all(h("vault/deep")).unwrap();
    for f in [".env", "conf/secret.yml", "vault/deep/k", ".env.example", "conf/ok"] {
        fs::write(h(f), b"s3cret").unwrap();
    }
    assert_eq!(names(&m.mnt), [".env.example", "conf"]);
    assert_eq!(names(&p("conf")), ["ok"]);
    for f in [".env", "conf/secret.yml", "vault", "vault/deep/k"] {
        assert_eq!(errno(fs::read(p(f))), libc::ENOENT, "{f}");
        assert_eq!(errno(fs::symlink_metadata(p(f))), libc::ENOENT, "{f}");
    }
    assert_eq!(errno(fs::write(p(".env"), b"x")), libc::EACCES);
    assert_eq!(errno(fs::create_dir(p("vault"))), libc::EACCES);
    assert_eq!(errno(symlink("x", p(".env"))), libc::EACCES);
    assert_eq!(errno(fs::rename(p("conf/ok"), p(".env"))), libc::EACCES);
    assert_eq!(errno(fs::rename(p(".env"), p("e"))), libc::ENOENT);
    assert_eq!(errno(fs::hard_link(p("conf/ok"), p("vault"))), libc::EACCES);
    assert_eq!(errno(fs::remove_file(p(".env"))), libc::ENOENT);
    assert_eq!(errno(fs::rename(p("conf"), p("conf2"))), libc::EACCES);
    assert_eq!(fs::remove_dir_all(p("conf")).unwrap_err().kind(), ErrorKind::DirectoryNotEmpty);
    assert_eq!(fs::read(h("conf/secret.yml")).unwrap(), b"s3cret");
    symlink("../.env", p("conf/l")).unwrap();
    assert_eq!(errno(fs::read(p("conf/l"))), libc::ENOENT);
    fs::write(h("conf/.env.local"), b"x").unwrap();
    assert_eq!(names(&p("conf")), ["l"]);
    fs::create_dir(h("free")).unwrap();
    fs::rename(h("conf"), h("free/conf")).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert!(fs::read(p("free/conf/secret.yml")).is_ok());
}

#[test]
fn protected_files() {
    let ro = ["/.git/config", "/.git/hooks/", "/.bankaignore"];
    let Some(m) = mount(rules(&[], &ro), false, Duration::from_millis(100)) else {
        return;
    };
    let h = |s: &str| m.host.join(s);
    let p = |s: &str| m.mnt.join(s);
    fs::create_dir_all(h(".git/hooks")).unwrap();
    fs::write(h(".git/config"), b"cfg").unwrap();
    fs::write(h(".git/hooks/pre-commit"), b"#!").unwrap();
    assert_eq!(fs::read(p(".git/config")).unwrap(), b"cfg");
    assert_eq!(fs::metadata(p(".git/config")).unwrap().mode() & 0o222, 0);
    let evil = || fs::write(p("evil"), b"evil").unwrap();
    evil();
    assert_eq!(errno(fs::write(p(".git/config"), b"x")), libc::EROFS);
    assert_eq!(errno(fs::rename(p("evil"), p(".git/config"))), libc::EROFS);
    assert_eq!(errno(fs::remove_file(p(".git/config"))), libc::EROFS);
    assert_eq!(errno(fs::hard_link(p(".git/config"), p("alias"))), libc::EROFS);
    assert_eq!(errno(fs::write(p(".git/hooks/post-merge"), b"x")), libc::EROFS);
    assert_eq!(errno(fs::set_permissions(p(".git/config"), fs::Permissions::from_mode(0o777))), libc::EROFS);
    assert_eq!(errno(fs::rename(p(".git"), p("git"))), libc::EACCES);
    assert_eq!(errno(fs::write(p(".bankaignore"), b"!.env")), libc::EROFS);
    fs::write(p(".git/HEAD"), b"ref").unwrap();
    assert_eq!(fs::read(h(".git/config")).unwrap(), b"cfg");
}

#[test]
fn read_only_share_and_live_rules() {
    let Some(m) = mount(rules(&[], &[]), true, Duration::from_millis(50)) else {
        return;
    };
    fs::write(m.host.join("f"), b"1").unwrap();
    assert_eq!(fs::read(m.mnt.join("f")).unwrap(), b"1");
    assert_eq!(errno(fs::write(m.mnt.join("f"), b"2")), libc::EROFS);
    assert_eq!(errno(fs::write(m.mnt.join("g"), b"2")), libc::EROFS);
    let open = File::open(m.mnt.join("f")).unwrap();
    m.server.set_rules(0, rules(&["f"], &[]));
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(errno(fs::read(m.mnt.join("f"))), libc::ENOENT);
    assert_eq!(errno(open.metadata()), libc::EACCES);
    m.server.set_rules(0, rules(&[], &[]));
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(fs::read(m.mnt.join("f")).unwrap(), b"1");
}

#[test]
fn host_changes_become_visible() {
    let Some(m) = mount(rules(&[], &[]), false, Duration::from_millis(50)) else {
        return;
    };
    fs::write(m.host.join("f"), b"old").unwrap();
    assert_eq!(fs::read(m.mnt.join("f")).unwrap(), b"old");
    fs::write(m.host.join("f"), b"newer").unwrap();
    fs::write(m.host.join("g"), b"").unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(fs::read(m.mnt.join("f")).unwrap(), b"newer");
    assert_eq!(names(&m.mnt), ["f", "g"]);
}

#[test]
fn hostile_requests_do_not_panic() {
    let dir = std::env::temp_dir().canonicalize().unwrap();
    let server = Server::new(ServerConfig {
        shares: vec![Share { name: "w".into(), path: dir, read_only: true, rules: rules(&[], &[]) }],
        guest_uid: 1000,
        guest_gid: 1000,
        cache_ttl: Duration::from_secs(1),
    })
    .unwrap();
    let mut w = server.worker();
    let mut out = vec![0u8; 8192];
    let mut seed = 0x1234_5678_9abc_def1_u64;
    let mut rnd = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for i in 0..200_000u32 {
        let mut req = vec![0u8; 40 + (rnd() % 120) as usize];
        req.iter_mut().skip(40).for_each(|b| *b = if rnd() % 3 == 0 { rnd() as u8 } else { 0 });
        req[4..8].copy_from_slice(&(i % 54).to_le_bytes());
        req[16..24].copy_from_slice(&(rnd() % 5).to_le_bytes());
        let cut = (rnd() % 200) as usize;
        let olen = (rnd() % 8192) as usize;
        let n = req.len().min(cut);
        let i = libc::iovec { iov_base: req.as_mut_ptr().cast(), iov_len: n };
        let o = libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: olen };
        // SAFETY: live, exclusively owned buffers.
        let n = unsafe { server.handle(&mut w, &[i], &[o]) };
        assert!(n <= olen);
    }
}

#[test]
fn verdicts_follow_files_that_the_host_moves() {
    let Some(m) = mount(rules(&["vault/"], &["/.git/config", "/fixed/"]), false, Duration::from_millis(20))
    else {
        return;
    };
    let h = |s: &str| m.host.join(s);
    let p = |s: &str| m.mnt.join(s);
    let settle = || std::thread::sleep(Duration::from_millis(40));
    for d in [".git", "fixed", "vault", "a"] {
        fs::create_dir(h(d)).unwrap();
    }

    fs::write(h("tmp"), b"good").unwrap();
    let f = File::options().write(true).open(p("tmp")).unwrap();
    fs::rename(h("tmp"), h(".git/config")).unwrap();
    settle();
    assert_eq!(errno(f.write_all_at(b"evil", 0)), libc::EROFS);
    assert_eq!(errno(f.set_len(0)), libc::EROFS);
    assert_eq!(fs::read(h(".git/config")).unwrap(), b"good");

    fs::write(h("fixed/f"), b"1").unwrap();
    assert_eq!(errno(fs::write(p("fixed/f"), b"2")), libc::EROFS);
    fs::rename(h("fixed/f"), h("f")).unwrap();
    settle();
    fs::write(p("f"), b"2").unwrap();

    fs::hard_link(h("f"), h("fixed/g")).unwrap();
    fs::metadata(p("fixed/g")).unwrap();
    settle();
    assert_eq!(errno(fs::write(p("f"), b"3")), libc::EROFS);
    fs::write(h("x"), b"1").unwrap();
    fs::metadata(p("x")).unwrap();
    fs::hard_link(h("x"), h("fixed/x")).unwrap();
    fs::remove_file(h("x")).unwrap();
    fs::metadata(p("fixed/x")).unwrap();
    settle();
    assert_eq!(errno(fs::write(p("fixed/x"), b"2")), libc::EROFS);

    fs::write(h("a/x"), b"before").unwrap();
    let (dir, file) = (File::open(p("a")).unwrap(), File::open(p("a/x")).unwrap());
    fs::rename(h("a"), h("vault/a")).unwrap();
    fs::write(h("vault/a/new"), b"secret").unwrap();
    fs::write(h("vault/a/x"), b"after!").unwrap();
    settle();
    let via = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    assert_eq!(errno(fs::read(via.join("new"))), libc::EACCES);
    assert_eq!(errno(fs::write(via.join("plant"), b"")), libc::EACCES);
    assert_eq!(errno(fs::read_dir(&via).and_then(|d| d.collect::<Result<Vec<_>, _>>())), libc::EACCES);
    assert_eq!(errno(file.metadata()), libc::EACCES);
}

#[test]
fn files_called_deleted() {
    let Some(m) = mount(rules(&["secret*"], &[]), false, Duration::from_millis(1)) else {
        return;
    };
    let p = |s: &str| m.mnt.join(s);
    fs::write(p("a (deleted)"), b"1").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    fs::write(p("a (deleted)"), b"2").unwrap();
    let f = File::options().read(true).write(true).open(p("a (deleted)")).unwrap();
    fs::remove_file(p("a (deleted)")).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    f.write_all_at(b"3", 0).unwrap();
    m.server.set_rules(0, rules(&["a*"], &[]));
    assert_eq!(errno(f.write_all_at(b"4", 0)), libc::EACCES);
}

#[test]
fn listings_follow_new_rules() {
    let Some(m) = mount(rules(&["b"], &[]), false, Duration::from_millis(20)) else {
        return;
    };
    for f in ["a", "b", "c"] {
        fs::write(m.host.join(f), b"").unwrap();
    }
    for _ in 0..3 {
        assert_eq!(names(&m.mnt), ["a", "c"]);
    }
    m.server.set_rules(0, rules(&["c"], &[]));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(names(&m.mnt), ["a", "b"]);
}

struct Unmount(CString);

impl Drop for Unmount {
    fn drop(&mut self) {
        // SAFETY: valid C string.
        unsafe { libc::umount2(self.0.as_ptr(), libc::MNT_DETACH) };
    }
}

#[test]
fn a_shared_file_may_be_replaced() {
    let Some(m) = mount_part("conf", rules(&[], &[]), false, Duration::from_millis(10)) else {
        return;
    };
    let bound = m.host.join("bound");
    fs::write(&bound, b"").unwrap();
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid C strings.
    let r = unsafe {
        let none = std::ptr::null();
        libc::mount(c(&m.mnt).as_ptr(), c(&bound).as_ptr(), none, libc::MS_BIND, none.cast())
    };
    assert_eq!(r, 0);
    let _unmount = Unmount(c(&bound));
    for text in ["one", "three", "seven"] {
        fs::write(m.host.join("tmp"), text).unwrap();
        fs::rename(m.host.join("tmp"), m.host.join("conf")).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(fs::read_to_string(&bound).unwrap(), text);
        fs::write(&bound, b"guest").unwrap();
        assert_eq!(fs::read(m.host.join("conf")).unwrap(), b"guest");
    }
}

#[test]
fn a_file_that_is_not_listed_is_not_found() {
    let Some(m) = mount(rules(&[], &[]), false, Duration::from_secs(60)) else {
        return;
    };
    fs::write(m.host.join("listed~1"), b"").unwrap();
    for _ in 0..2 {
        assert_eq!(names(&m.mnt), ["listed~1"]);
        fs::metadata(&m.mnt).unwrap();
    }
    fs::write(m.host.join("ENV~1"), b"").unwrap();
    assert!(m.mnt.join("ENV~1").exists());
    assert_eq!(names(&m.mnt), ["listed~1"]);

    let server = Server::new(ServerConfig {
        shares: vec![Share {
            name: "w".into(),
            path: m.mnt.clone(),
            read_only: false,
            rules: rules(&[], &[]),
        }],
        guest_uid: 1000,
        guest_gid: 1000,
        cache_ttl: Duration::from_secs(1),
    })
    .unwrap();
    let mut w = server.worker();
    let mut request = |op: u32, node: u64, name: &str| {
        let mut req = vec![0u8; 40];
        req[4..8].copy_from_slice(&op.to_le_bytes());
        req[16..24].copy_from_slice(&node.to_le_bytes());
        req.extend(name.bytes().chain([0]));
        let mut out = [0u8; 256];
        let i = libc::iovec { iov_base: req.as_mut_ptr().cast(), iov_len: req.len() };
        let o = libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: out.len() };
        // SAFETY: live, exclusively owned buffers.
        unsafe { server.handle(&mut w, &[i], &[o]) };
        let word = |at: usize| out[at..at + 8].try_into().unwrap();
        (i64::from_le_bytes(word(0)) >> 32, u64::from_le_bytes(word(16)))
    };
    const LOOKUP: u32 = 1;
    const UNLINK: u32 = 10;
    let (_, node) = request(LOOKUP, 1, "w");
    assert_ne!(request(LOOKUP, node, "listed~1").1, 0);
    assert_eq!(request(LOOKUP, node, "ENV~1"), (0, 0));
    assert_eq!(request(UNLINK, node, "ENV~1").0, -i64::from(libc::ENOENT));
}
