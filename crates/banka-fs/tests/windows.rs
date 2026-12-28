#![cfg(windows)]

#[path = "common/cloud.rs"]
mod cloud;
mod common;

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt, symlink_dir, symlink_file};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use banka_fs::{Server, ServerConfig, Share};
use common::*;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, ImpersonateSelf, LookupPrivilegeValueW, SE_CREATE_SYMBOLIC_LINK_NAME,
    SE_PRIVILEGE_REMOVED, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, GetCompressedFileSizeW, GetShortPathNameW,
    MOVEFILE_REPLACE_EXISTING, MoveFileExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

fn wait() {
    std::thread::sleep(Duration::from_millis(12));
}

fn plain(dir: &Path) -> (Guest, u64) {
    Guest::new(&serve(dir, rules(&[], &[], &[]), false))
}

fn try_share(path: PathBuf) -> Option<String> {
    let shares = vec![Share { name: "w".into(), path, read_only: false, rules: rules(&[], &[], &[]) }];
    let cfg = ServerConfig { shares, guest_uid: 0, guest_gid: 0, cache_ttl: Duration::ZERO };
    Server::new(cfg).err().map(|e| format!("{e:#}"))
}

fn short_name(p: &Path) -> Option<String> {
    let mut buf = [0u16; 1000];
    // SAFETY: valid string and buffer.
    let len = unsafe { GetShortPathNameW(banka_os::wide(p).as_ptr(), buf.as_mut_ptr(), 1000) } as usize;
    let short = PathBuf::from(OsString::from_wide(&buf[..len]));
    let short = short.file_name()?.to_str()?.to_owned();
    (p.file_name()?.to_str()? != short).then_some(short)
}

#[test]
fn short_names_are_not_names() {
    let dir = Dir::new();
    fs::write(dir.join(".environment"), "s3cret").unwrap();
    fs::write(dir.join("a long name.txt"), "x").unwrap();
    let Some(short) = short_name(&dir.join(".environment")) else {
        println!("no short names here");
        return;
    };
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[".environment"], &[], &[]), false));
    assert_eq!(g.lookup(root, &short), Err(errno::ENOENT));
    assert_eq!(g.create(root, &short), Err(errno::EACCES));
    assert_eq!(g.mkdir(root, &short), Err(errno::EACCES));
    assert_eq!(g.name(UNLINK, root, &short), Err(errno::ENOENT));
    g.create(root, "mine").unwrap();
    assert_eq!(g.rename(root, "mine", root, &short), Err(errno::EACCES));
    assert_eq!(g.rename(root, &short, root, "x"), Err(errno::ENOENT));
    let short = short_name(&dir.join("a long name.txt")).unwrap();
    assert_eq!(g.lookup(root, &short), Err(errno::ENOENT));
    assert_eq!(fs::read(dir.join(".environment")).unwrap(), b"s3cret");
}

fn occupy_short_name(g: &mut Guest, root: u64) {
    g.create(root, "ENV~1").unwrap();
    g.create(root, "b").unwrap();
    assert_eq!(g.names(root), ["ENV~1", "b"]);
}

#[test]
fn short_names_of_later_files_are_not_names() {
    let dir = Dir::new();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[".env"], &[], &[]), false));
    occupy_short_name(&mut g, root);
    g.name(UNLINK, root, "ENV~1").unwrap();
    fs::write(dir.join(".env"), "s3cret").unwrap();
    println!(".env is {:?}", short_name(&dir.join(".env")));
    let list = g.entries(root, 1, 4096);
    assert!(list.iter().all(|e| e.0 != "ENV~1" || e.3 == 0), "{list:?}");
    assert!(list.iter().any(|e| e.0 == "b" && e.3 != 0), "{list:?}");
}

#[test]
fn a_file_may_keep_its_name_as_the_short_one() {
    let dir = Dir::new();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[".env"], &[], &[]), false));
    occupy_short_name(&mut g, root);
    let node = g.lookup(root, "ENV~1").unwrap();
    fs::rename(dir.join("ENV~1"), dir.join(".env")).unwrap();
    fs::write(dir.join(".env"), "s3cret").unwrap();
    println!(".env is {:?}", short_name(&dir.join(".env")));
    wait();
    assert_eq!(g.read(node), Err(errno::EACCES));
    let list = g.entries(root, 1, 4096);
    assert!(list.iter().all(|e| e.0 != "ENV~1" || e.3 == 0), "{list:?}");
}

#[test]
fn replaced_files_stay_listed() {
    let dir = Dir::new();
    for name in ["a", "b~", "c"] {
        fs::write(dir.join(name), "old").unwrap();
    }
    let (mut g, root) = plain(&dir);
    assert_eq!(g.names(root), ["a", "b~", "c"]);
    for name in ["a", "b~", "c"] {
        fs::write(dir.join("new"), "newer").unwrap();
        fs::rename(dir.join("new"), dir.join(name)).unwrap();
    }
    let list = g.entries(root, 2, 4096);
    assert_eq!(list.len(), 3, "{list:?}");
    for (name, _, _, node) in list {
        assert_eq!(g.read(node).unwrap(), b"newer", "{name}");
    }
}

#[test]
fn other_ways_to_say_a_name() {
    let dir = Dir::new();
    fs::write(dir.join(".env"), "s3cret").unwrap();
    fs::create_dir(dir.join("Größe")).unwrap();
    fs::create_dir(dir.join(".git")).unwrap();
    fs::write(dir.join(".git/config"), "x").unwrap();
    let hide = &[".env", "größe"];
    let (mut g, root) = Guest::new(&serve(&dir, rules(hide, &["/.git/config"], &[]), false));
    for name in
        [".ENV", ".env.", ".env ", ".env::$DATA", ".env:x", "GRÖßE", "größe", "größe::$INDEX_ALLOCATION"]
    {
        assert_eq!(g.lookup(root, name), Err(errno::ENOENT), "{name}");
    }
    assert_eq!(g.create(root, ".Env"), Err(errno::EACCES));
    assert_eq!(g.mkdir(root, "GRÖßE"), Err(errno::EACCES));
    let git = g.lookup(root, ".GIT").unwrap();
    for name in ["config", "CONFIG", "Config"] {
        let node = g.lookup(git, name).unwrap();
        assert_eq!(g.open(node, 1), Err(errno::EROFS), "{name}");
        assert_eq!(g.name(UNLINK, git, name), Err(errno::EROFS), "{name}");
    }
    for name in [".git:x", "config::$DATA", "x:.env"] {
        g.create(root, name).unwrap();
    }
    assert_eq!(fs::read_dir(&*dir).unwrap().count(), 6);
}

#[test]
fn every_linux_name_works() {
    let dir = Dir::new();
    let (mut g, root) = plain(&dir);
    let long = "ü".repeat(255);
    let names = [
        "a:b",
        "what?",
        "*",
        "<in>",
        "\"q\"",
        "a|b",
        "back\\slash",
        "tab\there",
        "dot.",
        "dots...",
        "space ",
        " ",
        "aux.js",
        "CON.txt",
        "COM1.log",
        "emoji 😀",
        "~",
        "x~1",
        &long,
    ];
    for name in names {
        let (node, fh) = g.create(root, name).unwrap();
        g.write(node, fh, name.as_bytes()).unwrap();
        g.release(node, fh);
        assert_eq!(g.lookup(root, name), Ok(node), "{name}");
        assert_eq!(g.read(node).unwrap(), name.as_bytes());
    }
    let mut sorted = names.map(String::from);
    sorted.sort();
    assert_eq!(g.names(root), sorted);
    for name in names {
        let to = if name == long { "short".into() } else { format!("d {name}") };
        g.rename(root, name, root, &to).unwrap();
        g.name(UNLINK, root, &to).unwrap();
    }
    assert_eq!(fs::read_dir(&*dir).unwrap().count(), 0);
    for name in ["nul", "CON", "Com1", "aux"] {
        assert_eq!(g.create(root, name), Err(errno::EINVAL), "{name}");
        assert_eq!(g.mkdir(root, name), Err(errno::EINVAL), "{name}");
        assert_eq!(g.lookup(root, name), Err(errno::ENOENT), "{name}");
    }
    assert_eq!(g.create(root, "a\u{f03a}b"), Err(errno::EILSEQ));
}

#[test]
fn odd_names_from_the_host() {
    let dir = Dir::new();
    let verbatim = |name: &[u16]| {
        let mut p = OsString::from(r"\\?\");
        p.push(&*dir);
        p.push(r"\");
        p.push(OsString::from_wide(name));
        p
    };
    let half: Vec<u16> = "half ".encode_utf16().chain([0xd83d]).collect();
    fs::write(verbatim(&half), "half").unwrap();
    for name in ["dot.", "nul", "a\u{f03a}b"] {
        fs::write(verbatim(&name.encode_utf16().collect::<Vec<_>>()), name).unwrap();
    }
    let (mut g, root) = plain(&dir);
    let names = g.names(root);
    for name in ["dot.", "nul", "a:b"] {
        assert!(names.contains(&name.to_string()), "{names:?}");
        let node = g.lookup(root, name).unwrap();
        assert!(!g.read(node).unwrap().is_empty());
        if name != "nul" {
            assert_eq!(g.create_new(root, name, 0o644), Err(errno::EEXIST), "{name}");
        }
        g.name(UNLINK, root, name).unwrap();
    }
    let raw = [&b"half \xed\xa0\xbd"[..], b"\0"].concat();
    let node = u64_at(&g.call(LOOKUP, root, &[&raw]).unwrap(), 0);
    assert_eq!(g.read(node).unwrap(), b"half");
    g.call(UNLINK, root, &[&raw]).unwrap();
    assert_eq!(g.names(root), [""; 0]);
}

#[test]
fn case_is_ignored_and_can_be_changed() {
    let dir = Dir::new();
    fs::write(dir.join("readme"), "x").unwrap();
    let (mut g, root) = plain(&dir);
    let node = g.lookup(root, "readme").unwrap();
    let other = g.lookup(root, "README").unwrap();
    assert_ne!(node, other);
    assert_ne!(g.stat(node).unwrap().ino, g.stat(other).unwrap().ino);
    assert_eq!(g.read(other).unwrap(), b"x");
    assert_eq!(g.create_new(root, "ReadMe", 0o644), Err(errno::EEXIST));
    g.rename(root, "readme", root, "README").unwrap();
    assert_eq!(g.names(root), ["README"]);
    assert_eq!(g.lookup(root, "README"), Ok(node));
    assert_eq!(g.lookup(root, "readme"), Ok(other));
    g.rename2(root, "README", "Readme", 1).unwrap();
    assert_eq!(g.names(root), ["Readme"]);
    g.create(root, "new").unwrap();
    g.rename(root, "new", root, "README").unwrap();
    assert_eq!(g.names(root), ["README"]);
    g.name(UNLINK, root, "readme").unwrap();
    assert_eq!(g.names(root), [""; 0]);
}

#[test]
fn directories_may_distinguish_case() {
    let dir = Dir::new();
    let sub = dir.join("sub");
    fs::create_dir(&sub).unwrap();
    let done = Command::new("fsutil").args(["file", "setCaseSensitiveInfo"]).arg(&sub).arg("enable").output();
    if !done.is_ok_and(|o| o.status.success()) {
        println!("not supported here");
        return;
    }
    let (mut g, root) = plain(&dir);
    let sub = g.lookup(root, "sub").unwrap();
    let names = ["MAKEFILE", "Makefile", "makefile"];
    for name in names {
        let (node, fh) = g.create_new(sub, name, 0o644).unwrap();
        g.write(node, fh, name.as_bytes()).unwrap();
    }
    for name in names {
        let node = g.lookup(sub, name).unwrap();
        assert_eq!(g.read(node).unwrap(), name.as_bytes());
    }
    assert_eq!(g.lookup(sub, "MakeFile"), Err(errno::ENOENT));
    assert_eq!(g.names(sub), names);
}

fn junction(link: &Path, target: &Path) {
    let done = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
    assert!(done.status.success(), "{done:?}");
}

#[test]
fn nothing_leads_out_of_the_share() {
    let dir = Dir::new();
    let outside = dir.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), "s3cret").unwrap();
    let share = dir.join("share");
    fs::create_dir(&share).unwrap();
    junction(&share.join("j"), &outside);
    let native = symlink_dir(&outside, share.join("d")).is_ok()
        && symlink_file(outside.join("secret"), share.join("f")).is_ok();
    let (mut g, root) = plain(&share);
    let out = outside.to_str().unwrap().replace('\\', "/");
    let out = format!("/{}{}", out[..1].to_lowercase(), &out[2..]);
    let links = [("j", out.clone()), ("d", out.clone()), ("f", format!("{out}/secret"))];
    for (name, target) in &links[..if native { 3 } else { 1 }] {
        let node = g.lookup(root, name).unwrap();
        assert_eq!(g.stat(node).unwrap().mode, 0o120777);
        assert_eq!(g.readlink(node).unwrap(), *target);
        assert_eq!(g.lookup(node, "secret"), Err(errno::ENOTDIR));
        assert!(g.read(node).is_err());
        assert!(g.create(node, "x").is_err());
        assert!(g.open(node, 1).is_err());
        assert_eq!(g.name(RMDIR, root, name), Err(errno::ENOTDIR));
    }
    assert!(g.list(root, 4096).iter().filter(|e| e.0 != "." && e.0 != "..").all(|e| e.1 == 10));
    let sub = g.mkdir(root, "sub").unwrap();
    fs::remove_dir(share.join("sub")).unwrap();
    junction(&share.join("sub"), &outside);
    wait();
    assert!(g.lookup(sub, "secret").is_err());
    assert!(g.create(sub, "x").is_err());
    g.name(UNLINK, root, "j").unwrap();
    assert!(!share.join("j").exists());
    g.symlink(root, "new", "x").unwrap();
    g.rename(root, "new", root, "sub").unwrap();
    let node = g.lookup(root, "sub").unwrap();
    assert_eq!(g.readlink(node).unwrap(), "x");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    junction(&dir.join("j2"), &outside);
    assert!(try_share(dir.join("j2")).is_some());
}

#[test]
fn links_do_not_tell_what_is_hidden() {
    let dir = Dir::new();
    fs::create_dir_all(dir.join("vault/sub")).unwrap();
    fs::write(dir.join("vault/sub/f"), "").unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&["vault/"], &[], &[]), false));
    for (i, target) in ["vault", "vault/sub", "VAULT/sub/f", "nothing"].into_iter().enumerate() {
        let name = format!("l{i}");
        g.symlink(root, &name, target).unwrap();
        assert!(fs::read_link(dir.join(&name)).is_err(), "{target}");
        assert_eq!(fs::symlink_metadata(dir.join(&name)).unwrap().file_attributes() & 0x10, 0, "{target}");
    }
}

#[test]
fn only_what_can_be_replaced_is() {
    let dir = Dir::new();
    fs::create_dir(dir.join("target")).unwrap();
    junction(&dir.join("link"), &dir.join("target"));
    let (mut g, root) = plain(&dir);
    for d in ["d", "empty", "full"] {
        g.mkdir(root, d).unwrap();
    }
    fs::write(dir.join("full/x"), "x").unwrap();
    g.create(root, "f").unwrap();
    assert_eq!(g.rename(root, "d", root, "link"), Err(errno::ENOTDIR));
    assert_eq!(g.rename(root, "d", root, "f"), Err(errno::ENOTDIR));
    assert_eq!(g.rename(root, "f", root, "d"), Err(errno::EISDIR));
    assert_eq!(g.rename(root, "link", root, "d"), Err(errno::EISDIR));
    assert_eq!(g.rename(root, "d", root, "full"), Err(errno::ENOTEMPTY));
    assert_eq!(g.names(root), ["d", "empty", "f", "full", "link", "target"]);
    g.rename(root, "d", root, "empty").unwrap();
    let theirs = fs::File::options()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join("link"))
        .unwrap();
    g.rename(root, "f", root, "link").unwrap();
    drop(theirs);
    assert_eq!(g.names(root), ["empty", "full", "link", "target"]);
    assert!(dir.join("link").is_file());
}

#[test]
fn symlinks_say_what_the_guest_said() {
    symlinks();
}

#[test]
fn symlinks_without_the_privilege() {
    let mut all = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
    let mut token = null_mut();
    // SAFETY: valid pointers. The token is a copy that only this thread uses, which ends soon.
    unsafe {
        assert_ne!(ImpersonateSelf(SecurityImpersonation), 0);
        assert_ne!(OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, 1, &mut token), 0);
        let id = &mut all.Privileges[0].Luid;
        assert_ne!(LookupPrivilegeValueW(null(), SE_CREATE_SYMBOLIC_LINK_NAME, id), 0);
        all.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
        assert_ne!(AdjustTokenPrivileges(token, 0, &all, 0, null_mut(), null_mut()), 0);
        CloseHandle(token);
    }
    symlinks();
}

fn symlinks() {
    let dir = Dir::new();
    fs::create_dir_all(dir.join("lib/sub")).unwrap();
    fs::write(dir.join("lib/x.js"), "x").unwrap();
    let (mut g, root) = plain(&dir);
    let bin = g.mkdir(root, "bin").unwrap();
    let targets = [
        ("file", "../lib/x.js"),
        ("dir", "../lib/sub"),
        ("up", ".."),
        ("gone", "nowhere"),
        ("abs", "/usr/bin/env"),
        ("dotted", "./../lib/x.js"),
        ("odd", "a\\b:c"),
        ("out", "../../secret"),
    ];
    for (name, target) in targets {
        let node = g.symlink(bin, name, target).unwrap();
        assert_eq!(g.readlink(node).unwrap(), target);
        assert_eq!(g.lookup(bin, name), Ok(node));
        assert_eq!(g.stat(node).unwrap().mode, 0o120777);
    }
    let may = symlink_file("lib/x.js", dir.join("probe")).is_ok();
    let native = |name| fs::read_link(dir.join("bin").join(name)).is_ok();
    println!("may create symlinks: {may}");
    assert_eq!([native("file"), native("dir"), native("up")], [may; 3]);
    assert!(!native("abs"));
    if may {
        assert_eq!(fs::read(dir.join("bin/file")).unwrap(), b"x");
        assert!(fs::metadata(dir.join("bin/dir")).unwrap().is_dir());
        assert!(fs::read_dir(dir.join("bin/up")).unwrap().count() > 0);
    }
    for name in ["gone", "abs", "dotted", "odd", "out"] {
        let link = dir.join("bin").join(name);
        let meta = fs::symlink_metadata(&link).unwrap();
        assert_ne!(meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        assert!(fs::read(link).is_err());
    }
    for (name, _) in targets {
        g.name(UNLINK, bin, name).unwrap();
    }
    assert!(dir.join("lib/sub").exists() && dir.join("lib/x.js").exists());
}

#[test]
fn sockets_and_pipes() {
    const FIFO: u32 = 0o010000;
    const SOCK: u32 = 0o140000;
    let dir = Dir::new();
    let (mut g, root) = plain(&dir);
    for (name, kind) in [("pipe", FIFO), ("sock", SOCK)] {
        let node = g.mknod(root, name, kind | 0o600).unwrap();
        assert_eq!(g.stat(node).unwrap().mode, kind | 0o600);
        for op in [FSYNC, SYNCFS, OPEN, READ, WRITE] {
            assert_eq!(g.call(op, node, &[&[1; 64]]), Err(errno::EINVAL), "{op}");
        }
    }
    let list = g.list(root, 4096);
    assert!(list.contains(&("pipe".into(), 1)) && list.contains(&("sock".into(), 12)), "{list:?}");
    g.name(UNLINK, root, "pipe").unwrap();
    g.rename(root, "sock", root, "s").unwrap();
    g.name(UNLINK, root, "s").unwrap();
    assert_eq!(g.mknod(root, "tty", 0o020600), Err(errno::EPERM));
}

#[test]
fn hard_links() {
    let dir = Dir::new();
    let share = dir.join("share");
    fs::create_dir_all(share.join("config")).unwrap();
    fs::write(share.join("config/secret"), "s3cret").unwrap();
    fs::write(share.join("a"), "a").unwrap();
    fs::write(dir.join("store"), "store").unwrap();
    fs::hard_link(dir.join("store"), share.join("dep")).unwrap();
    let (mut g, root) = Guest::new(&serve(&share, rules(&["secret"], &["/locked"], &[]), false));
    let dep = g.lookup(root, "dep").unwrap();
    assert_eq!(g.stat(dep).unwrap().nlink, 2);
    assert_eq!(g.read(dep).unwrap(), b"store");
    let fh = g.open(dep, 1).unwrap();
    g.release(dep, fh);
    fs::remove_file(share.join("dep")).unwrap();
    wait();
    assert!(g.read(dep).is_err());
    assert!(g.open(dep, 1).is_err());
    let a = g.lookup(root, "a").unwrap();
    assert_eq!(g.link(a, root, "b"), Ok(a));
    assert_eq!(g.link(a, root, "b"), Err(errno::EEXIST));
    g.name(UNLINK, root, "a").unwrap();
    wait();
    assert_eq!(g.read(a).unwrap(), b"a");
    assert_eq!(g.stat(a).unwrap().nlink, 1);
    fs::remove_file(share.join("config/secret")).unwrap();
    fs::hard_link(share.join("b"), share.join("config/secret")).unwrap();
    wait();
    assert_eq!(g.read(a).unwrap(), b"a");
    fs::remove_file(share.join("b")).unwrap();
    wait();
    assert_eq!(g.read(a), Err(errno::EACCES));
    fs::write(share.join("open"), "x").unwrap();
    fs::hard_link(share.join("open"), share.join("locked")).unwrap();
    let open = g.lookup(root, "open").unwrap();
    assert_eq!(g.open(open, 1), Err(errno::EROFS));
    assert_eq!(g.chmod(open, 0o600).map(drop), Err(errno::EROFS));
}

#[test]
fn protected_by_another_name() {
    let dir = Dir::new();
    fs::write(dir.join("locked"), "locked").unwrap();
    fs::hard_link(dir.join("locked"), dir.join("open")).unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&[], &["/locked"], &[]), false));
    let open = g.lookup(root, "open").unwrap();
    assert_eq!(g.open(open, 1), Err(errno::EROFS));
    assert_eq!(g.write_at(open, 0, 0, 0, b"x"), Err(errno::EROFS));
    assert_eq!(g.fallocate(open, 0, 0, 0, 100), Err(errno::EROFS));
    assert_eq!(g.truncate(open, 0).map(drop), Err(errno::EROFS));
    let from = g.create(root, "from").unwrap().0;
    let body = [0, 0, open, 0, 0, 4096, 0].map(u64::to_le_bytes).concat();
    assert_eq!(g.call(COPY_FILE_RANGE, from, &[&body]), Err(errno::EROFS));
    assert_eq!(g.create_or_open(root, "open", false), Err(errno::EROFS));
    assert_eq!(g.create_or_open(root, "open", true), Err(errno::EROFS));
    assert_eq!(fs::read(dir.join("locked")).unwrap(), b"locked");
    g.name(UNLINK, root, "open").unwrap();
    let (node, fh) = g.create_or_open(root, "open", true).unwrap();
    g.write(node, fh, b"new").unwrap();
    assert_eq!(fs::read(dir.join("locked")).unwrap(), b"locked");
}

fn replace(from: &Path, to: &Path) {
    let (from, to) = (banka_os::wide(from), banka_os::wide(to));
    // SAFETY: valid strings.
    let done = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    assert_ne!(done, 0, "{}", std::io::Error::last_os_error());
}

fn alone(p: &Path) -> std::io::Result<fs::File> {
    fs::File::options().read(true).share_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(p)
}

#[test]
fn others_can_do_what_they_want() {
    let dir = Dir::new();
    fs::create_dir_all(dir.join("a/b")).unwrap();
    let file = dir.join("a/b/big");
    fs::write(&file, vec![7u8; 3 << 20]).unwrap();
    let (mut g, root) = plain(&dir);
    let a = g.lookup(root, "a").unwrap();
    let b = g.lookup(a, "b").unwrap();
    let node = g.lookup(b, "big").unwrap();
    let fh = g.open(node, 0).unwrap();
    let reads = |g: &mut Guest| {
        wait();
        for off in [0, 65536, 1 << 20] {
            assert!(g.read_at(node, fh, off, 65536).unwrap() == [7; 65536]);
        }
    };
    reads(&mut g);
    drop(alone(&file).unwrap());
    reads(&mut g);
    fs::rename(dir.join("a"), dir.join("a2")).unwrap();
    reads(&mut g);
    assert!(g.lookup(b, "big").is_ok());
    assert_eq!(g.lookup(root, "a2"), Ok(a));
    let file = dir.join("a2/b/big");
    fs::rename(&file, dir.join("moved")).unwrap();
    reads(&mut g);
    fs::rename(dir.join("moved"), &file).unwrap();
    reads(&mut g);
    fs::write(dir.join("tmp"), "new").unwrap();
    let start = Instant::now();
    replace(&dir.join("tmp"), &file);
    println!("replaced after {:?}", start.elapsed());
    let now = g.lookup(b, "big").unwrap();
    assert_ne!(now, node);
    assert_eq!(g.read(now).unwrap(), b"new");
    wait();
    assert!(g.read_at(node, fh, 0, 4096).is_err());
    g.release(node, fh);
    fs::remove_dir_all(dir.join("a2")).unwrap();
    assert_eq!(g.lookup(root, "a2"), Err(errno::ENOENT));
}

#[test]
fn files_moved_out_of_sight() {
    let dir = Dir::new();
    fs::create_dir_all(dir.join("drafts")).unwrap();
    fs::create_dir_all(dir.join("vault")).unwrap();
    fs::write(dir.join("drafts/x"), "draft").unwrap();
    let (mut g, root) = Guest::new(&serve(&dir, rules(&["/vault/"], &[], &[]), false));
    let drafts = g.lookup(root, "drafts").unwrap();
    let node = g.lookup(drafts, "x").unwrap();
    let fh = g.open(node, 2).unwrap();
    assert_eq!(g.read_at(node, fh, 0, 100).unwrap(), b"draft");
    std::thread::sleep(Duration::from_secs(4));
    fs::rename(dir.join("drafts/x"), dir.join("vault/x")).unwrap();
    fs::remove_dir(dir.join("drafts")).unwrap();
    fs::write(dir.join("vault/x"), "s3cret").unwrap();
    wait();
    assert_eq!(g.read_at(node, fh, 0, 100), Err(errno::EACCES));
    assert_eq!(g.write_at(node, fh, 0, 0, b"mine"), Err(errno::EACCES));
    assert_eq!(g.read(node), Err(errno::EACCES));
    assert_eq!(g.stat(node).map(drop), Err(errno::EACCES));
    assert_eq!(fs::read(dir.join("vault/x")).unwrap(), b"s3cret");
}

#[test]
fn open_files_are_limited() {
    let dir = Dir::new();
    fs::write(dir.join("f"), "x").unwrap();
    let (mut g, root) = plain(&dir);
    let node = g.lookup(root, "f").unwrap();
    let mut all = Vec::new();
    let error = loop {
        match g.open(node, 0) {
            Ok(fh) => all.push(fh),
            Err(e) => break e,
        }
        assert!(all.len() < 1 << 20);
    };
    println!("{} files open", all.len());
    assert_eq!(error, errno::ENFILE);
    assert_eq!(g.create(root, "g"), Err(errno::ENFILE));
    assert!(!dir.join("g").exists());
    all.into_iter().for_each(|fh| g.release(node, fh));
    assert_eq!(g.read(node).unwrap(), b"x");
}

#[test]
fn files_in_use_elsewhere() {
    let dir = Dir::new();
    fs::write(dir.join("f"), "x").unwrap();
    let (mut g, root) = plain(&dir);
    let node = g.lookup(root, "f").unwrap();
    let theirs = alone(&dir.join("f")).unwrap();
    let late = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        drop(theirs);
    });
    assert_eq!(g.read(node).unwrap(), b"x");
    late.join().unwrap();
    let theirs = alone(&dir.join("f")).unwrap();
    assert_eq!(g.read(node), Err(errno::EBUSY));
    assert_eq!(g.name(UNLINK, root, "f"), Err(errno::EBUSY));
    assert_eq!(g.stat(node).unwrap().size, 1);
    drop(theirs);
    let theirs = fs::File::open(dir.join("f")).unwrap();
    g.create(root, "g").unwrap();
    g.rename(root, "g", root, "f").unwrap();
    drop(theirs);
    g.name(UNLINK, root, "f").unwrap();
}

#[test]
fn deleted_files_stay_open() {
    let dir = Dir::new();
    let big = vec![5u8; 1 << 20];
    for name in ["r", "w", "small", "x"] {
        fs::write(dir.join(name), &big).unwrap();
    }
    let (mut g, root) = plain(&dir);
    let r = g.lookup(root, "r").unwrap();
    let reader = g.open(r, 0).unwrap();
    g.read_at(r, reader, 0, 4096).unwrap();
    let small = g.lookup(root, "small").unwrap();
    let never_read = g.open(small, 0).unwrap();
    let w = g.lookup(root, "w").unwrap();
    let writer = g.open(w, 2).unwrap();
    let start = Instant::now();
    g.name(UNLINK, root, "r").unwrap();
    g.name(UNLINK, root, "w").unwrap();
    g.rename(root, "x", root, "small").unwrap();
    assert!(start.elapsed() < Duration::from_millis(400), "{:?}", start.elapsed());
    wait();
    assert_eq!(g.names(root), ["small"]);
    assert_eq!(fs::read_dir(&*dir).unwrap().count(), 1);
    assert_eq!(g.read_at(r, reader, 4096, 4096).unwrap(), [5; 4096]);
    assert_eq!(g.stat(r).unwrap().nlink, 0);
    assert_eq!(g.read_at(small, never_read, 0, 4096).unwrap(), [5; 4096]);
    g.write_at(w, writer, 0, 0, b"temporary").unwrap();
    assert_eq!(g.read_at(w, writer, 0, 9).unwrap(), b"temporary");
    assert_eq!(g.truncate(w, 5).map(|s| s.size), Ok(5));
    for (node, fh) in [(r, reader), (small, never_read), (w, writer)] {
        g.release(node, fh);
    }
    wait();
    assert!(g.read(r).is_err());
}

#[test]
fn listing_while_deleting() {
    let dir = Dir::new();
    for i in 0..3000 {
        fs::write(dir.join(format!("file {i}")), "").unwrap();
    }
    let server = serve(&dir, rules(&[], &[], &[]), false);
    let (mut g, mut root) = Guest::new(&server);
    let (mut off, mut seen) = (0, 0);
    for round in 0.. {
        let part = g.list_part(root, off, 32 << 10);
        let Some(last) = part.last() else { break };
        off = last.2;
        for (name, ..) in part.iter().filter(|e| e.0 != "." && e.0 != "..") {
            g.name(UNLINK, root, name).unwrap();
            seen += 1;
        }
        if round == 3 {
            std::thread::sleep(Duration::from_secs(12));
            (g, root) = Guest::new(&server);
        }
    }
    assert_eq!(seen, 3000);
    assert_eq!(fs::read_dir(&*dir).unwrap().count(), 0);
}

#[test]
fn nothing_stays_open() {
    let dir = Dir::new();
    let sub = dir.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("f"), vec![1; 1 << 20]).unwrap();
    let (mut g, root) = plain(&dir);
    let node = g.lookup(root, "sub").unwrap();
    let f = g.lookup(node, "f").unwrap();
    let fh = g.open(f, 0).unwrap();
    g.read_at(f, fh, 0, 4096).unwrap();
    g.release(f, fh);
    g.names(node);
    drop(alone(&sub.join("f")).unwrap());
    let start = Instant::now();
    while alone(&sub).is_err() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("closed after {:?}", start.elapsed());
    assert!(g.lookup(node, "f").is_ok());
}

#[test]
fn modes_stay() {
    let dir = Dir::new();
    fs::write(dir.join("theirs"), "x").unwrap();
    let (mut g, root) = plain(&dir);
    let (node, fh) = g.create_new(root, "script", 0o755).unwrap();
    g.release(node, fh);
    assert_eq!(g.stat(node).unwrap().mode, 0o100755);
    assert_eq!(g.chmod(node, 0o640).unwrap().mode, 0o100640);
    let (object, fh) = g.create_new(root, "object", 0o444).unwrap();
    g.write(object, fh, b"content").unwrap();
    g.release(object, fh);
    let sub = g.mkdir(root, "sub").unwrap();
    assert_eq!(g.chmod(sub, 0o2700).unwrap().mode, 0o42700);
    let (mut g, root) = plain(&dir);
    let mode = |g: &mut Guest, name| {
        let node = g.lookup(root, name).unwrap();
        let st = g.stat(node).unwrap();
        assert_eq!(st.uid, 1000);
        (node, st.mode)
    };
    assert_eq!(mode(&mut g, "script").1, 0o100640);
    assert_eq!(mode(&mut g, "sub").1, 0o42700);
    let (object, m) = mode(&mut g, "object");
    assert_eq!(m, 0o100444);
    assert_ne!(fs::metadata(dir.join("object")).unwrap().file_attributes() & FILE_ATTRIBUTE_READONLY, 0);
    assert_eq!(g.open(object, 1), Err(errno::EACCES));
    let (theirs, m) = mode(&mut g, "theirs");
    assert_eq!(m, 0o100755);
    let mut perm = fs::metadata(dir.join("theirs")).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(dir.join("theirs"), perm).unwrap();
    assert_eq!(g.stat(theirs).unwrap().mode, 0o100555);
    assert_eq!(g.chmod(theirs, 0o755).unwrap().mode, 0o100755);
    assert_eq!(g.chmod(theirs, 0o400).unwrap().mode, 0o100400);
    g.rename(root, "script", root, "object").unwrap();
    g.name(UNLINK, root, "theirs").unwrap();
}

#[test]
fn times() {
    let dir = Dir::new();
    let (mut g, root) = plain(&dir);
    let (node, fh) = g.create(root, "f").unwrap();
    g.write(node, fh, b"x").unwrap();
    assert_eq!(g.set_mtime(node, 1_000_000_000).unwrap().mtime, 1_000_000_000);
    g.write(node, fh, b"y").unwrap();
    assert!(g.stat(node).unwrap().mtime > 1_700_000_000);
    g.set_mtime(node, 1_000_000_000).unwrap();
    g.release(node, fh);
    assert_eq!(g.stat(node).unwrap().mtime, 1_000_000_000);
    assert_eq!(g.set_mtime(node, -5).unwrap().mtime, -5);
}

#[test]
fn content() {
    const APPEND: u32 = 0o2000;
    let dir = Dir::new();
    let (mut g, root) = plain(&dir);
    let (node, fh) = g.create(root, "log").unwrap();
    for i in 0..10 {
        g.write_at(node, fh, 0, APPEND, format!("line {i}\n").as_bytes()).unwrap();
    }
    assert_eq!(fs::read(dir.join("log")).unwrap().len(), 70);
    assert_eq!(g.read_at(node, fh, 65, 4096).unwrap(), b"ne 9\n");
    assert_eq!(g.read_at(node, fh, 70, 4096).unwrap(), b"");
    assert_eq!(g.read_at(node, fh, 7000, 4096).unwrap(), b"");
    let reader = g.open(node, 0).unwrap();
    for fh in [fh, reader] {
        g.call(FSYNC, node, &[&fh.to_le_bytes(), &[0; 8]]).unwrap();
        g.call(FSYNC, node, &[&fh.to_le_bytes(), &[1, 0, 0, 0, 0, 0, 0, 0]]).unwrap();
    }
    let data: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    g.write_at(node, fh, 0, 0, &data).unwrap();
    assert!(g.read_in_pieces(node, reader, 1 << 20) == data);
    assert_eq!(g.truncate(node, 10).unwrap().size, 10);
    assert_eq!(g.read(node).unwrap(), &data[..10]);
}

#[test]
fn holes() {
    const BIG: u64 = 1 << 30;
    let dir = Dir::new();
    let (mut g, root) = plain(&dir);
    let (node, fh) = g.create(root, "disk").unwrap();
    g.write_at(node, fh, BIG, 0, &[1; 65536]).unwrap();
    let st = g.stat(node).unwrap();
    assert_eq!(st.size, BIG + 65536);
    assert!(st.blocks < 4096, "{}", st.blocks);
    let seek = |g: &mut Guest, off: u64, whence: u32| {
        let body = [&fh.to_le_bytes()[..], &off.to_le_bytes(), &whence.to_le_bytes(), &[0; 4]].concat();
        g.call(LSEEK, node, &[&body]).map(|r| u64_at(&r, 0))
    };
    assert_eq!(seek(&mut g, 0, 3), Ok(BIG));
    assert_eq!(seek(&mut g, 5, 4), Ok(5));
    assert_eq!(seek(&mut g, BIG, 4), Ok(BIG + 65536));
    assert_eq!(seek(&mut g, BIG + 65536, 3), Err(errno::ENXIO));
    g.fallocate(node, fh, 0, 0, 1 << 20).unwrap();
    let _ = g.fallocate(node, fh, 1, 0, 1 << 20);
    assert_eq!(g.stat(node).unwrap().size, BIG + 65536);
    assert_eq!(g.read_at(node, fh, BIG, 4096).unwrap(), [1; 4096]);
    g.fallocate(node, fh, 3, BIG, 65536).unwrap();
    assert_eq!(g.read_at(node, fh, BIG, 4096).unwrap(), [0; 4096]);
    assert_eq!(seek(&mut g, 0, 3), Err(errno::ENXIO));
    g.fallocate(node, fh, 0, BIG, 1 << 20).unwrap();
    assert_eq!(g.stat(node).unwrap().size, BIG + (1 << 20));
    let meta = fs::metadata(dir.join("disk")).unwrap();
    assert_ne!(meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE, 0);
    fs::write(dir.join("tiny"), "x").unwrap();
    let tiny = g.lookup(root, "tiny").unwrap();
    assert!(g.stat(tiny).unwrap().blocks > 0);
}

#[test]
fn copies_share_blocks_where_possible() {
    let dir = Dir::new();
    let data: Vec<u8> = (0..1_000_000).map(|i| (i % 251) as u8).collect();
    fs::write(dir.join("from"), &data).unwrap();
    let (mut g, root) = plain(&dir);
    let from = g.lookup(root, "from").unwrap();
    let (to, fh) = g.create(root, "to").unwrap();
    let body = [0, 0, to, fh, 0, 1 << 20, 0].map(u64::to_le_bytes).concat();
    match g.call(COPY_FILE_RANGE, from, &[&body]) {
        Ok(r) => {
            println!("shared");
            assert_eq!(u64_at(&r, 0), data.len() as u64);
            assert!(fs::read(dir.join("to")).unwrap() == data);
        }
        Err(e) => assert_eq!(e, errno::EOPNOTSUPP),
    }
    let st = g.call(STATFS, root, &[]).unwrap();
    assert!(u64_at(&st, 0) > u64_at(&st, 8) && u64_at(&st, 8) > 0);
}

#[test]
fn compressed_files_are_files() {
    let dir = Dir::new();
    let file = dir.join("lib.dll");
    let data = vec![b'x'; 1 << 20];
    fs::write(&file, &data).unwrap();
    Command::new("compact").args(["/c", "/exe:xpress4k"]).arg(&file).output().unwrap();
    let mut high = 0;
    // SAFETY: valid string and pointer.
    let size = unsafe { GetCompressedFileSizeW(banka_os::wide(&file).as_ptr(), &mut high) };
    println!("compressed to {size}");
    let (mut g, root) = plain(&dir);
    let node = g.lookup(root, "lib.dll").unwrap();
    let st = g.stat(node).unwrap();
    assert_eq!((st.mode, st.size, st.blocks), (0o100755, 1 << 20, 2048));
    let fh = g.open(node, 0).unwrap();
    assert!(g.read_at(node, fh, 0, 1 << 20).unwrap() == data);
    let fh = g.open(node, 1).unwrap();
    g.write_at(node, fh, 0, 0, b"y").unwrap();
    assert_eq!(fs::read(&file).unwrap()[..2], *b"yx");
}

#[test]
fn files_in_the_cloud_are_files() {
    let dir = Dir::new();
    let _cloud = match cloud::Cloud::new(&dir, "report.txt", 100_000) {
        Ok(c) => c,
        Err(e) => {
            println!("not supported here: {e}");
            return;
        }
    };
    let (mut g, root) = plain(&dir);
    assert!(g.list(root, 4096).contains(&("report.txt".into(), 8)));
    let node = g.lookup(root, "report.txt").unwrap();
    let st = g.stat(node).unwrap();
    assert_eq!((st.mode, st.size), (0o100755, 100_000));
    assert!(st.blocks >= 195);
    let fh = g.open(node, 0).unwrap();
    assert_eq!(g.read_at(node, fh, 50_000, 4096).unwrap(), [cloud::BYTE; 4096]);
    let writer = g.open(node, 1).unwrap();
    g.write_at(node, writer, 0, 0, b"mine").unwrap();
    assert_eq!(fs::read(dir.join("report.txt")).unwrap()[..5], *b"minec");
    g.release(node, writer);
    let (new, _) = g.create(root, "new.txt").unwrap();
    g.chmod(new, 0o600).unwrap();
    g.name(UNLINK, root, "report.txt").unwrap();
    assert_eq!(g.names(root), ["new.txt"]);
}

#[test]
fn only_local_drives() {
    let dir = Dir::new();
    let text = dir.to_str().unwrap().replacen(':', "$", 1);
    for path in [format!(r"\\localhost\{text}"), r"\\.\pipe".into(), "relative".into(), r"C:\nowhere".into()]
    {
        println!("{}", try_share(path.into()).unwrap());
    }
}
