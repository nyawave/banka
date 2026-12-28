#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use banka_fs::{RuleSet, Rules, Server, ServerConfig, Share, Worker};
use banka_os::iovec;

pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const ENXIO: i32 = 6;
    pub const EACCES: i32 = 13;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const EINVAL: i32 = 22;
    pub const ENFILE: i32 = 23;
    pub const EROFS: i32 = 30;
    pub const ENOTEMPTY: i32 = 39;
    pub const EILSEQ: i32 = 84;
    pub const EOPNOTSUPP: i32 = 95;
    pub const ESTALE: i32 = 116;
}

pub const ROOT: u64 = 1;
pub const LOOKUP: u32 = 1;
pub const FORGET: u32 = 2;
pub const GETATTR: u32 = 3;
pub const SETATTR: u32 = 4;
pub const READLINK: u32 = 5;
pub const SYMLINK: u32 = 6;
pub const MKNOD: u32 = 8;
pub const LINK: u32 = 13;
pub const STATFS: u32 = 17;
pub const RELEASE: u32 = 18;
pub const FALLOCATE: u32 = 43;
pub const RENAME2: u32 = 45;
pub const LSEEK: u32 = 46;
pub const COPY_FILE_RANGE: u32 = 47;
pub const MKDIR: u32 = 9;
pub const UNLINK: u32 = 10;
pub const RMDIR: u32 = 11;
pub const RENAME: u32 = 12;
pub const READ: u32 = 15;
pub const WRITE: u32 = 16;
pub const FSYNC: u32 = 20;
pub const SYNCFS: u32 = 50;
pub const OPEN: u32 = 14;
pub const CREATE: u32 = 35;
pub const BATCH_FORGET: u32 = 42;
pub const READDIRPLUS: u32 = 44;

pub struct Dir(PathBuf);

impl Dir {
    pub fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = banka_os::canonicalize(&std::env::temp_dir()).unwrap();
        let dir = dir.join(format!("banka-fs-raw-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl std::ops::Deref for Dir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn rules(hide: &[&str], read_only: &[&str], only: &[&str]) -> Rules {
    let v = |s: &[&str]| s.iter().map(|s| s.to_string()).collect();
    Rules::new(&RuleSet { hide: v(hide), read_only: v(read_only), only: v(only), ..Default::default() })
        .unwrap()
}

pub fn serve(path: &Path, rules: Rules, read_only: bool) -> Arc<Server> {
    Server::new(ServerConfig {
        shares: vec![Share { name: "w".into(), path: path.into(), read_only, rules }],
        guest_uid: 1000,
        guest_gid: 1000,
        cache_ttl: Duration::from_secs(1),
    })
    .unwrap()
}

pub struct Guest {
    pub server: Arc<Server>,
    pub worker: Worker,
    out: Vec<u8>,
}

impl Guest {
    pub fn new(server: &Arc<Server>) -> (Self, u64) {
        let mut g = Self { server: server.clone(), worker: server.worker(), out: vec![0; (1 << 20) + 4096] };
        let root = g.lookup(ROOT, "w").unwrap();
        (g, root)
    }

    pub fn call(&mut self, op: u32, node: u64, body: &[&[u8]]) -> Result<Vec<u8>, i32> {
        let mut req = vec![0u8; 40];
        req[4..8].copy_from_slice(&op.to_le_bytes());
        req[16..24].copy_from_slice(&node.to_le_bytes());
        body.iter().for_each(|b| req.extend_from_slice(b));
        let i = iovec { iov_base: req.as_mut_ptr().cast(), iov_len: req.len() };
        let o = iovec { iov_base: self.out.as_mut_ptr().cast(), iov_len: self.out.len() };
        // SAFETY: live, exclusively owned buffers.
        let n = unsafe { self.server.handle(&mut self.worker, &[i], &[o]) };
        if n == 0 {
            return Ok(Vec::new());
        }
        match i32::from_le_bytes(self.out[4..8].try_into().unwrap()) {
            0 => Ok(self.out[16..n].to_vec()),
            e => Err(-e),
        }
    }

    pub fn lookup(&mut self, dir: u64, name: &str) -> Result<u64, i32> {
        match u64_at(&self.call(LOOKUP, dir, &[name.as_bytes(), b"\0"])?, 0) {
            0 => Err(errno::ENOENT),
            id => Ok(id),
        }
    }

    pub fn mkdir(&mut self, dir: u64, name: &str) -> Result<u64, i32> {
        let r = self.call(MKDIR, dir, &[&0o755u32.to_le_bytes(), &[0; 4], name.as_bytes(), b"\0"])?;
        Ok(u64_at(&r, 0))
    }

    pub fn create(&mut self, dir: u64, name: &str) -> Result<(u64, u64), i32> {
        self.create_with(dir, name, 0o102, 0o644)
    }

    pub fn create_with(&mut self, dir: u64, name: &str, flags: i32, mode: i32) -> Result<(u64, u64), i32> {
        let head = [flags, mode, 0, 0].map(i32::to_le_bytes).concat();
        let r = self.call(CREATE, dir, &[&head, name.as_bytes(), b"\0"])?;
        Ok((u64_at(&r, 0), u64_at(&r, 128)))
    }

    pub fn create_new(&mut self, dir: u64, name: &str, mode: i32) -> Result<(u64, u64), i32> {
        self.create_with(dir, name, 0o302, mode)
    }

    pub fn read(&mut self, node: u64) -> Result<Vec<u8>, i32> {
        self.call(READ, node, &[&[0; 16], &4096u32.to_le_bytes(), &[0; 20]])
    }

    pub fn write(&mut self, node: u64, fh: u64, data: &[u8]) -> Result<(), i32> {
        let head = [&fh.to_le_bytes()[..], &[0; 8], &(data.len() as u32).to_le_bytes(), &[0; 20]];
        self.call(WRITE, node, &[&head.concat(), data]).map(drop)
    }

    pub fn rename(&mut self, dir: u64, old: &str, new_dir: u64, new: &str) -> Result<(), i32> {
        let names = [old.as_bytes(), b"\0", new.as_bytes(), b"\0"].concat();
        self.call(RENAME, dir, &[&new_dir.to_le_bytes(), &names]).map(drop)
    }

    pub fn name(&mut self, op: u32, dir: u64, name: &str) -> Result<(), i32> {
        self.call(op, dir, &[name.as_bytes(), b"\0"]).map(drop)
    }
}

#[derive(Debug)]
pub struct Attr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub mtime: i64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
}

fn attr(b: &[u8]) -> Attr {
    let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    Attr {
        ino: u64_at(b, 0),
        size: u64_at(b, 8),
        blocks: u64_at(b, 16),
        mtime: u64_at(b, 32) as i64,
        mode: u32_at(60),
        nlink: u32_at(64),
        uid: u32_at(68),
    }
}

impl Guest {
    pub fn stat(&mut self, node: u64) -> Result<Attr, i32> {
        self.call(GETATTR, node, &[&[0; 16]]).map(|r| attr(&r[16..]))
    }

    fn set(&mut self, node: u64, valid: u32, at: usize, value: &[u8]) -> Result<Attr, i32> {
        let mut body = [0u8; 88];
        body[..4].copy_from_slice(&valid.to_le_bytes());
        body[at..at + value.len()].copy_from_slice(value);
        self.call(SETATTR, node, &[&body]).map(|r| attr(&r[16..]))
    }

    pub fn chmod(&mut self, node: u64, mode: u32) -> Result<Attr, i32> {
        self.set(node, 1, 68, &mode.to_le_bytes())
    }

    pub fn truncate(&mut self, node: u64, size: u64) -> Result<Attr, i32> {
        self.set(node, 1 << 3, 16, &size.to_le_bytes())
    }

    pub fn set_mtime(&mut self, node: u64, sec: i64) -> Result<Attr, i32> {
        self.set(node, 1 << 5, 40, &sec.to_le_bytes())
    }

    pub fn open(&mut self, node: u64, flags: u32) -> Result<u64, i32> {
        self.call(OPEN, node, &[&flags.to_le_bytes(), &[0; 4]]).map(|r| u64_at(&r, 0))
    }

    pub fn release(&mut self, node: u64, fh: u64) {
        self.call(RELEASE, node, &[&fh.to_le_bytes(), &[0; 16]]).unwrap();
    }

    pub fn read_at(&mut self, node: u64, fh: u64, off: u64, len: u32) -> Result<Vec<u8>, i32> {
        let head = [&fh.to_le_bytes()[..], &off.to_le_bytes(), &len.to_le_bytes(), &[0; 20]].concat();
        self.call(READ, node, &[&head])
    }

    pub fn create_or_open(&mut self, dir: u64, name: &str, truncate: bool) -> Result<(u64, u64), i32> {
        self.create_with(dir, name, if truncate { 0o1102 } else { 0o102 }, 0o644)
    }

    pub fn fallocate(&mut self, node: u64, fh: u64, mode: u64, off: u64, len: u64) -> Result<(), i32> {
        let body = [fh, off, len, mode].map(u64::to_le_bytes).concat();
        self.call(FALLOCATE, node, &[&body]).map(drop)
    }

    pub fn read_in_pieces(&mut self, node: u64, fh: u64, len: u32) -> Vec<u8> {
        let mut req = vec![0u8; 40];
        req[4..8].copy_from_slice(&READ.to_le_bytes());
        req[16..24].copy_from_slice(&node.to_le_bytes());
        req.extend_from_slice(&[&fh.to_le_bytes()[..], &[0; 8], &len.to_le_bytes(), &[0; 20]].concat());
        let input = iovec { iov_base: req.as_mut_ptr().cast(), iov_len: req.len() };
        let (head, body) = self.out.split_at_mut(16);
        let mut output = vec![iovec { iov_base: head.as_mut_ptr().cast(), iov_len: head.len() }];
        for page in body[..len as usize].chunks_mut(4096) {
            output.push(iovec { iov_base: page.as_mut_ptr().cast(), iov_len: page.len() });
        }
        // SAFETY: live, exclusively owned buffers.
        let n = unsafe { self.server.handle(&mut self.worker, &[input], &output) };
        assert_eq!(self.out[4..8], [0; 4]);
        self.out[16..n].to_vec()
    }

    pub fn write_at(&mut self, node: u64, fh: u64, off: u64, flags: u32, data: &[u8]) -> Result<(), i32> {
        let (f, o, l) = (fh.to_le_bytes(), off.to_le_bytes(), (data.len() as u32).to_le_bytes());
        let head = [&f[..], &o, &l, &[0; 12], &flags.to_le_bytes(), &[0; 4]].concat();
        self.call(WRITE, node, &[&head, data]).map(drop)
    }

    pub fn symlink(&mut self, dir: u64, name: &str, target: &str) -> Result<u64, i32> {
        let r = self.call(SYMLINK, dir, &[name.as_bytes(), b"\0", target.as_bytes(), b"\0"])?;
        Ok(u64_at(&r, 0))
    }

    pub fn readlink(&mut self, node: u64) -> Result<String, i32> {
        let target = self.call(READLINK, node, &[])?;
        assert_eq!(self.stat(node)?.size, target.len() as u64);
        Ok(String::from_utf8(target).unwrap())
    }

    pub fn mknod(&mut self, dir: u64, name: &str, mode: u32) -> Result<u64, i32> {
        let r = self.call(MKNOD, dir, &[&mode.to_le_bytes(), &[0; 12], name.as_bytes(), b"\0"])?;
        Ok(u64_at(&r, 0))
    }

    pub fn link(&mut self, node: u64, dir: u64, name: &str) -> Result<u64, i32> {
        let r = self.call(LINK, dir, &[&node.to_le_bytes(), name.as_bytes(), b"\0"])?;
        Ok(u64_at(&r, 0))
    }

    pub fn rename2(&mut self, dir: u64, old: &str, new: &str, flags: u32) -> Result<(), i32> {
        let names = [old.as_bytes(), b"\0", new.as_bytes(), b"\0"].concat();
        let head = [&dir.to_le_bytes()[..], &flags.to_le_bytes(), &[0; 4]].concat();
        self.call(RENAME2, dir, &[&head, &names]).map(drop)
    }

    pub fn list_part(&mut self, dir: u64, off: u64, size: u32) -> Vec<(String, u32, u64)> {
        self.entries(dir, off, size).into_iter().map(|(name, kind, off, _)| (name, kind, off)).collect()
    }

    pub fn entries(&mut self, dir: u64, off: u64, size: u32) -> Vec<(String, u32, u64, u64)> {
        let head = [&[0; 8][..], &off.to_le_bytes(), &size.to_le_bytes(), &[0; 20]].concat();
        let list = self.call(READDIRPLUS, dir, &[&head]).unwrap();
        let (mut e, mut part) = (&list[..], Vec::new());
        while !e.is_empty() {
            let len = u64_at(e, 144) as u32 as usize;
            let name = String::from_utf8_lossy(&e[152..152 + len]).into_owned();
            part.push((name, (u64_at(e, 144) >> 32) as u32, u64_at(e, 136), u64_at(e, 0)));
            e = &e[(152 + len).next_multiple_of(8)..];
        }
        part
    }

    pub fn list(&mut self, dir: u64, size: u32) -> Vec<(String, u32)> {
        let (mut all, mut off) = (Vec::new(), 0);
        loop {
            let part = self.list_part(dir, off, size);
            let Some(last) = part.last() else { return all };
            off = last.2;
            all.extend(part.into_iter().map(|(name, kind, _)| (name, kind)));
        }
    }

    pub fn names(&mut self, dir: u64) -> Vec<String> {
        let mut names: Vec<_> = self.list(dir, 4096).into_iter().map(|e| e.0).collect();
        names.retain(|n| n != "." && n != "..");
        names.sort();
        names
    }
}

pub fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
