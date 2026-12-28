use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use banka_os::iovec;

use crate::abi::{self, Args, IN_HEADER, OUT_HEADER, Put, ROOT_ID, init, op, setattr};
use crate::host::{self, File, FileId, Location, Name, Node, Res, SetTime, Stat, Thread, Time};
use crate::linux;
use crate::rules::{Access, Rules};

const MAX_IO: u32 = 1 << 20;
const MAX_HANDLES: usize = 1 << 18;
const MAX_ARGS: usize = 9 << 10;
const MAX_FORGET: u32 = MAX_IO / 16;
const PINNED: u64 = 1 << 62;
/// How long a verdict about a file may be used, in milliseconds.
///
/// It depends on where the file is, and nobody tells us when the host moves one. So for this
/// long the guest can go on reading or writing a file that was just moved to where it must
/// not. It could have done the same right before the move, so little is gained by looking up
/// the path for every single request. Changes to a file's metadata or name do look.
const VERDICT_TTL: u64 = 5;

pub struct Share {
    pub name: String,
    pub path: PathBuf,
    pub read_only: bool,
    pub rules: Rules,
}

pub struct ServerConfig {
    pub shares: Vec<Share>,
    pub guest_uid: u32,
    pub guest_gid: u32,
    pub cache_ttl: Duration,
}

struct ShareState {
    name: CString,
    path: PathBuf,
    read_only: bool,
    rules: RwLock<Arc<Rules>>,
    /// Held while a name is checked and then created or removed, exclusively by renames.
    /// Otherwise a directory could become `.git` between check and creation of `config`.
    names: RwLock<()>,
    /// Counts changes of `rules`; increased afterwards.
    epoch: AtomicU64,
    root: u64,
}

struct Snapshot {
    rules: Arc<Rules>,
    since: Since,
}

#[derive(Clone, Copy, Default)]
struct Since {
    epoch: u64,
    /// In milliseconds. Taken before looking, so a slow request does not make old news fresh.
    time: u64,
}

struct Verdict(AtomicU64);

impl Verdict {
    const EPOCH: u64 = (1 << 22) - 1;

    fn new(access: Access, since: Since) -> Self {
        Self(AtomicU64::new(Self::pack(access, since)))
    }

    fn pack(access: Access, since: Since) -> u64 {
        since.time << 24 | (since.epoch & Self::EPOCH) << 2 | access as u64
    }

    fn set(&self, access: Access, since: Since) {
        self.0.store(Self::pack(access, since), Ordering::Relaxed);
    }

    fn last(&self) -> Access {
        match self.0.load(Ordering::Relaxed) & 3 {
            v if v == Access::Full as u64 => Access::Full,
            v if v == Access::ReadOnly as u64 => Access::ReadOnly,
            _ => Access::Hidden,
        }
    }

    fn fresh(&self, epoch: u64, now: u64) -> bool {
        let v = self.0.load(Ordering::Relaxed);
        v >> 2 & Self::EPOCH == epoch & Self::EPOCH && now.saturating_sub(v >> 24) < VERDICT_TTL
    }
}

type Key = (usize, FileId);

struct Inode {
    node: Node,
    key: Key,
    is_dir: bool,
    is_file: bool,
    verdict: Verdict,
    /// One more than the epoch in which the guest found the file by a protected name. That need
    /// not be the one that `node` stands for.
    protected: AtomicU64,
    unlinked: AtomicBool,
    refs: AtomicU64,
    generation: u64,
}

struct Handle {
    file: File,
    key: Key,
    readable: bool,
    writable: bool,
}

#[derive(Default)]
struct Table {
    slots: Vec<Option<Arc<Inode>>>,
    free: Vec<u64>,
    by_key: HashMap<Key, u64>,
    generation: u64,
}

pub struct Server {
    shares: Vec<ShareState>,
    table: RwLock<Table>,
    handles: Mutex<HashMap<u64, Arc<Handle>>>,
    next_handle: AtomicU64,
    devices: RwLock<Vec<u64>>,
    fd_count: AtomicUsize,
    fd_limit: usize,
    host_uid: u32,
    host_gids: Vec<u32>,
    guest_uid: u32,
    guest_gid: u32,
    ttl: Duration,
    started: Instant,
}

pub struct Worker {
    thread: Thread,
    args: Vec<u8>,
    reply: Vec<u8>,
    iov: Vec<iovec>,
    last_read: Option<(Key, File)>,
}

// SAFETY: `iov` is scratch space, empty of meaning between requests.
unsafe impl Send for Worker {}

struct Request<'a> {
    opcode: u32,
    node: u64,
    args: Args<'a>,
    input: &'a [iovec],
    output: &'a [iovec],
}

enum Reply {
    Body,
    Data(usize),
    None,
}

fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}
fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}
fn lock<T>(l: &Mutex<T>) -> MutexGuard<'_, T> {
    l.lock().unwrap_or_else(PoisonError::into_inner)
}

fn component(name: &CStr) -> Res<Name<'_>> {
    match name.to_bytes() {
        b"" | b"." | b".." => Err(linux::EINVAL),
        n if n.contains(&b'/') => Err(linux::EINVAL),
        _ => Name::new(name),
    }
}

/// # Safety
/// `iov` must describe valid memory.
unsafe fn slice_iov(iov: &[iovec], mut skip: usize, mut len: usize, out: &mut Vec<iovec>) {
    for v in iov {
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let n = (v.iov_len - skip).min(len);
        if n == 0 {
            break;
        }
        // SAFETY: `skip` is within this buffer.
        let base = unsafe { v.iov_base.cast::<u8>().add(skip) }.cast();
        out.push(iovec { iov_base: base, iov_len: n });
        len -= n;
        skip = 0;
    }
}

/// # Safety
/// `iov` must describe valid memory that does not overlap `src`.
unsafe fn scatter(iov: &[iovec], mut src: &[u8]) -> usize {
    let mut done = 0;
    for v in iov {
        let n = v.iov_len.min(src.len());
        // SAFETY: guaranteed by the caller.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), v.iov_base.cast(), n) };
        src = &src[n..];
        done += n;
    }
    done
}

impl Server {
    pub fn new(cfg: ServerConfig) -> Result<Arc<Self>> {
        let (host_uid, host_gids) = host::owner();
        let mut server = Self {
            shares: Vec::new(),
            table: RwLock::default(),
            handles: Mutex::default(),
            next_handle: AtomicU64::new(1),
            devices: RwLock::default(),
            fd_count: AtomicUsize::new(0),
            fd_limit: host::max_files(),
            host_uid,
            host_gids,
            guest_uid: cfg.guest_uid,
            guest_gid: cfg.guest_gid,
            ttl: cfg.cache_ttl,
            started: Instant::now(),
        };
        for (i, s) in cfg.shares.into_iter().enumerate() {
            let name = CString::new(s.name)?;
            ensure!(component(&name).is_ok(), "bad share name {name:?}");
            let (node, st) = Node::root(&s.path)?;
            ensure!(
                st.is_dir() || st.is_file(),
                "{} is neither a directory nor a regular file",
                s.path.display()
            );
            let (root, inode) = server.insert(node, &st, i, Access::Full, Since::default());
            inode.refs.store(PINNED, Ordering::Relaxed);
            server.shares.push(ShareState {
                name,
                path: s.path,
                read_only: s.read_only,
                rules: RwLock::new(Arc::new(s.rules)),
                names: RwLock::default(),
                epoch: AtomicU64::new(0),
                root,
            });
        }
        Ok(Arc::new(server))
    }

    pub fn worker(&self) -> Worker {
        Worker {
            thread: Thread::new(),
            args: Vec::with_capacity(MAX_ARGS),
            reply: Vec::with_capacity(4096),
            iov: Vec::with_capacity(64),
            last_read: None,
        }
    }

    pub fn set_rules(&self, share: usize, rules: Rules) {
        if let Some(s) = self.shares.get(share) {
            *write(&s.rules) = Arc::new(rules);
            s.epoch.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn insert(&self, node: Node, st: &Stat, share: usize, access: Access, since: Since) -> (u64, Arc<Inode>) {
        let key = (share, st.id);
        let find = |t: &Table| {
            let id = *t.by_key.get(&key)?;
            Some((id, t.slots[(id - ROOT_ID - 1) as usize].clone()?))
        };
        let meet = |inode: &Inode| {
            inode.refs.fetch_add(1, Ordering::Relaxed);
            // With several hard links, one protected name protects the file.
            let only_name = st.nlink == 1 || inode.is_dir;
            match access {
                Access::ReadOnly => inode.protected.store(since.epoch + 1, Ordering::Relaxed),
                Access::Full if only_name => inode.protected.store(0, Ordering::Relaxed),
                Access::Full if inode.protected.load(Ordering::Relaxed) == since.epoch + 1 => return,
                _ => {}
            }
            inode.verdict.set(access, since);
        };
        let outdated = |i: &Inode| i.unlinked.load(Ordering::Relaxed) || i.verdict.last() == Access::Hidden;
        {
            let t = read(&self.table);
            if let Some((id, inode)) = find(&t)
                && !outdated(&inode)
            {
                meet(&inode);
                return (id, inode);
            }
        }
        let mut t = write(&self.table);
        let found = find(&t);
        if let Some((id, inode)) = &found
            && !outdated(inode)
        {
            meet(inode);
            return (*id, inode.clone());
        }
        let known = found.as_ref().map(|(_, i)| i);
        let generation = known.map_or(t.generation + 1, |i| i.generation);
        t.generation = t.generation.max(generation);
        let inode = Arc::new(Inode {
            node,
            key,
            is_dir: st.is_dir(),
            is_file: st.is_file(),
            verdict: Verdict::new(access, since),
            protected: AtomicU64::new(known.map_or(0, |i| i.protected.load(Ordering::Relaxed))),
            unlinked: AtomicBool::new(false),
            refs: AtomicU64::new(known.map_or(0, |i| i.refs.load(Ordering::Relaxed))),
            generation,
        });
        meet(&inode);
        let id = found.map(|(id, _)| id).unwrap_or_else(|| {
            self.fd_count.fetch_add(1, Ordering::Relaxed);
            t.free.pop().unwrap_or_else(|| {
                t.slots.push(None);
                t.slots.len() as u64 + ROOT_ID
            })
        });
        t.slots[(id - ROOT_ID - 1) as usize] = Some(inode.clone());
        t.by_key.insert(key, id);
        (id, inode)
    }

    fn get(&self, id: u64) -> Res<Arc<Inode>> {
        let slot = id.checked_sub(ROOT_ID + 1).ok_or(linux::EINVAL)?;
        let inode = read(&self.table).slots.get(slot as usize).and_then(Clone::clone).ok_or(linux::ESTALE)?;
        let access = self.access(&inode);
        if inode.is_file
            && (access == Access::Hidden || inode.unlinked.load(Ordering::Relaxed))
            && let Some(inode) = self.reopen_root(id, &inode)
        {
            return Ok(inode);
        }
        if access == Access::Hidden { Err(linux::EACCES) } else { Ok(inode) }
    }

    /// Editors replace files instead of changing them. If `id` is a file that is shared by
    /// itself, makes it stand for the one that has the name now.
    fn reopen_root(&self, id: u64, old: &Inode) -> Option<Arc<Inode>> {
        let share = self.shares.get(old.key.0).filter(|s| s.root == id)?;
        let since = self.rules(old.key.0).since;
        // Fails if the guest has replaced a directory on the way with a symlink through another
        // share.
        let (node, st) = Node::root(&share.path).ok().filter(|(_, st)| st.is_file())?;
        let inode = Arc::new(Inode {
            node,
            key: (old.key.0, st.id),
            is_dir: false,
            is_file: true,
            verdict: Verdict::new(Access::Full, since),
            protected: AtomicU64::new(0),
            unlinked: AtomicBool::new(false),
            refs: AtomicU64::new(PINNED),
            generation: old.generation,
        });
        let mut t = write(&self.table);
        let slot = &mut t.slots[(id - ROOT_ID - 1) as usize];
        let replaced = slot.replace(inode.clone());
        if let Some(r) = &replaced {
            t.by_key.remove(&r.key);
        }
        t.by_key.insert(inode.key, id);
        drop(t);
        Some(inode)
    }

    fn forget(&self, list: impl Iterator<Item = (u64, u64)>) {
        let mut dropped = Vec::new();
        let mut t = write(&self.table);
        for (id, n) in list {
            let Some(slot) = id.checked_sub(ROOT_ID + 1).map(|s| s as usize) else {
                continue;
            };
            let Some(Some(inode)) = t.slots.get(slot) else {
                continue;
            };
            let refs = inode.refs.load(Ordering::Relaxed);
            if refs >= PINNED {
                continue;
            }
            let left = refs.saturating_sub(n);
            inode.refs.store(left, Ordering::Relaxed);
            if left == 0 {
                let key = inode.key;
                t.by_key.remove(&key);
                dropped.extend(t.slots[slot].take());
                t.free.push(id);
                self.fd_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
        drop(t);
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn rules(&self, share: usize) -> Snapshot {
        let s = &self.shares[share];
        let since = Since { epoch: s.epoch.load(Ordering::SeqCst), time: self.now() };
        Snapshot { rules: read(&s.rules).clone(), since }
    }

    fn locate(&self, inode: &Inode) -> Res<(PathBuf, Access)> {
        let Snapshot { rules, since } = self.rules(inode.key.0);
        let visible = |p: &Path| rules.access_deep(p, inode.is_dir) != Access::Hidden;
        let find = || {
            let share = &self.shares[inode.key.0].path;
            let Location { path, unlinked } = inode.node.location(share, inode.key.1, &visible)?;
            inode.unlinked.store(unlinked, Ordering::Relaxed);
            path.ok_or(linux::EACCES)
        };
        let path = find();
        let access = match &path {
            Ok(p) => match rules.access_deep(p, inode.is_dir) {
                Access::Full if inode.protected.load(Ordering::Relaxed) == since.epoch + 1 => {
                    Access::ReadOnly
                }
                access => access,
            },
            Err(_) => Access::Hidden,
        };
        inode.verdict.set(access, since);
        if access == Access::Hidden { Err(path.err().unwrap_or(linux::EACCES)) } else { Ok((path?, access)) }
    }

    fn access(&self, inode: &Inode) -> Access {
        let Some(share) = self.shares.get(inode.key.0) else { return Access::Full };
        if !inode.verdict.fresh(share.epoch.load(Ordering::SeqCst), self.now()) {
            return self.locate(inode).map_or(Access::Hidden, |(_, access)| access);
        }
        inode.verdict.last()
    }

    fn writable(&self, inode: &Inode) -> Res<()> {
        let ro = self.shares[inode.key.0].read_only || self.access(inode) != Access::Full;
        if ro { Err(linux::EROFS) } else { Ok(()) }
    }

    fn surely_writable(&self, inode: &Inode) -> Res<()> {
        let (_, access) = self.locate(inode)?;
        let share = &self.shares[inode.key.0];
        if share.read_only || access != Access::Full {
            return Err(linux::EROFS);
        }
        self.others_writable(inode.key.0, &inode.node.other_paths(&share.path)?)
    }

    fn others_writable(&self, share: usize, paths: &[PathBuf]) -> Res<()> {
        let rules = &self.rules(share).rules;
        let free = paths.iter().all(|p| rules.access_deep(p, false) == Access::Full);
        if free { Ok(()) } else { Err(linux::EROFS) }
    }

    /// To be held from before [`may_change`](Self::may_change) until the change is made.
    fn names(&self, dir: &Inode) -> RwLockReadGuard<'_, ()> {
        read(&self.shares[dir.key.0].names)
    }

    fn may_change_listed(&self, dir: &Inode, name: &OsStr, is_dir: bool) -> Res<PathBuf> {
        if !dir.is_dir {
            return Err(linux::ENOTDIR);
        }
        let (parent, dir_access) = self.locate(dir)?;
        let path = parent.join(name);
        // Hidden comes first: the caller may have to pretend that the file is missing.
        match self.rules(dir.key.0).rules.access_new(&path, is_dir) {
            Access::Hidden => Err(linux::EACCES),
            Access::Full if dir_access == Access::Full && !self.shares[dir.key.0].read_only => Ok(path),
            _ => Err(linux::EROFS),
        }
    }

    fn may_change(&self, dir: &Inode, name: &Name<'_>, is_dir: bool) -> Res<PathBuf> {
        let path = self.may_change_listed(dir, name.as_os(), is_dir)?;
        let allowed = |listed: &OsStr| self.may_change_listed(dir, listed, is_dir).is_ok();
        if dir.node.is_alias(name, &allowed)? { Err(linux::EACCES) } else { Ok(path) }
    }

    fn create_new<T>(
        &self,
        dir: &Inode,
        name: &Name<'_>,
        is_dir: bool,
        create: impl FnOnce(PathBuf) -> Res<T>,
    ) -> Res<T> {
        let path = self.may_change_listed(dir, name.as_os(), is_dir)?;
        match create(path) {
            // The guest must not learn that there is a file which it cannot see. With `--only`, one
            // may be hidden under a name that is free for directories.
            Err(linux::EEXIST) => match self.may_remove(dir, name) {
                Err(linux::ENOENT) => Err(linux::EACCES),
                _ => Err(linux::EEXIST),
            },
            r => r,
        }
    }

    fn may_remove(&self, dir: &Inode, name: &Name<'_>) -> Res<(PathBuf, Stat)> {
        let (node, st) = dir.node.child(name)?.ok_or(linux::ENOENT)?;
        match self.may_change_listed(dir, node.listed(name), st.is_dir()) {
            Ok(path) => Ok((path, st)),
            Err(linux::EACCES) => Err(linux::ENOENT),
            Err(e) => Err(e),
        }
    }

    /// Moving a directory must not change what the rules say about anything inside, or
    /// `mv config cfg` would reveal `/config/secret.yml`.
    fn may_move_tree(&self, dir: &Inode, name: &Name<'_>, from: &Path, to: &Path) -> Res<()> {
        let rules = self.rules(dir.key.0).rules;
        if !rules.depends_on_location(from) && !rules.depends_on_location(to) {
            return Ok(());
        }
        dir.node.walk(name, &mut |below, is_dir| {
            let verdict = |base: &Path| rules.access_deep(&base.join(below), is_dir);
            let before = verdict(from);
            if before == verdict(to) { Ok(before != Access::Hidden) } else { Err(linux::EACCES) }
        })
    }

    fn put_attr(&self, out: &mut Vec<u8>, st: &Stat, inode: Option<&Inode>) {
        let dev = {
            let known = read(&self.devices).iter().position(|d| *d == st.dev);
            known.unwrap_or_else(|| {
                let mut d = write(&self.devices);
                d.iter().position(|d| *d == st.dev).unwrap_or_else(|| {
                    d.push(st.dev);
                    d.len() - 1
                })
            })
        };
        let mut mode = st.mode;
        if inode.is_some_and(|i| self.writable(i).is_err()) {
            mode &= !0o222;
        }
        // Linux caches listings until the time of the directory changes. New rules change them too.
        let mtime_nsec = match inode {
            Some(i) if i.is_dir => {
                let epoch = self.shares[i.key.0].epoch.load(Ordering::Relaxed);
                ((u64::from(st.mtime.nsec) + epoch) % 1_000_000_000) as u32
            }
            _ => st.mtime.nsec,
        };
        let uid = if st.uid == self.host_uid { self.guest_uid } else { 65534 };
        let gid = if self.host_gids.contains(&st.gid) { self.guest_gid } else { 65534 };
        out.u64(st.ino ^ (dev as u64) << 48);
        out.u64(st.size);
        out.u64(st.blocks);
        out.u64(st.atime.sec as u64);
        out.u64(st.mtime.sec as u64);
        out.u64(st.ctime.sec as u64);
        out.u32(st.atime.nsec);
        out.u32(mtime_nsec);
        out.u32(st.ctime.nsec);
        out.u32(mode);
        out.u32(st.nlink);
        out.u32(uid);
        out.u32(gid);
        out.u32(st.rdev);
        out.u32(st.blksize);
        out.u32(0);
    }

    fn put_entry(&self, out: &mut Vec<u8>, id: u64, inode: &Inode, st: &Stat) {
        out.u64(id);
        out.u64(inode.generation);
        out.u64(self.ttl.as_secs());
        out.u64(self.ttl.as_secs());
        out.u32(self.ttl.subsec_nanos());
        out.u32(self.ttl.subsec_nanos());
        self.put_attr(out, st, Some(inode));
    }

    fn put_negative(&self, out: &mut Vec<u8>) {
        out.u64(0);
        out.u64(0);
        out.u64(self.ttl.as_secs());
        out.u64(0);
        out.u32(self.ttl.subsec_nanos());
        out.resize(128, 0);
    }

    fn put_attr_reply(&self, out: &mut Vec<u8>, st: &Stat, inode: Option<&Inode>) {
        out.u64(self.ttl.as_secs());
        out.u32(self.ttl.subsec_nanos());
        out.u32(0);
        self.put_attr(out, st, inode);
    }

    /// # Safety
    /// The buffers must be valid for reads (`input`) and writes (`output`). They may change
    /// concurrently.
    pub unsafe fn handle(&self, w: &mut Worker, input: &[iovec], output: &[iovec]) -> usize {
        w.thread.begin();
        // Take a private copy of everything except bulk data, so that nothing can change
        // between check and use.
        let mut args = std::mem::take(&mut w.args);
        args.clear();
        for v in input {
            let n = v.iov_len.min(MAX_ARGS - args.len());
            let at = args.len();
            args.resize(at + n, 0);
            // SAFETY: valid per the contract; `args` is ours.
            unsafe { std::ptr::copy_nonoverlapping(v.iov_base.cast(), args[at..].as_mut_ptr(), n) };
            if args.len() == MAX_ARGS {
                break;
            }
        }
        w.reply.clear();
        // SAFETY: same contract.
        let len = unsafe { self.dispatch(w, &args, input, output) };
        w.args = args;
        len
    }

    /// # Safety
    /// See [`Server::handle`].
    unsafe fn dispatch(&self, w: &mut Worker, args: &[u8], input: &[iovec], output: &[iovec]) -> usize {
        let mut a = Args(args);
        let header = (|| {
            let _len = a.u32()?;
            let (opcode, unique, node) = (a.u32()?, a.u64()?, a.u64()?);
            a.take(IN_HEADER - 24)?;
            Ok::<_, i32>((opcode, unique, node))
        })();
        let Ok((opcode, unique, node)) = header else {
            return 0;
        };
        let room: usize = output.iter().map(|v| v.iov_len).sum();
        let changes = !matches!(opcode, op::LOOKUP | op::GETATTR | op::OPEN | op::READ | op::READDIRPLUS);
        let mut attempt = 0;
        let result = loop {
            let mut req = Request { opcode, node, args: Args(a.0), input, output };
            // SAFETY: same contract.
            match unsafe { self.request(w, &mut req) } {
                Err(e) if host::try_again(e, attempt, changes) => attempt += 1,
                r => break r,
            }
            w.reply.clear();
        };
        let (error, body) = match result {
            Ok(Reply::None) => return 0,
            Ok(Reply::Body) => (0, w.reply.len()),
            Ok(Reply::Data(n)) => (0, n),
            Err(e) => {
                w.reply.clear();
                (-e, 0)
            }
        };
        if room < OUT_HEADER + body {
            tracing::warn!("reply to FUSE request {opcode} does not fit");
            return 0;
        }
        let mut h = [0u8; OUT_HEADER];
        h[0..4].copy_from_slice(&((OUT_HEADER + body) as u32).to_le_bytes());
        h[4..8].copy_from_slice(&error.to_le_bytes());
        h[8..16].copy_from_slice(&unique.to_le_bytes());
        // SAFETY: valid output buffers; our sources are private memory.
        unsafe {
            scatter(output, &h);
            if !w.reply.is_empty() {
                w.iov.clear();
                slice_iov(output, OUT_HEADER, w.reply.len(), &mut w.iov);
                scatter(&w.iov, &w.reply);
            }
        }
        OUT_HEADER + body
    }

    /// # Safety
    /// See [`Server::handle`].
    unsafe fn request(&self, w: &mut Worker, r: &mut Request<'_>) -> Res<Reply> {
        let a = &mut r.args;
        match r.opcode {
            op::INIT => return self.init(w, a),
            op::DESTROY => return Ok(Reply::Body),
            op::INTERRUPT => return Ok(Reply::None),
            op::FORGET => {
                self.forget(std::iter::once((r.node, a.u64()?)));
                return Ok(Reply::None);
            }
            op::BATCH_FORGET => {
                let n = a.u32()?;
                a.u32()?;
                self.batch_forget(n, r.input);
                return Ok(Reply::None);
            }
            op::RELEASE => {
                if lock(&self.handles).remove(&a.u64()?).is_some() {
                    self.fd_count.fetch_sub(1, Ordering::Relaxed);
                }
                return Ok(Reply::Body);
            }
            _ => {}
        }
        if r.node == ROOT_ID {
            return self.root_request(w, r.opcode, a);
        }
        let node = self.get(r.node)?;
        match r.opcode {
            op::LOOKUP => self.lookup(w, &node, &component(a.string()?)?),
            op::GETATTR => {
                let st = node.node.stat()?;
                self.put_attr_reply(&mut w.reply, &st, Some(&node));
                Ok(Reply::Body)
            }
            op::SETATTR => self.setattr(w, &node, a),
            op::READLINK => {
                w.reply.extend_from_slice(&node.node.read_link()?);
                Ok(Reply::Body)
            }
            op::SYMLINK => {
                let (name, target) = (component(a.string()?)?, a.string()?);
                let _names = self.names(&node);
                let rules = self.rules(node.key.0).rules;
                let visible = |p: &Path, is_dir| rules.access_deep(p, is_dir) != Access::Hidden;
                self.create_new(&node, &name, false, |_| node.node.symlink(&name, target, &visible))?;
                self.lookup(w, &node, &name)
            }
            op::MKNOD => {
                let (mode, _rdev, _umask, _) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?);
                let name = component(a.string()?)?;
                if !matches!(mode & linux::S_IFMT, linux::S_IFREG | linux::S_IFIFO | linux::S_IFSOCK) {
                    return Err(linux::EPERM);
                }
                let _names = self.names(&node);
                let mode = mode & (linux::S_IFMT | 0o1777);
                self.create_new(&node, &name, false, |_| node.node.mknod(&name, mode))?;
                self.lookup(w, &node, &name)
            }
            op::MKDIR => {
                let (mode, _umask) = (a.u32()?, a.u32()?);
                let name = component(a.string()?)?;
                let _names = self.names(&node);
                self.create_new(&node, &name, true, |_| node.node.mkdir(&name, mode & 0o7777))?;
                self.lookup(w, &node, &name)
            }
            op::UNLINK | op::RMDIR => {
                let name = component(a.string()?)?;
                let _names = self.names(&node);
                let (_, st) = self.may_remove(&node, &name)?;
                node.node.remove(&name, r.opcode == op::RMDIR, &st)?;
                Ok(Reply::Body)
            }
            op::RENAME | op::RENAME2 => {
                let new_dir = a.u64()?;
                let flags = if r.opcode == op::RENAME2 {
                    let f = a.u32()?;
                    a.u32()?;
                    f
                } else {
                    0
                };
                let (old, new) = (component(a.string()?)?, component(a.string()?)?);
                self.rename(&node, &old, new_dir, &new, flags)
            }
            op::LINK => {
                let source = self.get(a.u64()?)?;
                let name = component(a.string()?)?;
                let _names = self.names(&node);
                // A second name must not make a protected file writable.
                self.surely_writable(&source)?;
                if source.key.0 != node.key.0 {
                    return Err(linux::EXDEV);
                }
                self.create_new(&node, &name, false, |_| source.node.link(&node.node, &name))?;
                self.lookup(w, &node, &name)
            }
            op::CREATE => self.create(w, &node, a),
            op::OPEN => {
                let flags = a.u32()? as i32 & linux::O_ACCMODE;
                let mut fh = 0;
                if flags != linux::O_RDONLY {
                    self.surely_writable(&node)?;
                    self.is_regular(&node)?;
                    self.check_fds()?;
                    self.check_handles()?;
                    fh = self.keep(node.node.open(flags)?, node.key, flags);
                } else if host::KEEPS_READERS && node.is_file {
                    self.check_handles()?;
                    fh = self.keep(node.node.open(flags)?, node.key, flags);
                }
                put_open(&mut w.reply, fh);
                Ok(Reply::Body)
            }
            // SAFETY: same contract.
            op::READ => unsafe { self.read(w, &node, a, r.output) },
            // SAFETY: same contract.
            op::WRITE => unsafe { self.write(w, &node, a, r.input) },
            op::FSYNC | op::FSYNCDIR => {
                let (fh, flags) = (a.u64()?, a.u32()?);
                let opened = self.opened(&node, fh);
                let data_only = flags & 1 != 0;
                match opened {
                    Some(h) => h.file.sync(data_only)?,
                    None if node.is_dir => node.node.sync_dir(data_only)?,
                    None => self.for_read(&node)?.sync(data_only)?,
                }
                Ok(Reply::Body)
            }
            op::SYNCFS => {
                if !node.is_dir {
                    self.is_regular(&node)?;
                }
                node.node.sync_fs()?;
                Ok(Reply::Body)
            }
            op::STATFS => self.statfs(w, &node),
            op::READDIR | op::READDIRPLUS => self.readdir(w, &node, a, r.opcode == op::READDIRPLUS),
            op::FALLOCATE => {
                let (fh, off, len, mode) = (a.u64()?, a.u64()?, a.u64()?, a.u32()?);
                self.writable(&node)?;
                let handle = self.for_write(&node, fh)?;
                handle.file.allocate(mode, off, len)?;
                Ok(Reply::Body)
            }
            op::LSEEK => {
                let (_fh, off, whence) = (a.u64()?, a.u64()?, a.u32()?);
                w.reply.u64(self.for_read(&node)?.seek(off, whence)?);
                Ok(Reply::Body)
            }
            op::COPY_FILE_RANGE => {
                let (_fh_in, off_in, out_id) = (a.u64()?, a.u64()?, a.u64()?);
                let (fh_out, off_out, len, flags) = (a.u64()?, a.u64()?, a.u64()?, a.u64()?);
                let target = self.get(out_id)?;
                self.writable(&target)?;
                let from = self.for_read(&node)?;
                let to = self.for_write(&target, fh_out)?;
                let len = len.min(1 << 30) as usize;
                check_range(off_in, len)?;
                check_range(off_out, len)?;
                let n = from.copy(off_in, &to.file, off_out, len, flags as u32)?;
                w.reply.u32(n as u32);
                w.reply.u32(0);
                Ok(Reply::Body)
            }
            // Linux stops sending FLUSH and OPENDIR after this. OPEN needs a real answer, or Linux
            // would not report when files are closed either.
            _ => Err(linux::ENOSYS),
        }
    }

    fn init(&self, w: &mut Worker, a: &mut Args<'_>) -> Res<Reply> {
        let (major, _minor, readahead, flags) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?);
        if major < 7 {
            return Err(linux::EPROTO);
        }
        let offered = u64::from(flags) | u64::from(a.u32().unwrap_or(0)) << 32;
        let want = init::ASYNC_READ
            | init::BIG_WRITES
            | init::AUTO_INVAL_DATA
            | init::DO_READDIRPLUS
            | init::READDIRPLUS_AUTO
            | init::PARALLEL_DIROPS
            | init::MAX_PAGES
            | init::CACHE_SYMLINKS
            | init::NO_OPENDIR_SUPPORT
            | init::INIT_EXT;
        let flags = offered & want;
        let o = &mut w.reply;
        o.u32(7);
        o.u32(38);
        o.u32(readahead);
        o.u32(flags as u32);
        o.u32(256 | 192 << 16); // max_background, congestion_threshold
        o.u32(MAX_IO);
        o.u32(1); // time_gran: nanoseconds
        o.u32(MAX_IO / 4096); // max_pages, map_alignment
        o.u32((flags >> 32) as u32);
        o.resize(64, 0);
        Ok(Reply::Body)
    }

    fn batch_forget(&self, count: u32, input: &[iovec]) {
        let mut raw = [0u8; 4096];
        let end = count.min(MAX_FORGET) as usize * 16;
        let mut iov = Vec::new();
        for at in (0..end).step_by(raw.len()) {
            iov.clear();
            let mut len = 0;
            // SAFETY: request buffers are valid per the contract of `handle`; `raw` is private
            // and large enough for what `slice_iov` selects.
            unsafe {
                slice_iov(input, IN_HEADER + 8 + at, raw.len().min(end - at), &mut iov);
                for v in &iov {
                    std::ptr::copy_nonoverlapping(v.iov_base.cast(), raw[len..].as_mut_ptr(), v.iov_len);
                    len += v.iov_len;
                }
            }
            if len == 0 {
                return;
            }
            let mut a = Args(&raw[..len]);
            self.forget(std::iter::from_fn(|| Some((a.u64().ok()?, a.u64().ok()?))));
        }
    }

    fn root_request(&self, w: &mut Worker, opcode: u32, a: &mut Args<'_>) -> Res<Reply> {
        let epoch = Time::default();
        let st = Stat {
            id: FileId::default(),
            dev: 0,
            ino: ROOT_ID,
            mode: linux::S_IFDIR | 0o755,
            nlink: 2,
            uid: 0,
            gid: 0,
            rdev: 0,
            size: 0,
            blocks: 0,
            blksize: 4096,
            atime: epoch,
            mtime: epoch,
            ctime: epoch,
        };
        match opcode {
            op::GETATTR => {
                self.put_attr_reply(&mut w.reply, &st, None);
                Ok(Reply::Body)
            }
            op::LOOKUP => {
                let name = a.string()?;
                let share = self.shares.iter().find(|s| *s.name == *name).ok_or(linux::ENOENT)?;
                let inode = self.get(share.root)?;
                let st = inode.node.stat()?;
                self.put_entry(&mut w.reply, share.root, &inode, &st);
                Ok(Reply::Body)
            }
            op::READDIR | op::READDIRPLUS => {
                let (_fh, off, size) = (a.u64()?, a.u64()?, a.u32()?);
                let names = [c".", c".."].into_iter().chain(self.shares.iter().map(|s| &*s.name));
                for (i, name) in names.enumerate().skip(off as usize) {
                    let e = Dirent { ino: ROOT_ID, off: i as u64 + 1, kind: linux::DT_DIR, name };
                    let plus = opcode == op::READDIRPLUS;
                    if !put_dirent(&mut w.reply, size as usize, &e, plus, |out| {
                        out.resize(out.len() + 128, 0);
                    }) {
                        break;
                    }
                }
                Ok(Reply::Body)
            }
            op::STATFS => match self.shares.first() {
                Some(s) => {
                    let share = self.get(s.root)?;
                    self.statfs(w, &share)
                }
                None => Err(linux::ENOSYS),
            },
            op::SYNCFS | op::FSYNCDIR => Ok(Reply::Body),
            op::SETATTR
            | op::MKDIR
            | op::MKNOD
            | op::CREATE
            | op::SYMLINK
            | op::LINK
            | op::UNLINK
            | op::RMDIR
            | op::RENAME
            | op::RENAME2 => Err(linux::EROFS),
            _ => Err(linux::ENOSYS),
        }
    }

    fn child(
        &self,
        dir: &Inode,
        rules: &Snapshot,
        path: &Path,
        node: Node,
        st: &Stat,
    ) -> Option<(u64, Arc<Inode>)> {
        let access = rules.rules.access(path, st.is_dir());
        (access != Access::Hidden).then(|| self.insert(node, st, dir.key.0, access, rules.since))
    }

    fn lookup(&self, w: &mut Worker, dir: &Inode, name: &Name<'_>) -> Res<Reply> {
        if !dir.is_dir {
            return Err(linux::ENOTDIR);
        }
        let rules = self.rules(dir.key.0);
        let (rel, _) = self.locate(dir)?;
        self.check_fds()?;
        if let Some((node, st)) = dir.node.child(name)? {
            let path = rel.join(node.listed(name));
            if let Some((id, inode)) = self.child(dir, &rules, &path, node, &st) {
                self.put_entry(&mut w.reply, id, &inode, &st);
                return Ok(Reply::Body);
            }
        }
        self.put_negative(&mut w.reply);
        Ok(Reply::Body)
    }

    fn setattr(&self, w: &mut Worker, node: &Inode, a: &mut Args<'_>) -> Res<Reply> {
        let (valid, _, fh, size, _owner) = (a.u32()?, a.u32()?, a.u64()?, a.u64()?, a.u64()?);
        let (atime, mtime, _ctime) = (a.u64()?, a.u64()?, a.u64()?);
        let (atime_ns, mtime_ns, _ctime_ns, mode) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?);
        self.surely_writable(node)?;
        if valid & setattr::MODE != 0 {
            // No way to plant setuid programs on the host.
            let mode = mode & if node.is_dir { 0o7777 } else { 0o1777 };
            node.node.chmod(mode)?;
        }
        // Ownership requests are accepted and ignored: everything the guest writes belongs
        // to the user running the sandbox, and failing would break `tar`, `npm` and `make
        // install` when run as root.
        if valid & setattr::SIZE != 0 {
            check_range(size, 0)?;
            if valid & setattr::FH != 0 && fh != 0 {
                self.for_write(node, fh)?.file.truncate(size)?;
            } else {
                self.is_regular(node)?;
                node.node.open(linux::O_WRONLY)?.truncate(size)?;
            }
        }
        let time = |set: u32, now: u32, sec: u64, nsec: u32| match () {
            () if valid & now != 0 => SetTime::Now,
            () if valid & set != 0 => SetTime::To(Time { sec: sec as i64, nsec }),
            () => SetTime::Keep,
        };
        if valid & (setattr::ATIME | setattr::MTIME | setattr::ATIME_NOW | setattr::MTIME_NOW) != 0 {
            let atime = time(setattr::ATIME, setattr::ATIME_NOW, atime, atime_ns);
            let mtime = time(setattr::MTIME, setattr::MTIME_NOW, mtime, mtime_ns);
            node.node.set_times(atime, mtime)?;
        }
        let st = node.node.stat()?;
        self.put_attr_reply(&mut w.reply, &st, Some(node));
        Ok(Reply::Body)
    }

    fn rename(&self, dir: &Inode, old: &Name<'_>, new_dir: u64, new: &Name<'_>, flags: u32) -> Res<Reply> {
        let new_dir = self.get(new_dir)?;
        if dir.key.0 != new_dir.key.0 {
            return Err(linux::EXDEV);
        }
        if flags & !(linux::RENAME_NOREPLACE | linux::RENAME_EXCHANGE) != 0 {
            return Err(linux::EINVAL);
        }
        let _names = write(&self.shares[dir.key.0].names);
        let (from, st) = self.may_remove(dir, old)?;
        let to = self.may_change(&new_dir, new, st.is_dir())?;
        if st.is_dir() {
            self.may_move_tree(dir, old, &from, &to)?;
        }
        if flags & linux::RENAME_EXCHANGE != 0 {
            let (_, st) = self.may_remove(&new_dir, new)?;
            self.may_change(dir, old, st.is_dir())?;
            if st.is_dir() {
                self.may_move_tree(&new_dir, new, &to, &from)?;
            }
        }
        dir.node.rename(old, &new_dir.node, new, flags)?;
        Ok(Reply::Body)
    }

    fn create(&self, w: &mut Worker, dir: &Inode, a: &mut Args<'_>) -> Res<Reply> {
        let (flags, mode, _umask, _) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?);
        let name = component(a.string()?)?;
        let names = self.names(dir);
        let Snapshot { rules, since } = self.rules(dir.key.0);
        self.check_fds()?;
        self.check_handles()?;
        // Not O_APPEND: writes from a shared mapping have their place even then. Those that
        // append say so themselves.
        let flags = flags as i32 & (linux::O_ACCMODE | linux::O_EXCL | linux::O_TRUNC);
        let mode = mode & 0o1777;
        let (path, file) = if flags & linux::O_EXCL != 0 {
            let create = |path| Ok((path, dir.node.create(&name, flags, mode, &|_| Ok(()))?));
            self.create_new(dir, &name, false, create)?
        } else {
            let path = self.may_change(dir, &name, false)?;
            let allowed = |others: &[PathBuf]| self.others_writable(dir.key.0, others);
            (path, dir.node.create(&name, flags, mode, &allowed)?)
        };
        drop(names);
        let (node, st) = file.node(&dir.node, &name)?;
        let parent = path.parent().unwrap_or(Path::new(""));
        let access = rules.access(&parent.join(node.listed(&name)), false);
        let (id, inode) = self.insert(node, &st, dir.key.0, access, since);
        let fh = self.keep(file, inode.key, flags);
        self.put_entry(&mut w.reply, id, &inode, &st);
        put_open(&mut w.reply, fh);
        Ok(Reply::Body)
    }

    fn check_fds(&self) -> Res<()> {
        if self.fd_count.load(Ordering::Relaxed) < self.fd_limit { Ok(()) } else { Err(linux::ENFILE) }
    }

    fn check_handles(&self) -> Res<()> {
        if lock(&self.handles).len() < MAX_HANDLES { Ok(()) } else { Err(linux::ENFILE) }
    }

    /// Never open FIFOs or devices on the host on behalf of the guest.
    fn is_regular(&self, node: &Inode) -> Res<()> {
        match () {
            () if node.is_file => Ok(()),
            () if node.is_dir => Err(linux::EISDIR),
            () => Err(linux::EINVAL),
        }
    }

    fn keep(&self, file: File, key: Key, flags: i32) -> u64 {
        let (readable, writable) = match flags & linux::O_ACCMODE {
            linux::O_RDONLY => (true, false),
            linux::O_WRONLY => (false, true),
            _ => (true, true),
        };
        let fh = self.next_handle.fetch_add(1, Ordering::Relaxed);
        lock(&self.handles).insert(fh, Arc::new(Handle { file, key, readable, writable }));
        self.fd_count.fetch_add(1, Ordering::Relaxed);
        fh
    }

    /// The guest picks the handle, so make sure it belongs to this very inode.
    fn opened(&self, node: &Inode, fh: u64) -> Option<Arc<Handle>> {
        if fh == 0 {
            return None;
        }
        lock(&self.handles).get(&fh).filter(|h| h.key == node.key).cloned()
    }

    fn for_read(&self, node: &Inode) -> Res<File> {
        self.is_regular(node)?;
        node.node.open(linux::O_RDONLY)
    }

    fn for_write(&self, node: &Inode, fh: u64) -> Res<Arc<Handle>> {
        self.is_regular(node)?;
        if fh != 0 {
            return self.opened(node, fh).filter(|h| h.writable).ok_or(linux::EBADF);
        }
        self.surely_writable(node)?;
        let file = node.node.open(linux::O_WRONLY)?;
        Ok(Arc::new(Handle { file, key: node.key, readable: false, writable: true }))
    }

    /// # Safety
    /// See [`Server::handle`].
    unsafe fn read(&self, w: &mut Worker, node: &Inode, a: &mut Args<'_>, output: &[iovec]) -> Res<Reply> {
        let (fh, off, size) = (a.u64()?, a.u64()?, a.u32()?);
        check_range(off, size as usize)?;
        w.iov.clear();
        // SAFETY: valid per the contract.
        unsafe { slice_iov(output, OUT_HEADER, size.min(MAX_IO) as usize, &mut w.iov) };
        let opened = self.opened(node, fh).filter(|h| h.readable);
        let anew;
        let file = match &opened {
            Some(h) => &h.file,
            None if host::KEEPS_READERS => {
                anew = self.for_read(node)?;
                &anew
            }
            None => {
                if w.last_read.as_ref().is_none_or(|(k, _)| *k != node.key) {
                    w.last_read = Some((node.key, self.for_read(node)?));
                }
                w.last_read.as_ref().map(|(_, f)| f).ok_or(linux::EIO)?
            }
        };
        // SAFETY: guest buffers, valid per the contract.
        unsafe { file.read(&mut w.thread, &mut w.iov, off) }.map(Reply::Data)
    }

    /// # Safety
    /// See [`Server::handle`].
    unsafe fn write(&self, w: &mut Worker, node: &Inode, a: &mut Args<'_>, input: &[iovec]) -> Res<Reply> {
        let (fh, off, size, _wflags) = (a.u64()?, a.u64()?, a.u32()?, a.u32()?);
        let (_owner, flags) = (a.u64()?, a.u32()?);
        check_range(off, size as usize)?;
        self.writable(node)?;
        let append = flags as i32 & linux::O_APPEND != 0;
        let handle = self.for_write(node, fh)?;
        w.iov.clear();
        // SAFETY: valid per the contract.
        unsafe { slice_iov(input, IN_HEADER + 40, size.min(MAX_IO) as usize, &mut w.iov) };
        // SAFETY: guest buffers, valid per the contract.
        let done = unsafe { handle.file.write(&mut w.thread, &mut w.iov, off, append)? };
        w.reply.u32(done as u32);
        w.reply.u32(0);
        Ok(Reply::Body)
    }

    fn readdir(&self, w: &mut Worker, dir: &Inode, a: &mut Args<'_>, plus: bool) -> Res<Reply> {
        let (_fh, off, size) = (a.u64()?, a.u64()?, a.u32()?);
        if !dir.is_dir {
            return Err(linux::ENOTDIR);
        }
        let size = size.min(MAX_IO) as usize;
        let rules = self.rules(dir.key.0);
        let (rel, _) = self.locate(dir)?;
        let mut list = dir.node.list(off)?;
        let Worker { reply: out, thread, .. } = w;
        loop {
            let entries = match list.next(thread, size - out.len()) {
                Ok(Some(e)) => e,
                Ok(None) => return Ok(Reply::Body),
                Err(_) if !out.is_empty() => return Ok(Reply::Body),
                Err(e) => return Err(e),
            };
            for e in entries {
                let entry = Dirent { ino: e.ino, off: e.off, kind: e.kind, name: e.name };
                let empty = |out: &mut Vec<u8>| out.resize(out.len() + 128, 0);
                if e.is_dots() {
                    if !put_dirent(out, size, &entry, plus, empty) {
                        return Ok(Reply::Body);
                    }
                    continue;
                }
                if !plus {
                    if rules.rules.access(&rel.join(e.as_os()), e.is_dir(&dir.node)) == Access::Hidden {
                        continue;
                    }
                    if !put_dirent(out, size, &entry, false, |_| {}) {
                        return Ok(Reply::Body);
                    }
                    continue;
                }
                if out.len() + 128 + dirent_len(e.name) > size {
                    return Ok(Reply::Body);
                }
                match self.check_fds().and_then(|()| dir.node.entry(&e)) {
                    Ok(Some((node, st))) => {
                        let path = rel.join(e.as_os());
                        if let Some((id, inode)) = self.child(dir, &rules, &path, node, &st) {
                            put_dirent(out, size, &entry, true, |out| self.put_entry(out, id, &inode, &st));
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        put_dirent(out, size, &entry, true, empty);
                    }
                }
            }
        }
    }

    fn statfs(&self, w: &mut Worker, node: &Inode) -> Res<Reply> {
        let s = node.node.stat_fs()?;
        let o = &mut w.reply;
        for v in [s.blocks, s.free, s.available, s.files, s.files_free] {
            o.u64(v);
        }
        o.u32(s.block_size);
        o.u32(s.name_max);
        o.u32(s.fragment_size);
        o.resize(80, 0);
        Ok(Reply::Body)
    }
}

/// Negative offsets have a special meaning for the system's calls.
fn check_range(off: u64, len: usize) -> Res<()> {
    let end = off.checked_add(len as u64).filter(|e| i64::try_from(*e).is_ok());
    end.map(drop).ok_or(linux::EINVAL)
}

fn put_open(out: &mut Vec<u8>, fh: u64) {
    out.u64(fh);
    out.u32(abi::OPEN_KEEP_CACHE);
    out.u32(0);
}

struct Dirent<'a> {
    ino: u64,
    off: u64,
    kind: u8,
    name: &'a CStr,
}

fn dirent_len(name: &CStr) -> usize {
    (24 + name.to_bytes().len()).next_multiple_of(8)
}

fn put_dirent(
    out: &mut Vec<u8>,
    size: usize,
    e: &Dirent<'_>,
    plus: bool,
    entry: impl FnOnce(&mut Vec<u8>),
) -> bool {
    let extra = if plus { 128 } else { 0 };
    if out.len() + extra + dirent_len(e.name) > size {
        return false;
    }
    if plus {
        entry(out);
    }
    let name = e.name.to_bytes();
    out.u64(e.ino);
    out.u64(e.off);
    out.u32(name.len() as u32);
    out.u32(u32::from(e.kind));
    out.extend_from_slice(name);
    out.resize(out.len().next_multiple_of(8), 0);
    true
}

const _: () = assert!(abi::OUT_HEADER == 16);
