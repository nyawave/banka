mod sys;

use std::borrow::Cow;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use banka_os::iovec;

use super::{Location, Res, SetTime, Stat, StatFs, Time};
use sys::{ProcFd, check, check_len, errno};

const DIR_BUF: usize = 64 << 10;
const NAME_MAX: usize = 255;

pub const KEEPS_READERS: bool = false;

pub type FileId = (u64, u64);

pub struct Node(OwnedFd);

pub struct File(OwnedFd);

#[derive(Clone, Copy)]
pub struct Name<'a>(&'a CStr);

impl<'a> Name<'a> {
    pub fn new(name: &'a CStr) -> Res<Self> {
        if name.to_bytes().len() > NAME_MAX { Err(libc::ENAMETOOLONG) } else { Ok(Self(name)) }
    }

    pub fn as_os(&self) -> &'a OsStr {
        OsStr::from_bytes(self.0.to_bytes())
    }
}

pub struct Thread {
    ready: bool,
    dir: Vec<u64>,
}

impl Thread {
    pub fn new() -> Self {
        Self { ready: false, dir: vec![0; DIR_BUF / 8] }
    }

    pub fn begin(&mut self) {
        if !self.ready {
            self.ready = true;
            if let Err(e) = sys::detach_umask() {
                tracing::warn!("cannot detach umask: {}", std::io::Error::from_raw_os_error(e));
            }
        }
    }
}

pub fn try_again(_error: i32, _attempt: u32, _changes: bool) -> bool {
    false
}

pub fn fold(path: &Path) -> Cow<'_, Path> {
    path.into()
}

pub fn fold_pattern(pattern: &str) -> Option<Cow<'_, str>> {
    Some(pattern.into())
}

pub fn owner() -> (u32, Vec<u32>) {
    // SAFETY: trivial getters; the buffer length is passed along.
    unsafe {
        let n = libc::getgroups(0, std::ptr::null_mut()).max(0);
        let mut g = vec![0; n as usize];
        let n = libc::getgroups(n, g.as_mut_ptr()).max(0);
        g.truncate(n as usize);
        g.push(libc::getegid());
        (libc::geteuid(), g)
    }
}

pub fn max_files() -> usize {
    // Leave room for sockets, disks and transient descriptors. Linux forgets files only when it
    // needs the memory and virtio-fs has no way to ask for it, so a guest that has seen this many
    // gets errors for further ones. What systemd allows suffices for half a million.
    raise_fd_limit().saturating_sub(1024).max(256)
}

fn raise_fd_limit() -> usize {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain syscalls with a valid struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return 1024;
        }
        let was = l.rlim_cur;
        l.rlim_cur = l.rlim_max.min(1 << 20);
        if l.rlim_cur < was || libc::setrlimit(libc::RLIMIT_NOFILE, &l) != 0 {
            l.rlim_cur = was;
        }
    }
    if l.rlim_cur < 1 << 16 {
        tracing::warn!("open file limit is only {}; raise it for large projects", l.rlim_cur);
    }
    l.rlim_cur as usize
}

fn stat(fd: RawFd) -> Res<Stat> {
    let st = sys::fstat(fd)?;
    let time = |sec, nsec| Time { sec, nsec: nsec as u32 };
    Ok(Stat {
        id: (st.st_dev, st.st_ino),
        dev: st.st_dev,
        ino: st.st_ino,
        mode: st.st_mode,
        nlink: st.st_nlink as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        rdev: st.st_rdev as u32,
        size: st.st_size as u64,
        blocks: st.st_blocks as u64,
        blksize: st.st_blksize as u32,
        atime: time(st.st_atime, st.st_atime_nsec),
        mtime: time(st.st_mtime, st.st_mtime_nsec),
        ctime: time(st.st_ctime, st.st_ctime_nsec),
    })
}

fn io(errno: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(errno)
}

impl Node {
    pub fn root(path: &Path) -> anyhow::Result<(Self, Stat)> {
        let name = CString::new(path.as_os_str().as_bytes())?;
        let fd = sys::openat(libc::AT_FDCWD, &name, libc::O_PATH, 0).map_err(io);
        let fd = fd.with_context(|| format!("cannot share {}", path.display()))?;
        let actual = sys::path_of(fd.as_raw_fd()).map_err(io)?;
        ensure!(actual == path, "{} is not a canonical path", path.display());
        let st = stat(fd.as_raw_fd()).map_err(io)?;
        Ok((Self(fd), st))
    }

    fn raw(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    pub fn stat(&self) -> Res<Stat> {
        stat(self.raw())
    }

    pub fn location(&self, share: &Path, id: FileId, _visible: &dyn Fn(&Path) -> bool) -> Res<Location> {
        let (path, unlinked) = sys::location(self.raw(), id)?;
        Ok(Location { path: path.strip_prefix(share).ok().map(Path::to_path_buf), unlinked })
    }

    pub fn other_paths(&self, _share: &Path) -> Res<Vec<PathBuf>> {
        Ok(Vec::new())
    }

    pub fn child(&self, name: &Name<'_>) -> Res<Option<(Self, Stat)>> {
        if self.is_alias(name, &|_| true)? { Ok(None) } else { self.open_child(name.0) }
    }

    pub fn entry(&self, e: &Entry<'_>) -> Res<Option<(Self, Stat)>> {
        self.open_child(e.name)
    }

    fn open_child(&self, name: &CStr) -> Res<Option<(Self, Stat)>> {
        let fd = match sys::openat(self.raw(), name, libc::O_PATH, 0) {
            Err(libc::ENOENT) => return Ok(None),
            r => r?,
        };
        let st = stat(fd.as_raw_fd())?;
        Ok(Some((Self(fd), st)))
    }

    pub fn listed<'a>(&'a self, asked: &'a Name<'_>) -> &'a OsStr {
        asked.as_os()
    }

    /// Whether the host opens an existing file by this name although it is listed under another
    /// one, which is the one that rules know. `ENV~1` is `.env` on Windows filesystems, some
    /// ignore a dot at the end, others know that `ſ` is an `s`. Differences in ASCII case are
    /// left to the rules.
    pub fn is_alias(&self, name: &Name<'_>, _allowed: &dyn Fn(&OsStr) -> bool) -> Res<bool> {
        let n = name.0.to_bytes();
        if n.is_ascii() && !n.iter().any(|b| b"~:".contains(b)) && !n.ends_with(b".") && !n.ends_with(b" ") {
            return Ok(false);
        }
        if sys::has_exact_names(self.0.as_fd())? {
            return Ok(false);
        }
        let list = self.list(0)?;
        let mut buf = vec![0u64; DIR_BUF / 8];
        loop {
            let len = getdents(list.0.as_raw_fd(), &mut buf)?;
            if len == 0 {
                return Ok(sys::openat(self.raw(), name.0, libc::O_PATH, 0).is_ok());
            }
            if Entries::new(&buf, len).any(|e| e.name == name.0) {
                return Ok(false);
            }
        }
    }

    pub fn walk(&self, name: &Name<'_>, visit: &mut dyn FnMut(&Path, bool) -> Res<bool>) -> Res<()> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let root = sys::openat(self.raw(), name.0, flags, 0)?;
        // Paths, not descriptors: there may be more directories than we can open.
        let mut stack = vec![PathBuf::from(".")];
        let mut buf = vec![0u64; DIR_BUF / 8];
        while let Some(rel) = stack.pop() {
            let dir = Self(sys::open_beneath(root.as_raw_fd(), &rel, flags)?);
            loop {
                let n = getdents(dir.raw(), &mut buf)?;
                if n == 0 {
                    break;
                }
                for e in Entries::new(&buf, n) {
                    if e.is_dots() {
                        continue;
                    }
                    let child = rel.join(e.as_os());
                    let is_dir = match e.kind {
                        libc::DT_UNKNOWN => dir.entry(&e)?.ok_or(libc::ENOENT)?.1.is_dir(),
                        k => k == libc::DT_DIR,
                    };
                    if visit(child.strip_prefix(".").unwrap_or(&child), is_dir)? && is_dir {
                        stack.push(child);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn chmod(&self, mode: u32) -> Res<()> {
        // SAFETY: valid C string.
        check(unsafe { libc::chmod(ProcFd::new(self.raw()).as_ptr(), mode) }).map(drop)
    }

    pub fn set_times(&self, atime: SetTime, mtime: SetTime) -> Res<()> {
        let times = [atime, mtime].map(|t| match t {
            SetTime::Keep => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
            SetTime::Now => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW },
            SetTime::To(t) => libc::timespec { tv_sec: t.sec, tv_nsec: t.nsec.into() },
        });
        let path = ProcFd::new(self.raw());
        // SAFETY: valid C string and an array of two timespecs.
        check(unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) }).map(drop)
    }

    pub fn read_link(&self) -> Res<Vec<u8>> {
        sys::readlinkat(self.raw()).map(CString::into_bytes)
    }

    pub fn symlink(&self, name: &Name<'_>, target: &CStr, _visible: &dyn Fn(&Path, bool) -> bool) -> Res<()> {
        // SAFETY: valid C strings.
        check(unsafe { libc::symlinkat(target.as_ptr(), self.raw(), name.0.as_ptr()) }).map(drop)
    }

    pub fn mknod(&self, name: &Name<'_>, mode: u32) -> Res<()> {
        // SAFETY: valid C string.
        check(unsafe { libc::mknodat(self.raw(), name.0.as_ptr(), mode, 0) }).map(drop)
    }

    pub fn mkdir(&self, name: &Name<'_>, mode: u32) -> Res<()> {
        // SAFETY: valid C string.
        check(unsafe { libc::mkdirat(self.raw(), name.0.as_ptr(), mode) }).map(drop)
    }

    pub fn remove(&self, name: &Name<'_>, dir: bool, _st: &Stat) -> Res<()> {
        let flags = if dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: valid C string.
        check(unsafe { libc::unlinkat(self.raw(), name.0.as_ptr(), flags) }).map(drop)
    }

    pub fn rename(&self, old: &Name<'_>, to: &Self, new: &Name<'_>, flags: u32) -> Res<()> {
        sys::renameat2(self.raw(), old.0, to.raw(), new.0, flags)
    }

    pub fn link(&self, dir: &Self, name: &Name<'_>) -> Res<()> {
        let from = ProcFd::new(self.raw());
        // SAFETY: valid C strings.
        check(unsafe {
            let follow = libc::AT_SYMLINK_FOLLOW;
            libc::linkat(libc::AT_FDCWD, from.as_ptr(), dir.raw(), name.0.as_ptr(), follow)
        })
        .map(drop)
    }

    pub fn create(
        &self,
        name: &Name<'_>,
        flags: i32,
        mode: u32,
        _allowed: &dyn Fn(&[PathBuf]) -> Res<()>,
    ) -> Res<File> {
        let flags = flags | libc::O_CREAT | libc::O_NONBLOCK;
        sys::openat(self.raw(), name.0, flags, mode).map(File)
    }

    pub fn open(&self, flags: i32) -> Res<File> {
        sys::reopen(self.0.as_fd(), flags).map(File)
    }

    pub fn sync_dir(&self, data_only: bool) -> Res<()> {
        self.open(libc::O_RDONLY)?.sync(data_only)
    }

    pub fn sync_fs(&self) -> Res<()> {
        let file = self.open(libc::O_RDONLY)?;
        // SAFETY: plain syscall on our descriptor.
        check(unsafe { libc::syncfs(file.0.as_raw_fd()) }).map(drop)
    }

    pub fn stat_fs(&self) -> Res<StatFs> {
        let mut s = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: on success the kernel filled the struct.
        let s = unsafe {
            check(libc::fstatvfs(self.raw(), s.as_mut_ptr()))?;
            s.assume_init()
        };
        Ok(StatFs {
            blocks: s.f_blocks,
            free: s.f_bfree,
            available: s.f_bavail,
            files: s.f_files,
            files_free: s.f_ffree,
            block_size: s.f_bsize as u32,
            fragment_size: s.f_frsize as u32,
            name_max: s.f_namemax as u32,
        })
    }

    pub fn list(&self, off: u64) -> Res<Listing> {
        let fd = sys::reopen(self.0.as_fd(), libc::O_RDONLY | libc::O_DIRECTORY)?;
        // SAFETY: plain syscall on our descriptor.
        if off != 0 && unsafe { libc::lseek(fd.as_raw_fd(), off as i64, libc::SEEK_SET) } < 0 {
            return Err(errno());
        }
        Ok(Listing(fd))
    }
}

impl File {
    pub fn node(&self, _dir: &Node, _name: &Name<'_>) -> Res<(Node, Stat)> {
        let st = stat(self.0.as_raw_fd())?;
        if !st.is_file() {
            return Err(libc::EACCES);
        }
        // Resolve through the descriptor, not the name, which may have been replaced.
        let fd = sys::openat(libc::AT_FDCWD, c"/proc/self/fd", libc::O_PATH, 0)?;
        let link = CString::new(self.0.as_raw_fd().to_string()).map_err(|_| libc::EIO)?;
        // SAFETY: valid C string. O_NOFOLLOW must be absent to pass through the magic link.
        let raw = unsafe { libc::openat(fd.as_raw_fd(), link.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        check(raw)?;
        // SAFETY: just returned by the kernel.
        Ok((Node(unsafe { OwnedFd::from_raw_fd(raw) }), st))
    }

    /// # Safety
    /// `iov` must describe memory that is valid for writes.
    pub unsafe fn read(&self, _: &mut Thread, iov: &mut [iovec], off: u64) -> Res<usize> {
        // SAFETY: guaranteed by the caller.
        Self::transfer(iov, |rest, done| unsafe {
            let at = (off + done as u64) as i64;
            check_len(libc::preadv(self.0.as_raw_fd(), rest.as_ptr(), rest.len() as i32, at))
        })
    }

    /// # Safety
    /// `iov` must describe memory that is valid for reads.
    pub unsafe fn write(&self, _: &mut Thread, iov: &mut [iovec], off: u64, append: bool) -> Res<usize> {
        let flags = if append { libc::RWF_APPEND } else { 0 };
        // SAFETY: guaranteed by the caller.
        Self::transfer(iov, |rest, done| unsafe {
            sys::pwritev2(self.0.as_raw_fd(), rest, off + done as u64, flags)
        })
    }

    fn transfer(iov: &mut [iovec], f: impl Fn(&[iovec], usize) -> Res<usize>) -> Res<usize> {
        let mut done = 0;
        let mut rest = iov;
        // Linux treats a short read as end of file, so loop until it really is.
        while !rest.is_empty() {
            let n = rest.len().min(libc::UIO_MAXIOV as usize);
            let got = match f(&rest[..n], done) {
                Err(libc::EINTR) => continue,
                Err(_) if done > 0 => break,
                r => r?,
            };
            if got == 0 {
                break;
            }
            done += got;
            rest = advance(rest, got);
        }
        Ok(done)
    }

    pub fn truncate(&self, size: u64) -> Res<()> {
        // SAFETY: plain syscall on our descriptor.
        check(unsafe { libc::ftruncate(self.0.as_raw_fd(), size as libc::off_t) }).map(drop)
    }

    pub fn sync(&self, data_only: bool) -> Res<()> {
        let fd = self.0.as_raw_fd();
        // SAFETY: plain syscalls on our descriptor.
        check(unsafe { if data_only { libc::fdatasync(fd) } else { libc::fsync(fd) } }).map(drop)
    }

    pub fn allocate(&self, mode: u32, off: u64, len: u64) -> Res<()> {
        let (off, len) = (off as libc::off_t, len as libc::off_t);
        // SAFETY: plain syscall on our descriptor.
        check(unsafe { libc::fallocate(self.0.as_raw_fd(), mode as i32, off, len) }).map(drop)
    }

    pub fn seek(&self, off: u64, whence: u32) -> Res<u64> {
        // SAFETY: plain syscall on our descriptor.
        let at = unsafe { libc::lseek(self.0.as_raw_fd(), off as i64, whence as i32) };
        u64::try_from(at).map_err(|_| errno())
    }

    pub fn copy(&self, off: u64, to: &Self, off_to: u64, len: usize, flags: u32) -> Res<usize> {
        let (mut i, mut o) = (off as i64, off_to as i64);
        // SAFETY: the offsets outlive the call.
        check_len(unsafe {
            let (from, to) = (self.0.as_raw_fd(), to.0.as_raw_fd());
            libc::copy_file_range(from, &mut i, to, &mut o, len, flags)
        })
    }
}

fn advance(mut iov: &mut [iovec], mut n: usize) -> &mut [iovec] {
    while let Some(first) = iov.first_mut() {
        if n < first.iov_len {
            // SAFETY: `n` is within the buffer.
            first.iov_base = unsafe { first.iov_base.cast::<u8>().add(n) }.cast();
            first.iov_len -= n;
            break;
        }
        n -= first.iov_len;
        iov = &mut iov[1..];
    }
    iov
}

pub struct Listing(OwnedFd);

impl Listing {
    pub fn next<'a>(&mut self, t: &'a mut Thread, want: usize) -> Res<Option<Entries<'a>>> {
        let want = want.clamp(512, DIR_BUF) / 8;
        let n = getdents(self.0.as_raw_fd(), &mut t.dir[..want])?;
        Ok((n > 0).then(|| Entries::new(&t.dir, n)))
    }
}

pub struct Entry<'a> {
    pub ino: u64,
    pub off: u64,
    pub kind: u8,
    pub name: &'a CStr,
}

impl<'a> Entry<'a> {
    pub fn is_dots(&self) -> bool {
        matches!(self.name.to_bytes(), b"." | b"..")
    }

    pub fn as_os(&self) -> &'a OsStr {
        OsStr::from_bytes(self.name.to_bytes())
    }

    pub fn is_dir(&self, dir: &Node) -> bool {
        match self.kind {
            libc::DT_UNKNOWN => dir.entry(self).is_ok_and(|e| e.is_some_and(|(_, st)| st.is_dir())),
            k => k == libc::DT_DIR,
        }
    }
}

fn getdents(fd: RawFd, buf: &mut [u64]) -> Res<usize> {
    let len = size_of_val(buf);
    // SAFETY: the buffer is as long as we say and aligned for `linux_dirent64`.
    let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), len) };
    check_len(n as isize)
}

pub struct Entries<'a> {
    buf: &'a [u8],
}

impl<'a> Entries<'a> {
    fn new(buf: &'a [u64], len: usize) -> Self {
        // SAFETY: u64s are always readable as bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), size_of_val(buf)) };
        Self { buf: &bytes[..len] }
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        let b = self.buf;
        let head = b.get(..19)?;
        let u = |r: std::ops::Range<usize>| head[r].try_into().map(u64::from_le_bytes).ok();
        let len = usize::from(u16::from_le_bytes([head[16], head[17]]));
        let name = CStr::from_bytes_until_nul(b.get(19..len)?).ok()?;
        self.buf = &b[len..];
        Some(Entry { ino: u(0..8)?, off: u(8..16)?, kind: head[18], name })
    }
}
