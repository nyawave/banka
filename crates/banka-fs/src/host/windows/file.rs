use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use banka_os::iovec;
use windows_sys::Win32::Foundation::STATUS_ACCESS_DENIED;
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_DATA, FILE_WRITE_DATA};
use windows_sys::Win32::System::Ioctl::{
    DUPLICATE_EXTENTS_DATA, FILE_ALLOCATED_RANGE_BUFFER, FILE_ZERO_DATA_INFORMATION,
    FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_QUERY_ALLOCATED_RANGES, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA,
};
use windows_sys::Win32::System::SystemServices::FLUSH_FLAGS_FILE_DATA_SYNC_ONLY;

use super::nt::{Failed, Handle, Info};
use super::{Core, Name, Node, Thread, is_sparse, janitor, lock};
use crate::host::{Res, Stat};
use crate::linux::*;

const BOUNCE: usize = 1 << 20;
const LARGE_PIECE: usize = 64 << 10;
const GAP: u64 = 1 << 20;

pub type Key = (u64, u64);

static OPEN: LazyLock<Mutex<HashMap<Key, Weak<Open>>>> = LazyLock::new(Mutex::default);

pub struct Open {
    key: Key,
    shared: Mutex<Shared>,
}

#[derive(Default)]
struct Shared {
    file: Option<Arc<Handle>>,
    serial: u64,
    pinned: bool,
}

impl Drop for Open {
    fn drop(&mut self) {
        let mut all = lock(&OPEN);
        if all.get(&self.key).is_some_and(|o| o.strong_count() == 0) {
            all.remove(&self.key);
        }
    }
}

impl Open {
    fn of(key: Key) -> Arc<Self> {
        let mut all = lock(&OPEN);
        if let Some(open) = all.get(&key).and_then(Weak::upgrade) {
            return open;
        }
        let open = Arc::new(Self { key, shared: Mutex::default() });
        all.insert(key, Arc::downgrade(&open));
        open
    }

    fn find(key: Key) -> Option<Arc<Self>> {
        lock(&OPEN).get(&key).and_then(Weak::upgrade)
    }

    pub fn pin(key: Key, open: impl FnOnce() -> Res<Handle>) {
        let Some(this) = Self::find(key) else { return };
        let mut shared = lock(&this.shared);
        if !shared.pinned
            && let Ok(file) = open()
        {
            shared.pinned = true;
            shared.serial += 1;
            shared.file = Some(Arc::new(file));
        }
    }

    pub fn pinned(key: Key) -> Option<Arc<Handle>> {
        let this = Self::find(key)?;
        let shared = lock(&this.shared);
        shared.file.clone().filter(|_| shared.pinned)
    }

    fn keep(self: &Arc<Self>, file: Handle) {
        let mut shared = lock(&self.shared);
        if shared.file.is_none() {
            shared.serial += 1;
            if janitor::notify(&file, self, shared.serial) {
                shared.file = Some(Arc::new(file));
            }
        }
    }

    pub fn close(&self, serial: u64) {
        let mut shared = lock(&self.shared);
        let file = if shared.serial == serial { shared.file.take() } else { None };
        drop(shared);
        drop(file);
    }
}

pub struct File {
    open: Arc<Open>,
    kind: Kind,
}

enum Kind {
    Own {
        file: Handle,
        size: AtomicU64,
        info: Info,
        created: bool,
    },
    /// Only for reading. Programs open many files that they, or others, read from the guest's
    /// cache, so the file is not opened before it is needed, and not kept if one read was all.
    Reader(Arc<Core>),
}

impl File {
    pub(super) fn reader(node: Arc<Core>) -> Self {
        Self { open: Open::of(node.key()), kind: Kind::Reader(node) }
    }

    pub(super) fn own(key: Key, file: Handle, info: Info, created: bool) -> Self {
        let size = AtomicU64::new(info.0.EndOfFile as u64);
        Self { open: Open::of(key), kind: Kind::Own { file, size, info, created } }
    }

    pub fn node(&self, dir: &Node, name: &Name<'_>) -> Res<(Node, Stat)> {
        let Kind::Own { info, created, .. } = &self.kind else { return Err(EIO) };
        if info.file_type() != S_IFREG {
            return Err(EACCES);
        }
        if *created {
            return dir.created(name, *info);
        }
        dir.child(name)?.filter(|(_, st)| st.id.ino == info.id()).ok_or(EBUSY)
    }

    fn with<R>(&self, f: impl FnOnce(&Handle) -> Res<R>) -> Res<R> {
        match &self.kind {
            Kind::Own { file, .. } => f(file),
            Kind::Reader(node) => {
                let shared = lock(&self.open.shared).file.clone();
                match shared {
                    Some(file) => f(&file),
                    None => f(&node.open_content(FILE_READ_DATA)?.0),
                }
            }
        }
    }

    /// # Safety
    /// `iov` must describe memory that is valid for writes.
    pub unsafe fn read(&self, t: &mut Thread, iov: &mut [iovec], off: u64) -> Res<usize> {
        let Kind::Reader(node) = &self.kind else {
            // SAFETY: guaranteed by the caller.
            return self.with(|f| unsafe { read(f, t, iov, off) });
        };
        let shared = lock(&self.open.shared).file.clone();
        if let Some(file) = shared {
            // SAFETY: as above.
            return unsafe { read(&file, t, iov, off) };
        }
        let (file, info) = node.open_content(FILE_READ_DATA)?;
        // SAFETY: as above.
        let n = unsafe { read(&file, t, iov, off)? };
        if n > 0 && off + (n as u64) < info.0.EndOfFile as u64 {
            self.open.keep(file);
        }
        Ok(n)
    }

    /// # Safety
    /// `iov` must describe memory that is valid for reads.
    pub unsafe fn write(&self, t: &mut Thread, iov: &mut [iovec], off: u64, append: bool) -> Res<usize> {
        let Kind::Own { file, size, .. } = &self.kind else { return Err(EBADF) };
        super::forget_info();
        let len: usize = iov.iter().map(|v| v.iov_len).sum();
        if append {
            // At once, or the parts could end up in different places.
            // SAFETY: guaranteed by the caller.
            return unsafe {
                gather(iov, t.bounce());
                Ok(file.write(t.bounce().as_ptr().cast(), len.min(BOUNCE), None)?)
            };
        }
        if off > size.load(Ordering::Relaxed).saturating_add(GAP) {
            let now = file.info()?.0.EndOfFile as u64;
            if off > now + GAP {
                make_sparse(file);
            }
        }
        // SAFETY: guaranteed by the caller.
        let n = unsafe {
            if in_pieces(iov) {
                each_piece(iov, |v, done| file.write(v.iov_base, v.iov_len, Some(off + done)))?
            } else {
                gather(iov, t.bounce());
                file.write(t.bounce().as_ptr().cast(), len.min(BOUNCE), Some(off))?
            }
        };
        size.fetch_max(off + n as u64, Ordering::Relaxed);
        Ok(n)
    }

    pub fn truncate(&self, size: u64) -> Res<()> {
        super::forget_info();
        self.with(|f| {
            if size > f.info()?.0.EndOfFile as u64 + GAP {
                make_sparse(f);
            }
            Ok(f.set_size(size)?)
        })
    }

    pub fn sync(&self, data_only: bool) -> Res<()> {
        let flags = if data_only { FLUSH_FLAGS_FILE_DATA_SYNC_ONLY } else { 0 };
        match &self.kind {
            Kind::Own { file, .. } => Ok(file.flush(flags)?),
            Kind::Reader(node) => match node.open_content(FILE_WRITE_DATA) {
                Ok((file, _)) => Ok(file.flush(flags)?),
                Err(EACCES) => Ok(()),
                Err(e) => Err(e),
            },
        }
    }

    pub fn allocate(&self, mode: u32, off: u64, len: u64) -> Res<()> {
        super::forget_info();
        let end = off.checked_add(len).filter(|e| i64::try_from(*e).is_ok()).ok_or(EINVAL)?;
        let keep_size = mode & FALLOC_KEEP_SIZE != 0;
        self.with(|f| {
            let size = f.info()?.0.EndOfFile as u64;
            match mode & !FALLOC_KEEP_SIZE {
                0 if !keep_size => {}
                // Windows can reserve space beyond the end, but cuts the file off there if it has
                // become longer in the meantime.
                0 => return Err(EOPNOTSUPP),
                FALLOC_PUNCH_HOLE if !keep_size => return Err(EINVAL),
                kind @ (FALLOC_PUNCH_HOLE | FALLOC_ZERO_RANGE) => {
                    if kind == FALLOC_PUNCH_HOLE {
                        make_sparse(f);
                    }
                    let range = FILE_ZERO_DATA_INFORMATION {
                        FileOffset: off.min(size) as i64,
                        BeyondFinalZero: end.min(size) as i64,
                    };
                    f.tell(FSCTL_SET_ZERO_DATA, &range)?;
                }
                _ => return Err(EOPNOTSUPP),
            }
            // Asked again, as another program may have made it longer: it would be cut off.
            if !keep_size && end > f.info()?.0.EndOfFile as u64 { Ok(f.set_size(end)?) } else { Ok(()) }
        })
    }

    pub fn seek(&self, off: u64, whence: u32) -> Res<u64> {
        self.with(|f| {
            let info = f.info()?;
            let size = info.0.EndOfFile as u64;
            if off >= size {
                return Err(ENXIO);
            }
            let data = match whence {
                SEEK_DATA => true,
                SEEK_HOLE => false,
                _ => return Err(EINVAL),
            };
            if !is_sparse(&info) || info.tag() != 0 {
                return Ok(if data { off } else { size });
            }
            let ask = FILE_ALLOCATED_RANGE_BUFFER { FileOffset: off as i64, Length: (size - off) as i64 };
            let mut range = [FILE_ALLOCATED_RANGE_BUFFER::default(); 64];
            let n = match f.control(FSCTL_QUERY_ALLOCATED_RANGES, &ask, &mut range) {
                Err(Failed(windows_sys::Win32::Foundation::STATUS_BUFFER_OVERFLOW)) => range.len(),
                n => n? / size_of_val(&range[0]),
            };
            let mut at = off;
            for r in &range[..n] {
                let (start, end) = (r.FileOffset as u64, (r.FileOffset + r.Length) as u64);
                match data {
                    true => return Ok(start.max(off)),
                    false if start > at => return Ok(at),
                    false => at = end,
                }
            }
            if data { Err(ENXIO) } else { Ok(at.min(size)) }
        })
    }

    pub fn copy(&self, off: u64, to: &Self, off_to: u64, len: usize, _flags: u32) -> Res<usize> {
        let (Kind::Reader(node), Kind::Own { file: target, .. }) = (&self.kind, &to.kind) else {
            return Err(EOPNOTSUPP);
        };
        let volume = &node.volume;
        let cluster = volume.cluster;
        let aligned = |n: u64| n.is_multiple_of(cluster);
        if !volume.clones || volume.serial != to.open.key.0 || !aligned(off) || !aligned(off_to) {
            return Err(EOPNOTSUPP);
        }
        super::forget_info();
        self.with(|from| {
            let size = from.info()?.0.EndOfFile as u64;
            let len = (len as u64).min(size.saturating_sub(off));
            let target_size = target.info()?.0.EndOfFile as u64;
            let end = off_to + len;
            if len == 0 {
                return Ok(0);
            }
            if !aligned(len) && (off + len < size || end < target_size) {
                return Err(EOPNOTSUPP);
            }
            if end > target_size {
                target.set_size(end)?;
            }
            let extents = DUPLICATE_EXTENTS_DATA {
                FileHandle: from.raw(),
                SourceFileOffset: off as i64,
                TargetFileOffset: off_to as i64,
                ByteCount: len.next_multiple_of(cluster) as i64,
            };
            match target.tell(FSCTL_DUPLICATE_EXTENTS_TO_FILE, &extents) {
                Ok(_) => Ok(len as usize),
                Err(e) => {
                    tracing::debug!("cannot share blocks: {:#x}", e.0);
                    if end > target_size {
                        target.set_size(target_size)?;
                    }
                    Err(EOPNOTSUPP)
                }
            }
        })
    }
}

fn make_sparse(file: &Handle) {
    if let Err(e) = file.tell(FSCTL_SET_SPARSE, &())
        && e != Failed(STATUS_ACCESS_DENIED)
    {
        tracing::debug!("cannot make a file sparse: {:#x}", e.0);
    }
}

fn in_pieces(iov: &[iovec]) -> bool {
    let len: usize = iov.iter().map(|v| v.iov_len).sum();
    iov.len() < 2 || len / iov.len() >= LARGE_PIECE || len > BOUNCE
}

fn each_piece(iov: &[iovec], f: impl Fn(&iovec, u64) -> Result<usize, Failed>) -> Res<usize> {
    let mut done = 0;
    for v in iov.iter().filter(|v| v.iov_len > 0) {
        match f(v, done as u64) {
            Err(e) if done == 0 => return Err(e.into()),
            Err(_) => break,
            Ok(n) => {
                done += n;
                if n < v.iov_len {
                    break;
                }
            }
        }
    }
    Ok(done)
}

/// # Safety
/// `iov` must describe memory that is valid for writes.
unsafe fn read(file: &Handle, t: &mut Thread, iov: &[iovec], off: u64) -> Res<usize> {
    if in_pieces(iov) {
        // SAFETY: guaranteed by the caller.
        return each_piece(iov, |v, done| unsafe { file.read(v.iov_base, v.iov_len, off + done) });
    }
    let len: usize = iov.iter().map(|v| v.iov_len).sum();
    let buf = t.bounce();
    // SAFETY: `in_pieces` made sure that it fits into our buffer.
    let n = unsafe { file.read(buf.as_mut_ptr().cast(), len, off)? };
    let mut rest = &buf[..n];
    for v in iov {
        let (now, later) = rest.split_at(v.iov_len.min(rest.len()));
        // SAFETY: guaranteed by the caller, and the guest has no access to our buffer.
        unsafe { std::ptr::copy_nonoverlapping(now.as_ptr(), v.iov_base.cast(), now.len()) };
        rest = later;
    }
    Ok(n)
}

/// # Safety
/// `iov` must describe memory that is valid for reads.
unsafe fn gather(iov: &[iovec], buf: &mut [u8]) {
    let mut at = 0;
    for v in iov {
        let n = v.iov_len.min(buf.len() - at);
        // SAFETY: guaranteed by the caller, and the guest has no access to our buffer.
        unsafe { std::ptr::copy_nonoverlapping(v.iov_base.cast(), buf[at..].as_mut_ptr(), n) };
        at += n;
    }
}

impl Thread {
    fn bounce(&mut self) -> &mut [u8] {
        if self.bounce.is_empty() {
            self.bounce = vec![0; BOUNCE];
        }
        &mut self.bounce
    }
}
