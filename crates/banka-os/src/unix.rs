use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;

use crate::SystemProxy;

pub trait FileExt {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

impl FileExt for File {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, buf, offset)
    }

    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        std::os::unix::fs::FileExt::write_all_at(self, buf, offset)
    }
}

pub trait OpenOptionsExt {
    fn private(&mut self) -> &mut Self;
}

impl OpenOptionsExt for OpenOptions {
    fn private(&mut self) -> &mut Self {
        self.mode(0o600)
    }
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

pub fn check_private_dir(path: &Path) -> io::Result<()> {
    let m = fs::metadata(path)?;
    // SAFETY: trivial getter.
    if m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other(format!("{} must not be accessible to others", path.display())));
    }
    Ok(())
}

pub fn check_own_dir(path: &Path) -> io::Result<()> {
    let m = fs::metadata(path)?;
    // SAFETY: trivial getter.
    if m.mode() & 0o002 != 0 || ![0, unsafe { libc::geteuid() }].contains(&m.uid()) {
        return Err(io::Error::other(format!("{} can be changed by others", path.display())));
    }
    Ok(())
}

pub fn clear(file: &File) -> io::Result<()> {
    file.set_len(0)
}

pub fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path)
}

pub fn open_dir(path: &Path) -> io::Result<File> {
    File::open(path)
}

pub fn patiently<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    f()
}

pub fn users_of(_: &[PathBuf]) -> Vec<String> {
    Vec::new()
}

pub fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

pub fn identity(file: &File) -> io::Result<(u64, u64)> {
    file.metadata().map(|m| (m.dev(), m.ino()))
}

pub fn allocated(path: &Path) -> io::Result<u64> {
    Ok(fs::metadata(path)?.blocks() * 512)
}

pub fn make_sparse(_: &File) -> io::Result<()> {
    Ok(())
}

fn off(v: u64) -> io::Result<libc::off_t> {
    libc::off_t::try_from(v).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))
}

pub fn punch_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    loop {
        // SAFETY: the descriptor is valid for the duration of the call; no memory is passed.
        if unsafe { libc::fallocate(file.as_raw_fd(), mode, off(offset)?, off(len)?) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::EOPNOTSUPP | libc::ENOSYS) => return Err(io::ErrorKind::Unsupported.into()),
            _ => return Err(e),
        }
    }
}

pub fn start_writeback(file: &File, offset: u64, len: u64) {
    if let (Ok(offset), Ok(len)) = (off(offset), off(len)) {
        // SAFETY: the descriptor is valid for the duration of the call; no memory is passed.
        unsafe { libc::sync_file_range(file.as_raw_fd(), offset, len, libc::SYNC_FILE_RANGE_WRITE) };
    }
}

pub(crate) fn try_lock(file: &File, exclusive: bool, wait: bool) -> io::Result<bool> {
    let op = if exclusive { libc::LOCK_EX } else { libc::LOCK_SH } | if wait { 0 } else { libc::LOCK_NB };
    loop {
        // SAFETY: the descriptor is valid for the duration of the call; no memory is passed.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(true);
        }
        match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => {}
            e if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            e => return Err(e),
        }
    }
}

pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    for part in buf.chunks_mut(256) {
        // SAFETY: valid buffer.
        if unsafe { libc::getrandom(part.as_mut_ptr().cast(), part.len(), 0) } != part.len() as isize {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn system_proxy() -> SystemProxy {
    SystemProxy::default()
}

pub(crate) fn map(len: usize) -> io::Result<NonNull<u8>> {
    let prot = libc::PROT_READ | libc::PROT_WRITE;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
    // SAFETY: a fresh anonymous mapping, no existing memory is affected.
    let ptr = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags, -1, 0) };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(ptr.cast()).ok_or_else(|| io::ErrorKind::OutOfMemory.into())
}

/// # Safety
/// The range must stem from [`map`] and not be used any more.
pub(crate) unsafe fn unmap(ptr: NonNull<u8>, len: usize) {
    // SAFETY: guaranteed by the caller.
    unsafe { libc::munmap(ptr.as_ptr().cast(), len) };
}
