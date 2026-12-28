use std::ffi::{CStr, CString, OsStr};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use banka_os::iovec;

use super::Res;

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

pub fn check(ret: libc::c_int) -> Res<libc::c_int> {
    if ret < 0 { Err(errno()) } else { Ok(ret) }
}

pub fn check_len(ret: isize) -> Res<usize> {
    usize::try_from(ret).map_err(|_| errno())
}

fn owned(fd: libc::c_int) -> Res<OwnedFd> {
    // SAFETY: the kernel just returned this descriptor to us.
    check(fd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn openat(dir: RawFd, name: &CStr, flags: libc::c_int, mode: u32) -> Res<OwnedFd> {
    let flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY;
    // SAFETY: valid C string.
    owned(unsafe { libc::openat(dir, name.as_ptr(), flags, mode) })
}

pub fn open_beneath(dir: RawFd, path: &Path, flags: libc::c_int) -> Res<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let how = [
        (flags | libc::O_CLOEXEC | libc::O_NOCTTY) as u64,
        0,
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
    ];
    // SAFETY: a valid C string and a struct of the size we say.
    let fd = unsafe { libc::syscall(libc::SYS_openat2, dir, path.as_ptr(), how.as_ptr(), size_of_val(&how)) };
    owned(fd as libc::c_int)
}

pub fn has_exact_names(dir: BorrowedFd<'_>) -> Res<bool> {
    const FS_IOC_GETFLAGS: libc::Ioctl = 0x8008_6601_u32 as libc::Ioctl;
    const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;
    let mut s = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: on success the kernel filled the struct.
    let kind = unsafe {
        check(libc::fstatfs(dir.as_raw_fd(), s.as_mut_ptr()))?;
        s.assume_init().f_type as u32
    };
    // Btrfs, XFS, ZFS, NFS, which never fold; ext4, F2FS, tmpfs, bcachefs and overlayfs, which
    // may do it for single directories.
    match kind {
        0x9123_683e | 0x5846_5342 | 0x2fc1_2fc1 | 0x6969 => Ok(true),
        0xef53 | 0xf2f5_2010 | 0x0102_1994 | 0xca45_1a4e | 0x794c_7630 => {
            let fd = reopen(dir, libc::O_RDONLY | libc::O_DIRECTORY)?;
            let mut flags: libc::c_int = 0;
            // SAFETY: the kernel writes an int, whatever the request's number says.
            let r = unsafe { libc::ioctl(fd.as_raw_fd(), FS_IOC_GETFLAGS, &mut flags) };
            Ok(r < 0 || flags & FS_CASEFOLD_FL == 0)
        }
        _ => Ok(false),
    }
}

pub struct ProcFd([u8; 32]);

impl ProcFd {
    pub fn new(fd: RawFd) -> Self {
        use std::io::Write;
        let mut b = [0u8; 32];
        let _ = write!(&mut b[..31], "/proc/self/fd/{fd}");
        Self(b)
    }

    pub fn as_ptr(&self) -> *const libc::c_char {
        self.0.as_ptr().cast()
    }
}

pub fn reopen(fd: BorrowedFd<'_>, flags: libc::c_int) -> Res<OwnedFd> {
    let path = ProcFd::new(fd.as_raw_fd());
    let flags = flags | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK;
    // SAFETY: valid C string.
    owned(unsafe { libc::open(path.as_ptr(), flags) })
}

pub fn fstat(fd: RawFd) -> Res<libc::stat> {
    fstatat(fd, c"")
}

fn fstatat(dir: RawFd, name: &CStr) -> Res<libc::stat> {
    let mut st = MaybeUninit::uninit();
    let flags = libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: `st` is large enough; on success the kernel filled it.
    unsafe {
        check(libc::fstatat(dir, name.as_ptr(), st.as_mut_ptr(), flags))?;
        Ok(st.assume_init())
    }
}

pub fn location(fd: RawFd, id: (u64, u64)) -> Res<(PathBuf, bool)> {
    const MARK: &[u8] = b" (deleted)";
    let path = path_of(fd)?;
    let Some(name) = path.as_os_str().as_bytes().strip_suffix(MARK) else {
        return Ok((path, false));
    };
    if CString::new(path.as_os_str().as_bytes())
        .is_ok_and(|p| fstatat(libc::AT_FDCWD, &p).is_ok_and(|st| (st.st_dev, st.st_ino) == id))
    {
        return Ok((path, false));
    }
    Ok((OsStr::from_bytes(name).into(), true))
}

pub fn path_of(fd: RawFd) -> Res<PathBuf> {
    let link = ProcFd::new(fd);
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: the buffer is as long as we say.
    let n = check_len(unsafe { libc::readlink(link.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) })?;
    if n == buf.len() {
        return Err(libc::ENAMETOOLONG);
    }
    Ok(PathBuf::from(OsStr::from_bytes(&buf[..n])))
}

pub fn readlinkat(fd: RawFd) -> Res<CString> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: the buffer is as long as we say.
    let n = check_len(unsafe { libc::readlinkat(fd, c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) })?;
    buf.truncate(n);
    CString::new(buf).map_err(|_| libc::EIO)
}

/// Gives the calling thread its own umask of zero: the guest kernel has applied its umask.
pub fn detach_umask() -> Res<()> {
    // SAFETY: only affects the calling thread's filesystem attributes.
    unsafe {
        check(libc::unshare(libc::CLONE_FS))?;
        libc::umask(0);
    }
    Ok(())
}

pub fn renameat2(from: RawFd, old: &CStr, to: RawFd, new: &CStr, flags: u32) -> Res<()> {
    // SAFETY: valid C strings.
    let r = unsafe { libc::syscall(libc::SYS_renameat2, from, old.as_ptr(), to, new.as_ptr(), flags) };
    check(r as libc::c_int).map(drop)
}

/// # Safety
/// `iov` must describe memory that is valid for reads.
pub unsafe fn pwritev2(fd: RawFd, iov: &[iovec], off: u64, flags: libc::c_int) -> Res<usize> {
    // SAFETY: guaranteed by the caller.
    let n = unsafe { libc::syscall(libc::SYS_pwritev2, fd, iov.as_ptr(), iov.len(), off, 0u64, flags) };
    check_len(n as isize)
}
