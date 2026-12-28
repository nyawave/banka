use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{FileExt as _, OpenOptionsExt as _};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{NonNull, null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DIR_NOT_EMPTY, ERROR_INVALID_FUNCTION,
    ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, GENERIC_ALL,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, GetCompressedFileSizeW, GetFileInformationByHandle,
    INVALID_FILE_SIZE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, ReOpenFile, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources, RmStartSession,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[path = "windows_proxy.rs"]
mod proxy;
pub use proxy::system_proxy;

pub trait FileExt {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

impl FileExt for File {
    fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            match self.seek_read(buf, offset) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => (buf, offset) = (&mut buf[n..], offset + n as u64),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn write_all_at(&self, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            match self.seek_write(buf, offset) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => (buf, offset) = (&buf[n..], offset + n as u64),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

pub trait OpenOptionsExt {
    fn private(&mut self) -> &mut Self;
}

impl OpenOptionsExt for OpenOptions {
    fn private(&mut self) -> &mut Self {
        self
    }
}

pub fn wide(path: &Path) -> Vec<u16> {
    let path = verbatim(path);
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn verbatim(path: &Path) -> PathBuf {
    let Ok(path) = std::path::absolute(path) else { return path.to_owned() };
    let Some(Component::Prefix(p)) = path.components().next() else { return path };
    let mut out = OsString::from(match p.kind() {
        Prefix::Disk(_) => r"\\?\",
        Prefix::UNC(..) => r"\\?\UNC",
        _ => return path,
    });
    let text = path.as_os_str();
    match p.kind() {
        Prefix::UNC(..) => out.push(OsString::from_wide(&text.encode_wide().skip(1).collect::<Vec<_>>())),
        _ => out.push(text),
    }
    out.into()
}

/// # Safety
/// `s` must point to a string that ends with a zero.
pub unsafe fn from_wide(s: *const u16) -> String {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let len = (0..).take_while(|i| *s.add(*i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(s, len))
    }
}

struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: allocated by the system for us, and freed once.
        unsafe { LocalFree(self.0) };
    }
}

pub fn user_sid() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: valid out pointer; the token is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = [0u64; 32];
    let mut len = 0;
    let size = size_of_val(&buf) as u32;
    // SAFETY: the buffer is as long as we say.
    let ok = unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut len) };
    let e = io::Error::last_os_error();
    // SAFETY: opened above.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(e);
    }
    // SAFETY: the buffer holds a TOKEN_USER with a pointer to a SID in the same buffer.
    unsafe { sid_text((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// # Safety
/// `sid` must be valid.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: valid according to the caller. On success, `text` is a string that ends with a zero.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = Local(text.cast());
        Ok(from_wide(text))
    }
}

pub struct PrivateSecurity {
    attributes: SECURITY_ATTRIBUTES,
    _descriptor: Local,
}

impl PrivateSecurity {
    pub fn new() -> io::Result<Self> {
        let user = user_sid()?;
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})");
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut d: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a string that ends with a zero, and a valid out pointer.
        let ok = unsafe {
            let text = sddl.as_ptr();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, &mut d, null_mut())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: d,
            bInheritHandle: 0,
        };
        Ok(Self { attributes, _descriptor: Local(d) })
    }

    pub fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &self.attributes
    }
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let security = PrivateSecurity::new()?;
    // SAFETY: a string that ends with a zero, and attributes that outlive the call.
    if unsafe { CreateDirectoryW(wide(path).as_ptr(), security.as_ptr()) } == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) || !path.is_dir() {
            return Err(e);
        }
    }
    Ok(())
}

pub fn check_private_dir(path: &Path) -> io::Result<()> {
    check_access(path, u32::MAX)
}

pub fn check_own_dir(path: &Path) -> io::Result<()> {
    let change = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
    check_access(path, change | GENERIC_WRITE | GENERIC_ALL)
}

fn check_access(path: &Path, rights: u32) -> io::Result<()> {
    let (mut owner, mut list, mut d): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
        (null_mut(), null_mut(), null_mut());
    // SAFETY: a string that ends with a zero, and valid out pointers. The descriptor stays until the
    // end, and the others point into it.
    let error = unsafe {
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let path = wide(path);
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            what,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut d,
        )
    };
    if error != NO_ERROR {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let _free = Local(d);
    let user = user_sid()?;
    let trusted = |sid: PSID| {
        // SAFETY: points into the descriptor, see above and below.
        let sid = unsafe { sid_text(sid)? };
        // The system, administrators, the system's installer, and the owner under another name.
        // Then there are those of app containers, which restrict further.
        let fixed = ["S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4"];
        io::Result::Ok(
            sid == user
                || fixed.contains(&sid.as_str())
                || sid.starts_with("S-1-5-80-")
                || sid.starts_with("S-1-15-"),
        )
    };
    let refuse = |who: &str| {
        let name = path.display();
        let fix = format!("icacls \"{name}\" /inheritance:r /grant:r \"%USERNAME%:(OI)(CI)F\"");
        Err(io::Error::other(format!("{name} {who}. If it was meant to be private, run this in cmd: {fix}")))
    };
    if !trusted(owner)? {
        return refuse("belongs to somebody else");
    }
    // Without a list, everybody may do everything.
    // SAFETY: null or a valid list.
    let Some(count) = (unsafe { list.as_ref() }).map(|l| l.AceCount) else {
        return refuse("is open for everybody");
    };
    for i in 0..count.into() {
        let mut ace = null_mut();
        // SAFETY: a valid list. All entries begin with a header, and those of this type have the
        // structure used here, in which the identifier begins with the last member.
        unsafe {
            if GetAce(list, i, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            if u32::from((*ace.cast::<ACE_HEADER>()).AceType) != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            if (*ace).Mask & rights != 0 && !trusted((&raw mut (*ace).SidStart).cast())? {
                return refuse("is accessible to others");
            }
        }
    }
    Ok(())
}

pub fn clear(file: &File) -> io::Result<()> {
    // SAFETY: a valid handle; the new one is ours.
    let file = unsafe {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let h = ReOpenFile(file.as_raw_handle(), FILE_WRITE_DATA, share, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_handle(h)
    };
    file.set_len(0)
}

/// Like `fs::canonicalize`, but `C:\dir` instead of `\\?\C:\dir`, which many programs do not
/// understand.
pub fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let full = fs::canonicalize(path)?;
    let Some(Component::Prefix(p)) = full.components().next() else { return Ok(full) };
    let text: Vec<u16> = full.as_os_str().encode_wide().collect();
    let skip = |n: usize| OsString::from_wide(&text[n..]);
    Ok(match p.kind() {
        Prefix::VerbatimDisk(_) => skip(4).into(),
        Prefix::VerbatimUNC(..) => {
            let mut out = OsString::from(r"\");
            out.push(skip(7));
            out.into()
        }
        _ => full,
    })
}

pub fn open_dir(path: &Path) -> io::Result<File> {
    let access = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;
    File::options().access_mode(access).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)
}

/// Repeats what fails only because another program is looking at a file at the moment. Virus
/// scanners and indexers do that to all files that are new.
pub fn patiently<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let start = Instant::now();
    loop {
        match f() {
            Err(e)
                if start.elapsed() < Duration::from_secs(3)
                    && matches!(
                        e.raw_os_error().map(|c| c as u32),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_DIR_NOT_EMPTY)
                    ) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

pub fn users_of(files: &[PathBuf]) -> Vec<String> {
    let names: Vec<Vec<u16>> = files.iter().map(|f| wide(f)).collect();
    let names: Vec<*const u16> = names.iter().map(|n| n.as_ptr()).collect();
    let mut session = 0;
    let mut key = [0; CCH_RM_SESSION_KEY as usize + 1];
    let mut list = vec![RM_PROCESS_INFO::default(); 16];
    let (mut needed, mut n, mut reasons) = (0, list.len() as u32, 0);
    // SAFETY: valid pointers, with the lengths of what they point to.
    let ok = unsafe {
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != NO_ERROR {
            return Vec::new();
        }
        let count = names.len() as u32;
        let ok = RmRegisterResources(session, count, names.as_ptr(), 0, null(), 0, null()) == NO_ERROR
            && RmGetList(session, &mut needed, &mut n, list.as_mut_ptr(), &mut reasons) == NO_ERROR;
        RmEndSession(session);
        ok
    };
    let program = |p: &RM_PROCESS_INFO| {
        let name: Vec<u16> = p.strAppName.iter().copied().take_while(|c| *c != 0).collect();
        format!("{} (process {})", String::from_utf16_lossy(&name), p.Process.dwProcessId)
    };
    if ok { list.iter().take(n as usize).map(program).collect() } else { Vec::new() }
}

pub fn sync_dir(_: &Path) -> io::Result<()> {
    // NTFS journals changes to directories, and offers nothing to wait for one of them.
    Ok(())
}

pub fn identity(file: &File) -> io::Result<(u64, u64)> {
    // SAFETY: plain old data.
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle and out pointer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut i) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((i.dwVolumeSerialNumber.into(), u64::from(i.nFileIndexHigh) << 32 | u64::from(i.nFileIndexLow)))
}

pub fn allocated(path: &Path) -> io::Result<u64> {
    let mut high = 0;
    // SAFETY: a string that ends with a zero, and a valid out pointer.
    let low = unsafe { GetCompressedFileSizeW(wide(path).as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(NO_ERROR as i32) {
            return Err(e);
        }
    }
    Ok(u64::from(high) << 32 | u64::from(low))
}

fn control(file: &File, code: u32, input: *const core::ffi::c_void, len: usize) -> io::Result<()> {
    let mut returned = 0;
    let handle = file.as_raw_handle();
    // SAFETY: callers pass the structure that belongs to the code, or nothing.
    let ok =
        unsafe { DeviceIoControl(handle, code, input, len as u32, null_mut(), 0, &mut returned, null_mut()) };
    if ok != 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => Err(io::ErrorKind::Unsupported.into()),
        _ => Err(e),
    }
}

pub fn make_sparse(file: &File) -> io::Result<()> {
    match control(file, FSCTL_SET_SPARSE, null(), 0) {
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(()),
        r => r,
    }
}

pub fn punch_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let end = offset.checked_add(len).ok_or(io::ErrorKind::InvalidInput)?;
    let (Ok(from), Ok(to)) = (i64::try_from(offset), i64::try_from(end)) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let range = FILE_ZERO_DATA_INFORMATION { FileOffset: from, BeyondFinalZero: to };
    control(file, FSCTL_SET_ZERO_DATA, (&raw const range).cast(), size_of_val(&range))
}

pub fn start_writeback(_: &File, _offset: u64, _len: u64) {}

pub(crate) fn try_lock(file: &File, exclusive: bool, wait: bool) -> io::Result<bool> {
    // Locks are mandatory for the bytes that they cover, so take one that no file has.
    // SAFETY: plain old data.
    let mut at: OVERLAPPED = unsafe { std::mem::zeroed() };
    at.Anonymous.Anonymous.OffsetHigh = 0x4000_0000;
    let flags = if exclusive { LOCKFILE_EXCLUSIVE_LOCK } else { 0 };
    let flags = flags | if wait { 0 } else { LOCKFILE_FAIL_IMMEDIATELY };
    // SAFETY: the handle is not in overlapped mode, so `at` is not used after the call.
    if unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &mut at) } != 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_LOCK_VIOLATION | ERROR_IO_PENDING) if !wait => Ok(false),
        _ => Err(e),
    }
}

pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    for part in buf.chunks_mut(1 << 20) {
        // SAFETY: valid buffer.
        let status = unsafe {
            let flags = BCRYPT_USE_SYSTEM_PREFERRED_RNG;
            BCryptGenRandom(null_mut(), part.as_mut_ptr(), part.len() as u32, flags)
        };
        if status != 0 {
            return Err(io::Error::other(format!("BCryptGenRandom: {status:#x}")));
        }
    }
    Ok(())
}

pub(crate) fn map(len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: fresh memory, nothing that exists is affected.
    let ptr = unsafe { VirtualAlloc(null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
    NonNull::new(ptr.cast()).ok_or_else(io::Error::last_os_error)
}

/// # Safety
/// The range must stem from [`map`] and not be used any more.
pub(crate) unsafe fn unmap(ptr: NonNull<u8>, _len: usize) {
    // SAFETY: guaranteed by the caller.
    unsafe { VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(verbatim(Path::new(r"C:\a\b")), Path::new(r"\\?\C:\a\b"));
        assert_eq!(verbatim(Path::new(r"\\server\share\a")), Path::new(r"\\?\UNC\server\share\a"));
        assert_eq!(verbatim(Path::new(r"\\?\C:\a")), Path::new(r"\\?\C:\a"));
        let dir = tempfile::tempdir().unwrap();
        let real = canonicalize(dir.path()).unwrap();
        assert!(!real.to_str().unwrap().starts_with(r"\\?\"), "{}", real.display());
        assert!(real.is_dir());
    }
}
