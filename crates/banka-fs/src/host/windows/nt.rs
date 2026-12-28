use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::{NtClose, OBJECT_ATTRIBUTES};
use windows_sys::Wdk::Storage::FileSystem::*;
use windows_sys::Wdk::System::SystemServices::SL_RESTART_SCAN;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

use crate::linux::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed(pub NTSTATUS);

pub type Nt<T> = Result<T, Failed>;

impl From<Failed> for i32 {
    fn from(e: Failed) -> i32 {
        match e.0 {
            STATUS_OBJECT_NAME_NOT_FOUND
            | STATUS_OBJECT_PATH_NOT_FOUND
            | STATUS_OBJECT_NAME_INVALID
            | STATUS_OBJECT_PATH_SYNTAX_BAD
            | STATUS_NO_SUCH_FILE => ENOENT,
            STATUS_OBJECT_NAME_COLLISION => EEXIST,
            STATUS_SHARING_VIOLATION
            | STATUS_FILE_LOCK_CONFLICT
            | STATUS_LOCK_NOT_GRANTED
            | STATUS_CANNOT_DELETE
            | STATUS_DELETE_PENDING
            | STATUS_USER_MAPPED_FILE => EBUSY,
            STATUS_ACCESS_DENIED | STATUS_VIRUS_INFECTED | STATUS_VIRUS_DELETED => EACCES,
            STATUS_PRIVILEGE_NOT_HELD => EPERM,
            STATUS_DIRECTORY_NOT_EMPTY => ENOTEMPTY,
            STATUS_NOT_A_DIRECTORY => ENOTDIR,
            STATUS_FILE_IS_A_DIRECTORY => EISDIR,
            STATUS_NOT_SAME_DEVICE => EXDEV,
            STATUS_DISK_FULL => ENOSPC,
            STATUS_QUOTA_EXCEEDED | STATUS_DISK_QUOTA_EXCEEDED => EDQUOT,
            STATUS_MEDIA_WRITE_PROTECTED => EROFS,
            STATUS_TOO_MANY_LINKS => EMLINK,
            STATUS_NAME_TOO_LONG => ENAMETOOLONG,
            STATUS_FILE_DELETED => ESTALE,
            STATUS_NOT_SUPPORTED | STATUS_INVALID_DEVICE_REQUEST => EOPNOTSUPP,
            STATUS_INSUFFICIENT_RESOURCES | STATUS_NO_MEMORY => ENOMEM,
            other => {
                tracing::debug!("file system says {other:#x}");
                EIO
            }
        }
    }
}

impl From<Failed> for std::io::Error {
    fn from(e: Failed) -> Self {
        // SAFETY: pure conversion.
        Self::from_raw_os_error(unsafe { RtlNtStatusToDosError(e.0) } as i32)
    }
}

fn check(status: NTSTATUS) -> Nt<()> {
    if status >= 0 { Ok(()) } else { Err(Failed(status)) }
}

pub struct Handle(HANDLE);

// SAFETY: handles belong to the process, not to a thread.
unsafe impl Send for Handle {}
// SAFETY: as above, and the system synchronizes their use.
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: ours, and closed once.
        unsafe { NtClose(self.0) };
    }
}

thread_local! {
    static DONE: Handle = {
        // SAFETY: no names, no attributes.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        assert!(!event.is_null(), "cannot create an event");
        Handle(event)
    };
}

/// # Safety
/// What the request refers to must be valid until this returns.
unsafe fn finish(call: impl FnOnce(HANDLE, *mut IO_STATUS_BLOCK) -> NTSTATUS) -> Nt<usize> {
    DONE.with(|event| {
        let mut io = IO_STATUS_BLOCK::default();
        let mut status = call(event.0, &mut io);
        if status == STATUS_PENDING {
            // SAFETY: a valid event, and the request has filled `io` once it is signalled. The
            // compiler knows that `io` may change because the request has its address.
            status = unsafe {
                WaitForSingleObject(event.0, INFINITE);
                (&raw const io.Anonymous.Status).read_volatile()
            };
        }
        check(status)?;
        // SAFETY: as above.
        Ok(unsafe { (&raw const io.Information).read_volatile() })
    })
}

#[derive(Clone, Copy)]
pub enum What<'a> {
    Name(&'a [u16]),
    Id(u64),
}

pub struct How<'a> {
    pub access: u32,
    pub disposition: u32,
    pub options: u32,
    pub attributes: u32,
    pub ea: &'a [u8],
    pub processed: bool,
}

impl How<'_> {
    pub const fn existing(access: u32) -> Self {
        Self { access, disposition: FILE_OPEN, options: 0, attributes: 0, ea: &[], processed: false }
    }
}

const FILE_CREATED: usize = 2;
const LOOK: u32 = FILE_READ_ATTRIBUTES | FILE_READ_EA;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn with_object<R>(at: HANDLE, what: &What<'_>, flags: u32, f: impl FnOnce(&OBJECT_ATTRIBUTES) -> R) -> R {
    let (at_bytes, len) = match what {
        What::Name(n) => (n.as_ptr().cast_mut(), size_of_val(*n)),
        What::Id(id) => ((&raw const *id).cast_mut().cast(), size_of_val(id)),
    };
    let name = UNICODE_STRING { Length: len as u16, MaximumLength: len as u16, Buffer: at_bytes };
    f(&OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: at,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | flags,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    })
}

/// Win32 cannot open names relative to a directory, and changes some: `a.` to `a`, `nul` to a device.
fn open_at(at: HANDLE, what: What<'_>, how: &How<'_>) -> Nt<(Handle, bool)> {
    let mut handle = null_mut();
    let mut io = IO_STATUS_BLOCK::default();
    let by_id = if matches!(what, What::Id(_)) { FILE_OPEN_BY_FILE_ID } else { 0 };
    let (flags, itself) = if how.processed { (OBJ_DONT_REPARSE, 0) } else { (0, FILE_OPEN_REPARSE_POINT) };
    // SAFETY: everything outlives the call, which does not return before the file is open.
    let status = with_object(at, &what, flags, |object| unsafe {
        NtCreateFile(
            &mut handle,
            how.access | LOOK | SYNCHRONIZE,
            object,
            &mut io,
            null(),
            how.attributes,
            SHARE_ALL,
            how.disposition,
            how.options | by_id | itself,
            if how.ea.is_empty() { null() } else { how.ea.as_ptr().cast() },
            how.ea.len() as u32,
        )
    });
    check(status)?;
    Ok((Handle(handle), io.Information == FILE_CREATED))
}

pub fn open_path(path: &[u16], how: &How<'_>) -> Nt<Handle> {
    open_at(null_mut(), What::Name(path), how).map(|(h, _)| h)
}

#[derive(Clone, Copy)]
pub struct Info(pub FILE_STAT_LX_INFORMATION);

impl Info {
    pub fn id(&self) -> u64 {
        self.0.FileId as u64
    }

    pub fn tag(&self) -> u32 {
        if self.0.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 { self.0.ReparseTag } else { 0 }
    }
}

/// ReFS has ids of 128 bits, which only a volume with unusually many files needs. It reports all
/// of those that do not fit as the same one, so we cannot tell such files apart.
fn with_id(info: FILE_STAT_LX_INFORMATION) -> Nt<Info> {
    if info.FileId == -1 { Err(Failed(STATUS_NOT_SUPPORTED)) } else { Ok(Info(info)) }
}

impl Handle {
    /// # Safety
    /// `handle` must be open and nobody else's.
    pub unsafe fn from_raw(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn open(&self, what: What<'_>, how: &How<'_>) -> Nt<Self> {
        open_at(self.0, what, how).map(|(h, _)| h)
    }

    pub fn create(&self, name: &[u16], how: &How<'_>) -> Nt<(Self, bool)> {
        open_at(self.0, What::Name(name), how)
    }

    fn query<T: Default>(&self, class: FILE_INFORMATION_CLASS) -> Nt<T> {
        let mut out = T::default();
        let mut io = IO_STATUS_BLOCK::default();
        let len = size_of::<T>() as u32;
        // SAFETY: the buffer is as long as we say, and callers pass a plain struct that belongs to
        // the class. Such queries are finished when they return.
        check(unsafe { NtQueryInformationFile(self.0, &mut io, (&raw mut out).cast(), len, class) })?;
        Ok(out)
    }

    fn query_into(&self, class: FILE_INFORMATION_CLASS, buf: &mut Vec<u64>) -> Nt<()> {
        buf.resize(buf.len().max(512), 0);
        loop {
            let mut io = IO_STATUS_BLOCK::default();
            let len = size_of_val(&buf[..]) as u32;
            // SAFETY: the buffer is as long as we say. Such queries are finished when they return.
            let status =
                unsafe { NtQueryInformationFile(self.0, &mut io, buf.as_mut_ptr().cast(), len, class) };
            match status {
                STATUS_BUFFER_OVERFLOW | STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL
                    if len < 1 << 20 =>
                {
                    buf.resize(buf.len() * 4, 0);
                }
                _ => return check(status),
            }
        }
    }

    fn set<T: ?Sized>(&self, class: FILE_INFORMATION_CLASS, value: &T) -> Nt<()> {
        let mut io = IO_STATUS_BLOCK::default();
        let len = size_of_val(value) as u32;
        // SAFETY: as in `query`.
        check(unsafe { NtSetInformationFile(self.0, &mut io, (&raw const *value).cast(), len, class) })
    }

    pub fn info(&self) -> Nt<Info> {
        self.query(FileStatLxInformation).and_then(with_id)
    }

    pub fn info_of(&self, name: &[u16]) -> Nt<Info> {
        let mut out = FILE_STAT_LX_INFORMATION::default();
        let mut io = IO_STATUS_BLOCK::default();
        let len = size_of_val(&out) as u32;
        // SAFETY: the buffer is as long as we say, and the call is finished when it returns.
        check(with_object(self.0, &What::Name(name), 0, |object| unsafe {
            NtQueryInformationByName(object, &mut io, (&raw mut out).cast(), len, FileStatLxInformation)
        }))?;
        with_id(out)
    }

    pub fn full_path(&self) -> std::io::Result<PathBuf> {
        let mut buf = vec![0u16; 1 << 15];
        // SAFETY: the buffer is as long as we say.
        let len =
            unsafe { GetFinalPathNameByHandleW(self.0, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
        if len == 0 || len > buf.len() {
            return Err(std::io::Error::last_os_error());
        }
        let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
        let path = buf[..len].strip_prefix(&prefix[..]).unwrap_or(&buf[..len]);
        Ok(OsString::from_wide(path).into())
    }

    pub fn path(&self) -> Nt<Vec<u16>> {
        let mut buf = Vec::new();
        self.query_into(FileNormalizedNameInformation, &mut buf)?;
        let bytes = Bytes(&buf);
        Ok(bytes.text(4, bytes.u32(0) as usize / 2).to_vec())
    }

    pub fn names(&self) -> Nt<Vec<(u64, Vec<u16>)>> {
        let mut buf = Vec::new();
        self.query_into(FileHardLinkInformation, &mut buf)?;
        let bytes = Bytes(&buf);
        let mut at = 8;
        let mut names = Vec::new();
        for _ in 0..bytes.u32(4) {
            names.push((bytes.u64(at + 8), bytes.text(at + 20, bytes.u32(at + 16) as usize).to_vec()));
            at += bytes.u32(at) as usize;
        }
        Ok(names)
    }

    pub fn volume_serial(&self) -> Nt<u64> {
        self.query::<FILE_ID_INFORMATION>(FileIdInformation).map(|i| i.VolumeSerialNumber)
    }

    pub fn volume<T: Default>(&self, class: FS_INFORMATION_CLASS) -> Nt<T> {
        let mut out = T::default();
        let mut io = IO_STATUS_BLOCK::default();
        let len = size_of::<T>() as u32;
        // SAFETY: as in `query`.
        let status =
            unsafe { NtQueryVolumeInformationFile(self.0, &mut io, (&raw mut out).cast(), len, class) };
        check(status)?;
        Ok(out)
    }

    pub fn set_basic(&self, basic: &FILE_BASIC_INFORMATION) -> Nt<()> {
        self.set(FileBasicInformation, basic)
    }

    pub fn set_size(&self, size: u64) -> Nt<()> {
        self.set(FileEndOfFileInformation, &(size as i64))
    }

    pub fn set_ea(&self, ea: &[u8]) -> Nt<()> {
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: the buffer is as long as we say, and the call is finished when it returns.
        check(unsafe { NtSetEaFile(self.0, &mut io, ea.as_ptr().cast(), ea.len() as u32) })
    }

    pub fn unlink(&self) -> Nt<()> {
        let flags = FILE_DISPOSITION_DELETE
            | FILE_DISPOSITION_POSIX_SEMANTICS
            | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
        self.set(FileDispositionInformationEx, &flags)
    }

    pub fn rename(&self, dir: &Self, name: &[u16], flags: u32) -> Nt<()> {
        self.set_name(FileRenameInformationEx, dir, name, flags)
    }

    pub fn link(&self, dir: &Self, name: &[u16]) -> Nt<()> {
        self.set_name(FileLinkInformation, dir, name, 0)
    }

    fn set_name(&self, class: FILE_INFORMATION_CLASS, dir: &Self, name: &[u16], flags: u32) -> Nt<()> {
        const NAME: usize = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let len = size_of_val(name);
        let mut buf =
            vec![0u64; (NAME + len).div_ceil(8).max(size_of::<FILE_RENAME_INFORMATION>().div_ceil(8))];
        // SAFETY: the buffer is large enough for the struct with this name, and aligned.
        unsafe {
            let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
            (*info).Anonymous.Flags = flags;
            (*info).RootDirectory = dir.0;
            (*info).FileNameLength = len as u32;
            let to = info.cast::<u8>().add(NAME).cast();
            std::ptr::copy_nonoverlapping(name.as_ptr(), to, name.len());
        }
        self.set(class, &buf[..])
    }

    pub fn control<I: ?Sized, O: ?Sized>(&self, code: u32, input: &I, output: &mut O) -> Nt<usize> {
        let (i, i_len) = (&raw const *input, size_of_val(input) as u32);
        let (o, o_len) = (&raw mut *output, size_of_val(output) as u32);
        // SAFETY: the buffers are as long as we say and outlive the request. Callers use types that
        // go with the code.
        unsafe {
            finish(|event, io| {
                NtFsControlFile(self.0, event, None, null(), io, code, i.cast(), i_len, o.cast(), o_len)
            })
        }
    }

    pub fn tell<I: ?Sized>(&self, code: u32, input: &I) -> Nt<()> {
        self.control(code, input, &mut ()).map(drop)
    }

    /// # Safety
    /// `io` and `output` must stay valid until then.
    pub unsafe fn start<I, O>(
        &self,
        code: u32,
        input: &I,
        output: *mut O,
        io: *mut IO_STATUS_BLOCK,
        context: *const c_void,
    ) -> bool {
        let (i, i_len, o_len) = (&raw const *input, size_of::<I>() as u32, size_of::<O>() as u32);
        // SAFETY: guaranteed by the caller.
        let status = unsafe {
            NtFsControlFile(
                self.0,
                null_mut(),
                None,
                context,
                io,
                code,
                i.cast(),
                i_len,
                output.cast(),
                o_len,
            )
        };
        // Success at once would be reported to the port too.
        status >= 0
    }

    pub fn set_port(&self, port: &Self) -> Nt<()> {
        self.set(FileCompletionInformation, &FILE_COMPLETION_INFORMATION { Port: port.0, Key: null_mut() })
    }

    /// # Safety
    /// `buf` must be valid for writes of `len` bytes.
    pub unsafe fn read(&self, buf: *mut c_void, len: usize, off: u64) -> Nt<usize> {
        let (off, len) = (off as i64, len as u32);
        // SAFETY: valid buffer; everything outlives the request.
        let done = unsafe {
            finish(|event, io| NtReadFile(self.0, event, None, null(), io, buf, len, &off, null()))
        };
        if done == Err(Failed(STATUS_END_OF_FILE)) { Ok(0) } else { done }
    }

    /// # Safety
    /// `buf` must be valid for reads of `len` bytes.
    pub unsafe fn write(&self, buf: *const c_void, len: usize, off: Option<u64>) -> Nt<usize> {
        const TO_END: i64 = 0xffff_ffff_ffff_ffff_u64 as i64;
        let (off, len) = (off.map_or(TO_END, |o| o as i64), len as u32);
        // SAFETY: valid buffer; everything outlives the request.
        unsafe { finish(|event, io| NtWriteFile(self.0, event, None, null(), io, buf, len, &off, null())) }
    }

    pub fn flush(&self, flags: u32) -> Nt<()> {
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: the call is finished when it returns.
        check(unsafe { NtFlushBuffersFileEx(self.0, flags, null(), 0, &mut io) })
    }

    /// `pattern` counts only for the first call on a handle.
    pub fn read_dir(&self, buf: &mut [u64], restart: bool, pattern: Option<&[u16]>) -> Nt<bool> {
        let len = size_of_val(buf) as u32;
        let class = FileIdFullDirectoryInformation;
        let flags = if restart { SL_RESTART_SCAN } else { 0 };
        let pattern = pattern.map(|p| {
            let len = size_of_val(p) as u16;
            UNICODE_STRING { Length: len, MaximumLength: len, Buffer: p.as_ptr().cast_mut() }
        });
        let pattern = pattern.as_ref().map_or(null(), |p| &raw const *p);
        let out = buf.as_mut_ptr().cast();
        // SAFETY: the buffers are as long as we say and outlive the request.
        let done = unsafe {
            finish(|event, io| {
                NtQueryDirectoryFileEx(self.0, event, None, null(), io, out, len, class, flags, pattern)
            })
        };
        match done {
            Ok(_) => Ok(true),
            Err(Failed(STATUS_NO_MORE_FILES | STATUS_NO_SUCH_FILE)) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

pub struct DirEntry<'a> {
    pub id: u64,
    pub attributes: u32,
    pub tag: u32,
    pub name: &'a [u16],
}

pub fn dir_entries(buf: &[u64]) -> impl Iterator<Item = DirEntry<'_>> {
    use std::mem::offset_of;
    type Head = FILE_ID_FULL_DIR_INFORMATION;
    let bytes = Bytes(buf);
    let mut next = Some(0);
    std::iter::from_fn(move || {
        let at = next?;
        let step = bytes.u32(at + offset_of!(Head, NextEntryOffset)) as usize;
        next = (step > 0).then_some(at + step);
        let attributes = bytes.u32(at + offset_of!(Head, FileAttributes));
        let is_reparse = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        let len = bytes.u32(at + offset_of!(Head, FileNameLength)) as usize;
        Some(DirEntry {
            id: bytes.u64(at + offset_of!(Head, FileId)),
            attributes,
            tag: if is_reparse { bytes.u32(at + offset_of!(Head, EaSize)) } else { 0 },
            name: bytes.text(at + offset_of!(Head, FileName), len / 2),
        })
    })
}

struct Bytes<'a>(&'a [u64]);

impl<'a> Bytes<'a> {
    fn get<const N: usize>(&self, at: usize) -> [u8; N] {
        assert!(at + N <= size_of_val(self.0));
        // SAFETY: within the buffer, as just checked, and bytes need no alignment.
        unsafe { self.0.as_ptr().cast::<u8>().add(at).cast::<[u8; N]>().read() }
    }

    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.get(at))
    }

    fn u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.get(at))
    }

    fn text(&self, at: usize, len: usize) -> &'a [u16] {
        assert!(at.is_multiple_of(2) && at + len * 2 <= size_of_val(self.0));
        // SAFETY: within the buffer and aligned, as just checked.
        unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast::<u8>().add(at).cast(), len) }
    }
}
