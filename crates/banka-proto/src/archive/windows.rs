use std::fs::{File, Metadata};
use std::io::{self, Seek, Write};
use std::mem::offset_of;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::UNIX_EPOCH;

use banka_os::FileExt;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    IO_REPARSE_TAG_LX_BLK, IO_REPARSE_TAG_LX_CHR, IO_REPARSE_TAG_LX_FIFO, IO_REPARSE_TAG_LX_SYMLINK,
    NtCreateFile, NtQueryEaFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FULL_DIR_INFO, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_READ_EA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo,
    FileFullDirectoryInfo, GetFileInformationByHandleEx, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows_sys::Win32::System::SystemServices::{
    IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};

use super::Packer;

const LX_SYMLINK: u32 = IO_REPARSE_TAG_LX_SYMLINK as u32;
const LX_FIFO: u32 = IO_REPARSE_TAG_LX_FIFO as u32;
const LX_CHR: u32 = IO_REPARSE_TAG_LX_CHR as u32;
const LX_BLK: u32 = IO_REPARSE_TAG_LX_BLK as u32;
const NAME_SURROGATE: u32 = 0x2000_0000;
const MAX_REPARSE: usize = 16 << 10;

const MAX_DEPTH: usize = 200;

#[derive(Clone, Copy)]
struct Place<'a> {
    dir: Option<&'a File>,
    name: &'a [u16],
}

fn check(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a pure function.
    Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) }.cast_signed()))
}

impl Place<'_> {
    /// Does not follow links with `FILE_OPEN_REPARSE_POINT`, which has to be among the `flags`
    /// unless the result is checked.
    fn open(self, flags: u32) -> io::Result<File> {
        let len = u16::try_from(size_of_val(self.name)).map_err(|_| io::ErrorKind::InvalidFilename)?;
        let name = UNICODE_STRING { Length: len, MaximumLength: len, Buffer: self.name.as_ptr().cast_mut() };
        let at = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.dir.map_or(null_mut(), |d| d.as_raw_handle()),
            ObjectName: &name,
            ..Default::default()
        };
        let access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let options = flags | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
        let mut handle: HANDLE = null_mut();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: all pointers are valid for the call, which is synchronous. The handle is ours.
        unsafe {
            let r = NtCreateFile(
                &mut handle,
                access,
                &at,
                &mut status,
                null(),
                0,
                share,
                FILE_OPEN,
                options,
                null(),
                0,
            );
            check(r)?;
            Ok(File::from_raw_handle(handle))
        }
    }
}

impl<W: Write> Packer<W> {
    pub(super) fn add_root(&mut self, path: &Path, name: &Path) -> io::Result<()> {
        let mut path = banka_os::wide(path);
        path.pop();
        if let Some(p) = path.get_mut(1).filter(|p| **p == u16::from(b'\\')) {
            *p = b'?'.into();
        }
        let name = name.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
        self.add(Place { dir: None, name: &path }, name)
    }

    fn add(&mut self, place: Place<'_>, name: &str) -> io::Result<()> {
        let path = Path::new(name);
        let done = place.open(FILE_OPEN_REPARSE_POINT).and_then(|mut file| {
            let (attributes, tag) = attributes(&file)?;
            let mut header = tar::Header::new_gnu();
            if let Some(target) = link_target(&file, tag)? {
                fill(&mut header, &file.metadata()?, 0o777);
                header.set_entry_type(tar::EntryType::Symlink);
                return Ok(self.tar.append_link(&mut header, path, target));
            }
            match tag {
                IO_REPARSE_TAG_AF_UNIX | LX_FIFO | LX_CHR | LX_BLK => {
                    self.skip(path);
                    return Ok(Ok(()));
                }
                t if t & NAME_SURROGATE != 0 => {
                    return Err(io::Error::other(format!("unknown kind of link ({t:#x})")));
                }
                _ => {}
            }
            // Files in the cloud and the like get their content only if opened the ordinary way.
            // That would follow a link that has taken their place.
            if tag != 0
                || attributes & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0
            {
                let whole = place.open(0)?;
                if banka_os::identity(&whole)? != banka_os::identity(&file)? {
                    return Err(io::Error::other("it was replaced while it was read"));
                }
                file = whole;
            }
            let meta = file.metadata()?;
            fill(&mut header, &meta, mode(&file, &meta));
            Ok(if meta.is_dir() {
                self.add_dir(&file, &mut header, name)
            } else {
                self.add_file(file, meta.len(), &mut header, path)
            })
        });
        done.unwrap_or_else(|e| {
            self.fail(path, &e);
            Ok(())
        })
    }

    fn add_dir(&mut self, dir: &File, header: &mut tar::Header, name: &str) -> io::Result<()> {
        header.set_entry_type(tar::EntryType::Directory);
        self.tar.append_data(header, name, io::empty())?;
        if name.split('/').count() > MAX_DEPTH {
            self.fail(name.as_ref(), &io::Error::other("too deep"));
            return Ok(());
        }
        match entries(dir) {
            Ok(entries) => entries.iter().try_for_each(|e| match String::from_utf16(e) {
                Ok(file) => {
                    self.add(Place { dir: Some(dir), name: e }, &format!("{name}/{}", guest_name(&file)))
                }
                Err(e) => {
                    self.fail(name.as_ref(), &io::Error::other(e));
                    Ok(())
                }
            }),
            Err(e) => {
                self.fail(name.as_ref(), &e);
                Ok(())
            }
        }
    }
}

fn fill(header: &mut tar::Header, meta: &Metadata, mode: u32) {
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_size(0);
    let modified = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    header.set_mtime(modified.map_or(0, |t| t.as_secs()));
}

fn attributes(file: &File) -> io::Result<(u32, u32)> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    let size = size_of_val(&info) as u32;
    // SAFETY: a valid handle and a buffer of the size that belongs to the class.
    let ok = unsafe {
        let info = (&raw mut info).cast();
        GetFileInformationByHandleEx(file.as_raw_handle(), FileAttributeTagInfo, info, size)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let special = info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    Ok((info.FileAttributes, if special { info.ReparseTag } else { 0 }))
}

fn entries(dir: &File) -> io::Result<Vec<Vec<u16>>> {
    let mut out = Vec::new();
    let mut buf = vec![0u64; 8 << 10];
    loop {
        let size = size_of_val(&buf[..]) as u32;
        // SAFETY: a valid handle and buffer.
        let ok = unsafe {
            let buf = buf.as_mut_ptr().cast();
            GetFileInformationByHandleEx(dir.as_raw_handle(), FileFullDirectoryInfo, buf, size)
        };
        if ok == 0 {
            return match io::Error::last_os_error() {
                e if e.raw_os_error() == Some(ERROR_NO_MORE_FILES.cast_signed()) => Ok(out),
                e => Err(e),
            };
        }
        let mut at = buf.as_ptr().cast::<u8>();
        loop {
            // SAFETY: the system has filled the buffer with entries that refer to the next one.
            let next = unsafe {
                let entry = at.cast::<FILE_FULL_DIR_INFO>();
                let name = at.add(offset_of!(FILE_FULL_DIR_INFO, FileName)).cast::<u16>();
                let name = std::slice::from_raw_parts(name, (*entry).FileNameLength as usize / 2);
                if !matches!(name, [0x2e] | [0x2e, 0x2e]) {
                    out.push(name.to_vec());
                }
                (*entry).NextEntryOffset as usize
            };
            if next == 0 {
                break;
            }
            // SAFETY: as above.
            at = unsafe { at.add(next) };
        }
    }
}

fn guest_name(name: &str) -> String {
    let original = |c: char| match u32::from(c) {
        n @ (0xf001..=0xf01f
        | 0xf020
        | 0xf022
        | 0xf02a
        | 0xf02e
        | 0xf03a
        | 0xf03c
        | 0xf03e
        | 0xf03f
        | 0xf07c) => char::from(n as u8),
        _ => c,
    };
    name.chars().map(original).collect()
}

fn link_target(file: &File, tag: u32) -> io::Result<Option<String>> {
    if !matches!(tag, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT | LX_SYMLINK) {
        return Ok(None);
    }
    let mut buf = vec![0u8; MAX_REPARSE];
    let mut len = 0;
    // SAFETY: a valid handle and buffer.
    let ok = unsafe {
        let (out, size) = (buf.as_mut_ptr().cast(), buf.len() as u32);
        let handle = file.as_raw_handle();
        DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, null(), 0, out, size, &mut len, null_mut())
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let target = parse_link(&buf[..len as usize]);
    target.map(Some).ok_or_else(|| io::Error::other("cannot tell what this link refers to"))
}

fn parse_link(data: &[u8]) -> Option<String> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let tag = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
    if tag == LX_SYMLINK {
        return String::from_utf8(data.get(12..8 + usize::from(u16_at(4)?))?.to_vec()).ok();
    }
    let paths = if tag == IO_REPARSE_TAG_SYMLINK { 20 } else { 16 };
    let start = paths + usize::from(u16_at(8)?);
    let bytes = data.get(start..start + usize::from(u16_at(10)?))?;
    let text: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    guest_path(&String::from_utf16(&text).ok()?)
}

fn guest_path(path: &str) -> Option<String> {
    let slashes = |p: &str| p.split('\\').map(guest_name).collect::<Vec<_>>().join("/");
    let Some(full) = path.strip_prefix(r"\??\") else { return Some(slashes(path)) };
    if let Some(share) = full.strip_prefix(r"UNC\") {
        return Some(format!("//{}", slashes(share)));
    }
    let mut chars = full.chars();
    match (chars.next(), chars.next()) {
        (Some(drive), Some(':')) if drive.is_ascii_alphabetic() => {
            Some(format!("/{}{}", drive.to_ascii_lowercase(), slashes(chars.as_str())))
        }
        _ => None,
    }
}

fn mode(file: &File, meta: &Metadata) -> u32 {
    if let Some(m) = stored_mode(file) {
        return m & 0o7777;
    }
    if meta.is_dir() {
        return 0o755;
    }
    let mut start = [0; 4];
    let known = file.read_exact_at(&mut start[..2], 0).is_ok();
    let _ = file.read_exact_at(&mut start[2..], 2);
    let mode = if known && (start[..2] == *b"#!" || start == *b"\x7fELF") { 0o755 } else { 0o644 };
    let _ = (&*file).rewind();
    if meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 { mode & !0o222 } else { mode }
}

fn stored_mode(file: &File) -> Option<u32> {
    const NAME: &[u8] = b"$LXMOD\0";
    let mut ask = [0u8; 12];
    ask[4] = NAME.len() as u8 - 1;
    ask[5..].copy_from_slice(NAME);
    let mut buf = [0u32; 8];
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: buffers that are valid for the call, which is synchronous.
    let r = unsafe {
        let (out, size) = (buf.as_mut_ptr().cast(), size_of_val(&buf) as u32);
        let (list, len) = (ask.as_ptr().cast(), ask.len() as u32);
        NtQueryEaFile(file.as_raw_handle(), &mut status, out, size, true, list, len, null(), true)
    };
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let at = 8 + NAME.len();
    let found = r >= 0 && u16::from_le_bytes([bytes[6], bytes[7]]) == 4;
    found.then(|| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]))
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::Command;

    use windows_sys::Wdk::Storage::FileSystem::NtSetEaFile;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

    use super::super::pack;
    use super::*;

    fn set_reparse(path: &Path, tag: u32, data: &[u8]) {
        let flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
        let f =
            File::options().write(true).create(true).truncate(true).custom_flags(flags).open(path).unwrap();
        let mut buf = tag.to_le_bytes().to_vec();
        buf.extend((data.len() as u32).to_le_bytes());
        buf.extend(data);
        let mut len = 0;
        // SAFETY: a valid handle and buffer.
        let ok = unsafe {
            let (input, size) = (buf.as_ptr().cast(), buf.len() as u32);
            let handle = f.as_raw_handle();
            DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, input, size, null_mut(), 0, &mut len, null_mut())
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    }

    pub fn special_file(path: &Path) {
        set_reparse(path, IO_REPARSE_TAG_AF_UNIX, &[]);
    }

    fn set_mode(path: &Path, mode: u32) {
        let f = File::options().read(true).write(true).open(path).unwrap();
        let mut ea = vec![0, 0, 0, 0, 0, 6, 4, 0];
        ea.extend(b"$LXMOD\0");
        ea.extend(mode.to_le_bytes());
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: a valid handle and buffer.
        let r = unsafe { NtSetEaFile(f.as_raw_handle(), &mut status, ea.as_ptr().cast(), ea.len() as u32) };
        check(r).unwrap();
    }

    #[test]
    fn links_modes_and_names() {
        let dir = banka_os::canonicalize(&std::env::temp_dir()).unwrap();
        let dir = dir.join(format!("banka-pack-win-{}", std::process::id()));
        let from = dir.join("from");
        fs::create_dir_all(from.join("sub")).unwrap();
        fs::create_dir(dir.join("outside")).unwrap();
        fs::write(dir.join("outside/secret"), "secret").unwrap();
        fs::write(from.join("plain"), "text").unwrap();
        fs::write(from.join("empty"), "").unwrap();
        fs::write(from.join("run.sh"), "#!/bin/sh\n").unwrap();
        fs::write(from.join("key"), "k").unwrap();
        set_mode(&from.join("key"), 0o100_600);
        fs::write(from.join("fixed"), "x").unwrap();
        let mut p = fs::metadata(from.join("fixed")).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(from.join("fixed"), p.clone()).unwrap();
        fs::write(from.join("a\u{f03a}b"), "").unwrap();
        std::os::windows::fs::symlink_file(r"sub\file", from.join("relative")).unwrap();
        std::os::windows::fs::symlink_dir(dir.join("outside"), from.join("absolute")).unwrap();
        let mklink = |link: &Path, target: &Path| {
            Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link).arg(target).status().unwrap()
        };
        assert!(mklink(&from.join("junction"), &dir.join("outside")).success());
        set_reparse(&from.join("lx"), LX_SYMLINK, b"\x02\0\0\0/etc/passwd");

        let (data, report) = pack(Vec::new(), &from, Path::new("x")).unwrap();
        assert_eq!(report, super::super::Packed::default());
        let mut tar = tar::Archive::new(&data[..]);
        let mut found: Vec<_> = tar
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let link = e.link_name().unwrap().map(|l| l.to_str().unwrap().to_owned());
                let name = e.path().unwrap().to_str().unwrap().to_owned();
                (name, e.header().mode().unwrap(), link.unwrap_or_default())
            })
            .collect();
        found.sort();
        let outside = guest_path(&format!(r"\??\{}", dir.join("outside").display())).unwrap();
        assert!(outside.starts_with("/c/") || outside.starts_with("/d/"), "{outside}");
        let want = [
            ("x", 0o755, ""),
            ("x/a:b", 0o644, ""),
            ("x/absolute", 0o777, &outside),
            ("x/empty", 0o644, ""),
            ("x/fixed", 0o444, ""),
            ("x/junction", 0o777, &outside),
            ("x/key", 0o600, ""),
            ("x/lx", 0o777, "/etc/passwd"),
            ("x/plain", 0o644, ""),
            ("x/relative", 0o777, "sub/file"),
            ("x/run.sh", 0o755, ""),
            ("x/sub", 0o755, ""),
        ];
        assert_eq!(found, want.map(|(n, m, l)| (n.to_owned(), m, l.to_owned())));

        let (data, _) = pack(Vec::new(), &from.join("run.sh"), Path::new("y")).unwrap();
        assert_eq!(&data[512..522], b"#!/bin/sh\n");
        let (_, report) = pack(Vec::new(), &from.join("missing"), Path::new("y")).unwrap();
        assert_eq!(report.failed.len(), 1);

        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        fs::set_permissions(from.join("fixed"), p).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn deep_directories() {
        let root = std::env::temp_dir().join(format!("banka-pack-deep-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let verbatim = fs::canonicalize(&root).unwrap();
        fs::create_dir_all((0..=MAX_DEPTH).fold(verbatim.clone(), |p, _| p.join("d"))).unwrap();
        let from = root.clone();
        let small = std::thread::Builder::new().stack_size(1 << 20);
        let packed = small.spawn(move || pack(Vec::new(), &from, Path::new("x")).unwrap()).unwrap();
        let (_, report) = packed.join().unwrap();
        assert!(matches!(&report.failed[..], [e] if e.ends_with("too deep")), "{report:?}");
        fs::remove_dir_all(verbatim).unwrap();
    }
}
