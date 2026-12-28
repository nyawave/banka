use std::ptr::{null, null_mut};

use windows_sys::Wdk::Storage::FileSystem::{
    IO_REPARSE_TAG_LX_BLK, IO_REPARSE_TAG_LX_CHR, IO_REPARSE_TAG_LX_FIFO, IO_REPARSE_TAG_LX_SYMLINK,
    SYMLINK_FLAG_RELATIVE,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_CREATE_SYMBOLIC_LINK_NAME, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
use windows_sys::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
use windows_sys::Win32::System::SystemServices::{
    IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::name::{Name, to_guest};
use super::nt::{Handle, Nt};
use crate::host::Res;
use crate::linux::{EINVAL, EIO, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK};

pub const LX_SYMLINK: u32 = IO_REPARSE_TAG_LX_SYMLINK as u32;
const LX_FIFO: u32 = IO_REPARSE_TAG_LX_FIFO as u32;
const LX_CHR: u32 = IO_REPARSE_TAG_LX_CHR as u32;
const LX_BLK: u32 = IO_REPARSE_TAG_LX_BLK as u32;
const NAME_SURROGATE: u32 = 0x2000_0000;
const MAX_DATA: usize = 16 << 10;
const LX_VERSION: u32 = 2;

/// Not everything with a tag is a link: files from OneDrive and compressed or deduplicated ones
/// have one too, for a driver that provides their content.
pub fn file_type(attributes: u32, tag: u32) -> u32 {
    match tag {
        IO_REPARSE_TAG_AF_UNIX => S_IFSOCK,
        LX_FIFO => S_IFIFO,
        LX_CHR => S_IFCHR,
        LX_BLK => S_IFBLK,
        t if t & NAME_SURROGATE != 0 => S_IFLNK,
        _ if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 => S_IFDIR,
        _ => S_IFREG,
    }
}

pub fn enable_privilege() {
    let mut new = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
    let first = &mut new.Privileges[0];
    first.Attributes = SE_PRIVILEGE_ENABLED;
    let mut token = null_mut();
    // SAFETY: valid pointers, and strings that end with a zero. The handle is new and ours.
    unsafe {
        if LookupPrivilegeValueW(null(), SE_CREATE_SYMBOLIC_LINK_NAME, &mut first.Luid) != 0
            && OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) != 0
        {
            AdjustTokenPrivileges(token, 0, &new, 0, null_mut(), null_mut());
            drop(Handle::from_raw(token));
        }
    }
}

pub fn tag_for(file_type: u32) -> u32 {
    if file_type == S_IFIFO { LX_FIFO } else { IO_REPARSE_TAG_AF_UNIX }
}

fn put(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub fn set_tag(file: &Handle, tag: u32, data: &[u8]) -> Nt<()> {
    let mut buf = tag.to_le_bytes().to_vec();
    put(&mut buf, data.len() as u16);
    put(&mut buf, 0);
    buf.extend_from_slice(data);
    file.tell(FSCTL_SET_REPARSE_POINT, &buf[..])
}

pub fn lx_data(target: &[u8]) -> Vec<u8> {
    [&LX_VERSION.to_le_bytes(), target].concat()
}

pub fn native_data(target: &[u16]) -> Vec<u8> {
    let bytes = size_of_val(target) as u16;
    let mut out = Vec::new();
    for v in [0, bytes, 0, bytes] {
        put(&mut out, v);
    }
    out.extend_from_slice(&SYMLINK_FLAG_RELATIVE.to_le_bytes());
    target.iter().for_each(|c| put(&mut out, *c));
    out
}

pub fn read_target(file: &Handle, drive: u8) -> Res<Vec<u8>> {
    let mut buf = [0u8; MAX_DATA];
    let len = file.control(FSCTL_GET_REPARSE_POINT, &[0u8; 0], &mut buf)?;
    parse(&buf[..len], drive)
}

fn parse(buf: &[u8], drive: u8) -> Res<Vec<u8>> {
    let u16_at = |at: usize| buf.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or(EIO);
    let u32_at = |at: usize| Ok::<_, i32>(u32::from(u16_at(at)?) | u32::from(u16_at(at + 2)?) << 16);
    let text = |base: usize, info: usize| {
        let (off, len) = (usize::from(u16_at(info)?), usize::from(u16_at(info + 2)?));
        let bytes = buf.get(base + off..base + off + len).ok_or(EIO)?;
        Ok::<_, i32>(bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
    };
    match u32_at(0)? {
        LX_SYMLINK => {
            let end = 8 + usize::from(u16_at(4)?);
            buf.get(12..end).map(<[u8]>::to_vec).filter(|_| u32_at(8) == Ok(LX_VERSION)).ok_or(EIO)
        }
        IO_REPARSE_TAG_SYMLINK => {
            let relative = u32_at(16)? & SYMLINK_FLAG_RELATIVE != 0;
            Ok(translate(&text(20, 8)?, relative, drive))
        }
        IO_REPARSE_TAG_MOUNT_POINT => Ok(translate(&text(16, 8)?, false, drive)),
        _ => Err(EINVAL),
    }
}

fn translate(target: &[u16], relative: bool, drive: u8) -> Vec<u8> {
    const BACKSLASH: u16 = b'\\' as u16;
    let parts = |t: &[u16]| t.split(|c| *c == BACKSLASH).map(to_guest).collect::<Vec<_>>().join(&b'/');
    if relative {
        let mut out = parts(target);
        if out.starts_with(b"/") {
            out = [b"/", &[drive][..], &out].concat();
        }
        return out;
    }
    let nt: Vec<u16> = r"\??\".encode_utf16().collect();
    let path = target.strip_prefix(&nt[..]).unwrap_or(target);
    let mut out = match path {
        [d, colon, rest @ ..] if *colon == u16::from(b':') && (*d as u8 as char).is_ascii_alphabetic() => {
            [b"/", &[(*d as u8).to_ascii_lowercase()][..], &parts(rest)].concat()
        }
        _ => [b"/", &parts(path)[..]].concat(),
    };
    while out.len() > 1 && out.ends_with(b"/") {
        out.pop();
    }
    out
}

/// Only relative ones: the guest's root is not that of the host. `None` in the list stands for `..`.
pub fn plain_target(target: &std::ffi::CStr) -> Option<Vec<Option<Vec<u16>>>> {
    let parts = target.to_bytes().split(|b| *b == b'/');
    parts
        .map(|p| match p {
            b"" | b"." => None,
            b".." => Some(None),
            _ => {
                let name = std::ffi::CString::new(p).ok()?;
                Some(Some(Name::new(&name).ok()?.wide().to_vec()))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn targets() {
        for (target, relative, guest) in [
            (r"\??\C:\Users\me", false, "/c/Users/me"),
            (r"\??\C:\", false, "/c"),
            (r"\??\UNC\server\share", false, "/UNC/server/share"),
            (r"..\lib\x.js", true, "../lib/x.js"),
            (r"\tools", true, "/d/tools"),
            ("a\u{f03a}b", true, "a:b"),
        ] {
            assert_eq!(translate(&wide(target), relative, b'd'), guest.as_bytes());
        }
    }

    #[test]
    fn data() {
        let with_head = |tag: u32, data: Vec<u8>| {
            [&tag.to_le_bytes()[..], &(data.len() as u32).to_le_bytes(), &data].concat()
        };
        let native = with_head(IO_REPARSE_TAG_SYMLINK, native_data(&wide(r"..\größe")));
        assert_eq!(parse(&native, b'c'), Ok("../größe".into()));
        let lx = with_head(LX_SYMLINK, lx_data(b"/usr/bin//x"));
        assert_eq!(parse(&lx, b'c'), Ok(b"/usr/bin//x".to_vec()));
        for buf in [&native[..], &lx] {
            for len in 0..buf.len() {
                assert!(parse(&buf[..len], b'c').is_err());
            }
        }
    }

    #[test]
    fn plain() {
        let t = |s: &str| plain_target(&std::ffi::CString::new(s).unwrap());
        assert_eq!(t("../a/b"), Some(vec![None, Some(wide("a")), Some(wide("b"))]));
        for other in ["/a", "a/", "./a", "a//b", ""] {
            assert_eq!(t(other), None, "{other}");
        }
    }
}
