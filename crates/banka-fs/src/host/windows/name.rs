use std::borrow::Cow;
use std::ffi::{CStr, OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Wdk::System::SystemServices::RtlUpcaseUnicodeChar;

use crate::host::Res;
use crate::linux::{EILSEQ, EINVAL, ENAMETOOLONG};

const NAME_MAX: usize = 255;
const PRIVATE: u16 = 0xf000;
const BACKSLASH: u16 = b'\\' as u16;

fn is_special(c: u16) -> bool {
    c < 0x20 || u8::try_from(c).is_ok_and(|c| br#"\:*?"<>|"#.contains(&c))
}

fn is_trailing(c: u16) -> bool {
    c == u16::from(b'.') || c == u16::from(b' ')
}

pub struct Name<'a> {
    guest: &'a CStr,
    wide: Vec<u16>,
    os: OsString,
}

impl<'a> Name<'a> {
    pub fn new(guest: &'a CStr) -> Res<Self> {
        let bytes = guest.to_bytes();
        let mut wide = decode(bytes).ok_or(EILSEQ)?;
        if wide.len() > NAME_MAX {
            return Err(ENAMETOOLONG);
        }
        for c in &mut wide {
            if is_special(*c) {
                *c += PRIVATE;
            }
        }
        if let Some(last) = wide.last_mut()
            && is_trailing(*last)
        {
            *last += PRIVATE;
        }
        if !guest.to_bytes().is_ascii() && to_guest(&wide) != bytes {
            return Err(EILSEQ);
        }
        let os = OsString::from_wide(&wide);
        Ok(Self { guest, wide, os })
    }

    pub fn as_os(&self) -> &OsStr {
        &self.os
    }

    pub fn wide(&self) -> &[u16] {
        &self.wide
    }

    pub fn with_plain_end(&self) -> Option<Vec<u16>> {
        let last = *self.wide.last()?;
        let plain = last.checked_sub(PRIVATE).filter(|c| is_trailing(*c))?;
        let mut wide = self.wide.clone();
        wide.pop();
        wide.push(plain);
        Some(wide)
    }

    /// Whether the guest may give something this name. A file called `nul` cannot be opened or
    /// deleted by most programs, and it is mostly created by mistake, with `> nul`.
    pub fn may_create(&self) -> Res<()> {
        let n = self.guest.to_bytes().to_ascii_uppercase();
        let is_device = match &n[..] {
            b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CONIN$" | b"CONOUT$" => true,
            [b'C', b'O', b'M', d] | [b'L', b'P', b'T', d] => d.is_ascii_digit(),
            _ => false,
        };
        if is_device { Err(EINVAL) } else { Ok(()) }
    }
}

fn decode(mut bytes: &[u8]) -> Option<Vec<u16>> {
    let mut wide = Vec::with_capacity(bytes.len());
    loop {
        let good = match std::str::from_utf8(bytes) {
            Ok(s) => {
                wide.extend(s.encode_utf16());
                return Some(wide);
            }
            Err(e) => e.valid_up_to(),
        };
        let (s, rest) = bytes.split_at(good);
        wide.extend(std::str::from_utf8(s).ok()?.encode_utf16());
        let [0xed, a @ 0xa0..=0xbf, b @ 0x80..=0xbf, rest @ ..] = rest else { return None };
        wide.push(0xd000 | u16::from(a & 0x3f) << 6 | u16::from(b & 0x3f));
        bytes = rest;
    }
}

pub fn guest_differs(wide: &[u16]) -> Option<Vec<u16>> {
    let hides = |c: u16| c.checked_sub(PRIVATE).filter(|c| *c != 0 && is_special(*c));
    let (last, start) = wide.split_last()?;
    let end = last.checked_sub(PRIVATE).filter(|c| is_trailing(*c)).or(hides(*last));
    if end.is_none() && !start.iter().any(|c| hides(*c).is_some()) {
        return None;
    }
    Some(start.iter().map(|c| hides(*c).unwrap_or(*c)).chain([end.unwrap_or(*last)]).collect())
}

pub fn to_guest(wide: &[u16]) -> Vec<u8> {
    let other = guest_differs(wide);
    OsString::from_wide(other.as_deref().unwrap_or(wide)).into_encoded_bytes()
}

fn upcase(c: u16) -> u16 {
    match u8::try_from(c) {
        Ok(c) if c.is_ascii() => c.to_ascii_uppercase().into(),
        // SAFETY: pure function.
        _ => unsafe { RtlUpcaseUnicodeChar(c) },
    }
}

pub fn same_but_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a == b || upcase(*a) == upcase(*b))
}

/// Makes one name of all those that the system takes for the same, except for ASCII case. It is
/// the one that the guest sees, since users think of that when they write patterns. Only `:` and
/// `\` stay in the form that the host has, because they would change the meaning of a path.
pub fn fold(path: &Path) -> Cow<'_, Path> {
    if path.as_os_str().is_ascii() {
        return path.into();
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let mut folded = Vec::with_capacity(wide.len());
    for part in wide.split(|c| *c == BACKSLASH || *c == u16::from(b'/')) {
        if !folded.is_empty() {
            folded.push(BACKSLASH);
        }
        let dots = |g: &[u16]| g.len() < 3 && g.iter().all(|c| *c == u16::from(b'.'));
        let guest = guest_differs(part).filter(|g| !dots(g));
        folded.extend(guest.as_deref().unwrap_or(part).iter().map(|c| match *c {
            c if c == BACKSLASH || c == u16::from(b':') => c + PRIVATE,
            c => fold_char(c),
        }));
    }
    PathBuf::from(OsString::from_wide(&folded)).into()
}

fn fold_char(c: u16) -> u16 {
    if c < 0x80 { c } else { upcase(c) }
}

/// The same for a pattern. `None` if it cannot mean what the user thinks: a backslash takes the
/// special meaning from the character after it, but may be meant to separate directories. It is
/// permitted where it makes sense for a name on Windows.
pub fn fold_pattern(pattern: &str) -> Option<Cow<'_, str>> {
    if pattern.is_ascii() && !pattern.contains(['\\', ':']) {
        return Some(pattern.into());
    }
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        let class = rest.strip_prefix("[:").and_then(|r| r.split_once(":]"));
        let len = match class.filter(|(name, _)| name.bytes().all(|b| b.is_ascii_lowercase())) {
            Some((name, _)) if out.contains('[') && !name.is_empty() => name.len() + 4,
            _ if c == '\\' => {
                let next = rest[1..].chars().next().filter(|c| "[]{}!#, ".contains(*c))?;
                1 + next.len_utf8()
            }
            _ => c.len_utf8(),
        };
        let (now, later) = rest.split_at(len);
        if now == ":" {
            out.push('\u{f03a}')
        } else {
            out.push_str(now)
        }
        rest = later;
    }
    let wide: Vec<u16> = out.encode_utf16().map(fold_char).collect();
    Some(String::from_utf16_lossy(&wide).into())
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    fn host(guest: &[u8]) -> Res<Vec<u16>> {
        Name::new(&CString::new(guest).unwrap()).map(|n| n.wide)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn both_ways() {
        for (guest, on_host) in [
            ("a.txt", "a.txt"),
            ("a:b", "a\u{f03a}b"),
            ("what?", "what\u{f03f}"),
            (r"C:\x", "C\u{f03a}\u{f05c}x"),
            ("new\nline", "new\u{f00a}line"),
            ("a..", "a.\u{f02e}"),
            ("a ", "a\u{f020}"),
            (" .a", " .a"),
            ("Größe 😀", "Größe 😀"),
        ] {
            assert_eq!(host(guest.as_bytes()), Ok(wide(on_host)), "{guest}");
            assert_eq!(to_guest(&wide(on_host)), guest.as_bytes());
        }
        let half = [u16::from(b'x'), 0xd83d, u16::from(b'y')];
        assert_eq!(host(&to_guest(&half)), Ok(half.to_vec()));
    }

    #[test]
    fn refused() {
        assert_eq!(host(b"\xff"), Err(EILSEQ));
        assert_eq!(host("a\u{f03a}b".as_bytes()), Err(EILSEQ));
        assert_eq!(host(b"\xed\xa0\xbd\xed\xb8\x80"), Err(EILSEQ));
        assert!(host(&[b'x'; 255]).is_ok());
        assert_eq!(host(&[b'x'; 256]), Err(ENAMETOOLONG));
        for (n, ok) in [("nul", false), ("Com1", false), ("aux.js", true), ("console", true), ("COM10", true)]
        {
            let n = CString::new(n).unwrap();
            assert_eq!(Name::new(&n).unwrap().may_create().is_ok(), ok, "{n:?}");
        }
    }

    #[test]
    fn case() {
        assert!(same_but_case(&wide("ÜNÏ.txt"), &wide("üNï.TXT")));
        assert!(!same_but_case(&wide("s"), &wide("ſ")));
        assert!(!same_but_case(&wide(".env"), &wide("ENV~1")));
    }
}
