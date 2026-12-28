use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{read_message, write_message};

#[cfg_attr(unix, path = "archive/unix.rs")]
#[cfg_attr(windows, path = "archive/windows.rs")]
mod imp;

const MAX_COMPLAINTS: usize = 1000;
const BLOCK: usize = 512;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Packed {
    pub skipped: Vec<String>,
    pub failed: Vec<String>,
}

fn complain(list: &mut Vec<String>, text: String) {
    if list.len() < MAX_COMPLAINTS {
        list.push(text);
    }
}

pub fn causes(e: &(dyn std::error::Error + 'static)) -> String {
    let mut text = e.to_string();
    let mut next = e.source();
    while let Some(e) = next {
        let cause = e.to_string();
        if !text.ends_with(&cause) {
            text = format!("{text}: {cause}");
        }
        next = e.source();
    }
    text
}

/// A file with exactly the length that was announced, even if it changes meanwhile. Otherwise
/// everything behind it in the archive would be garbage.
struct Exact {
    file: File,
    left: u64,
    failed: Option<io::Error>,
}

impl Read for Exact {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.left.min(buf.len() as u64) as usize;
        let mut n = 0;
        if self.failed.is_none() {
            match self.file.read(&mut buf[..len]) {
                Ok(0) if len > 0 => {
                    self.failed = Some(io::Error::other("it became shorter while it was read"));
                }
                Ok(got) => n = got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
                Err(e) => self.failed = Some(e),
            }
        }
        if n == 0 {
            buf[..len].fill(0);
            n = len;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Files change while they are packed, and the directory may belong to somebody we do not trust.
/// So everything is opened relative to its directory and no link is followed.
struct Packer<W: Write> {
    tar: tar::Builder<W>,
    report: Packed,
}

impl<W: Write> Packer<W> {
    fn fail(&mut self, name: &Path, e: &io::Error) {
        complain(&mut self.report.failed, format!("{}: {e}", name.display()));
    }

    fn skip(&mut self, name: &Path) {
        complain(&mut self.report.skipped, name.display().to_string());
    }

    fn add_file(&mut self, file: File, len: u64, header: &mut tar::Header, name: &Path) -> io::Result<()> {
        header.set_size(len);
        let mut data = Exact { file, left: len, failed: None };
        self.tar.append_data(header, name, &mut data)?;
        if let Some(e) = data.failed {
            self.fail(name, &e);
        }
        Ok(())
    }
}

pub fn pack<W: Write>(out: W, path: &Path, name: &Path) -> io::Result<(W, Packed)> {
    let mut p = Packer { tar: tar::Builder::new(out), report: Packed::default() };
    p.add_root(path, name)?;
    Ok((p.tar.into_inner()?, p.report))
}

pub fn write_report(out: &mut impl Write, report: &Packed) -> io::Result<()> {
    write_message(out, report)
}

pub fn read_report(rest: impl Read) -> io::Result<Packed> {
    let mut data = Vec::new();
    rest.take(crate::MAX_MESSAGE as u64).read_to_end(&mut data)?;
    let mut data = &data[..];
    while let Some(d) = data.strip_prefix(&[0; BLOCK]) {
        data = d;
    }
    read_message(&mut data)
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_file as symlink;

    use super::*;

    #[test]
    fn packs_what_can_be_packed() {
        let dir = std::env::temp_dir().join(format!("banka-pack-{}", std::process::id()));
        let long = "d".repeat(150);
        fs::create_dir_all(dir.join("from/sub").join(&long)).unwrap();
        fs::write(dir.join("from/a"), "one").unwrap();
        fs::write(dir.join("from/sub").join(&long).join("z"), "two").unwrap();
        symlink("/nowhere", dir.join("from/link")).unwrap();
        #[cfg(unix)]
        let _socket = std::os::unix::net::UnixListener::bind(dir.join("from/socket")).unwrap();
        #[cfg(windows)]
        imp::tests::special_file(&dir.join("from/socket"));

        let (mut data, report) = pack(Vec::new(), &dir.join("from"), Path::new("x")).unwrap();
        assert_eq!(report, Packed { skipped: vec!["x/socket".into()], failed: vec![] });
        write_report(&mut data, &report).unwrap();

        let mut tar = tar::Archive::new(&data[..]);
        let mut files: Vec<_> = tar
            .entries()
            .unwrap()
            .map(|e| {
                let (mut e, mut content) = (e.unwrap(), String::new());
                e.read_to_string(&mut content).unwrap();
                let link = e.link_name().unwrap().map(|l| l.to_str().unwrap().to_owned());
                (e.path().unwrap().to_str().unwrap().to_owned(), link.unwrap_or(content))
            })
            .collect();
        files.sort();
        let (z, deep) = (format!("x/sub/{long}/z"), format!("x/sub/{long}"));
        let want =
            [("x", ""), ("x/a", "one"), ("x/link", "/nowhere"), ("x/sub", ""), (&deep, ""), (&z, "two")];
        assert_eq!(files, want.map(|(name, text)| (name.to_owned(), text.to_owned())));
        assert_eq!(read_report(tar.into_inner()).unwrap(), report);

        let mut tar = tar::Archive::new(&data[..BLOCK]);
        assert_eq!(tar.entries().unwrap().count(), 1);
        assert!(read_report(tar.into_inner()).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shrinking_files_keep_their_length() {
        let path = std::env::temp_dir().join(format!("banka-exact-{}", std::process::id()));
        fs::write(&path, "abc").unwrap();
        let mut got = Vec::new();
        let mut file = Exact { file: File::open(&path).unwrap(), left: 5, failed: None };
        file.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"abc\0\0");
        assert!(file.failed.is_some());
        fs::remove_file(path).unwrap();
    }
}
