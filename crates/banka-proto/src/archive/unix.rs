use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::Packer;

impl<W: Write> Packer<W> {
    pub(super) fn add_root(&mut self, path: &Path, name: &Path) -> io::Result<()> {
        let (dir, file) = match (path.parent(), path.file_name()) {
            (Some(d), Some(f)) if !d.as_os_str().is_empty() => (d, f),
            (Some(_), Some(f)) => (Path::new("."), f),
            _ => (path, OsStr::new(".")),
        };
        self.add(dir, file, name)
    }

    fn add(&mut self, dir: &Path, file: &OsStr, name: &Path) -> io::Result<()> {
        let path = dir.join(file);
        let done = fs::symlink_metadata(&path).and_then(|meta| {
            let kind = meta.file_type();
            let mut header = tar::Header::new_gnu();
            if kind.is_symlink() {
                let target = fs::read_link(&path)?;
                header.set_metadata(&meta);
                header.set_size(0);
                return Ok(self.tar.append_link(&mut header, name, target));
            }
            if !kind.is_dir() && !kind.is_file() {
                self.skip(name);
                return Ok(Ok(()));
            }
            // Not blocking, should it have become a pipe since.
            let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
            let file = File::options().read(true).custom_flags(flags).open(&path)?;
            let meta = file.metadata()?;
            header.set_metadata(&meta);
            Ok(if meta.is_dir() {
                self.add_dir(file, &meta, name)
            } else {
                self.add_file(file, meta.len(), &mut header, name)
            })
        });
        done.unwrap_or_else(|e| {
            self.fail(name, &e);
            Ok(())
        })
    }

    fn add_dir(&mut self, dir: File, meta: &Metadata, name: &Path) -> io::Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_metadata(meta);
        header.set_size(0);
        self.tar.append_data(&mut header, name, io::empty())?;
        let at = format!("/proc/self/fd/{}", dir.as_raw_fd());
        let at = Path::new(&at);
        match fs::read_dir(at).and_then(Iterator::collect::<io::Result<Vec<_>>>) {
            Ok(entries) => {
                entries.iter().map(fs::DirEntry::file_name).try_for_each(|f| self.add(at, &f, &name.join(&f)))
            }
            Err(e) => {
                self.fail(name, &e);
                Ok(())
            }
        }
    }
}
