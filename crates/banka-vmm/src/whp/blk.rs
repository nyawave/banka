use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};

use banka_os::iovec;
use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, ReOpenFile, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

/// Pieces of at least this size are transferred on their own. For smaller ones a system call
/// costs more than copying them.
const LARGE: usize = 64 << 10;
const BUFFER: usize = 512 << 10;

pub struct Io {
    /// Opened once more, since Windows handles the requests of one open file one by one.
    file: File,
    buffer: Vec<u8>,
    pieces: Vec<iovec>,
}

// SAFETY: the pointers in `pieces` are only used during a call.
unsafe impl Send for Io {}

impl Io {
    pub fn new(file: &File, read_only: bool) -> io::Result<Self> {
        let access = if read_only { GENERIC_READ } else { GENERIC_READ | GENERIC_WRITE };
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        // SAFETY: valid handle.
        let again = unsafe { ReOpenFile(file.as_raw_handle(), access, share, 0) };
        let file = if again == INVALID_HANDLE_VALUE {
            tracing::debug!("cannot open a disk image twice: {}", io::Error::last_os_error());
            file.try_clone()?
        } else {
            // SAFETY: opened above and owned by nobody else.
            unsafe { File::from_raw_handle(again) }
        };
        Ok(Self { file, buffer: Vec::new(), pieces: Vec::new() })
    }

    /// # Safety
    /// The buffers must be valid for writes.
    pub unsafe fn read(&mut self, iov: &[iovec], skip: usize, len: usize, offset: u64) -> io::Result<()> {
        // SAFETY: guaranteed by the caller.
        unsafe { self.transfer(iov, skip, len, offset, false) }
    }

    /// # Safety
    /// The buffers must be valid for reads.
    pub unsafe fn write(&mut self, iov: &[iovec], skip: usize, len: usize, offset: u64) -> io::Result<()> {
        // SAFETY: guaranteed by the caller.
        unsafe { self.transfer(iov, skip, len, offset, true) }
    }

    /// # Safety
    /// The buffers must be valid for the access.
    unsafe fn transfer(
        &mut self,
        iov: &[iovec],
        skip: usize,
        len: usize,
        mut offset: u64,
        write: bool,
    ) -> io::Result<()> {
        let mut pieces = std::mem::take(&mut self.pieces);
        merge(iov, skip, len, &mut pieces);
        let mut rest = &pieces[..];
        while let Some(first) = rest.first() {
            let mut total = 0;
            let small = |p: &&iovec| {
                total += p.iov_len;
                p.iov_len < LARGE && total <= BUFFER
            };
            let n = rest.iter().take_while(small).count().max(1);
            let (now, later) = rest.split_at(n);
            rest = later;
            if n == 1 {
                // SAFETY: guaranteed by the caller.
                unsafe { self.call(first.iov_base.cast(), first.iov_len, offset, write) }?;
                offset += first.iov_len as u64;
                continue;
            }
            self.buffer.resize(BUFFER, 0);
            let buffer = self.buffer.as_mut_ptr();
            let len: usize = now.iter().map(|p| p.iov_len).sum();
            let each = |copy: &dyn Fn(*mut u8, *mut u8, usize)| {
                let mut at = 0;
                for p in now {
                    copy(p.iov_base.cast(), buffer.wrapping_add(at), p.iov_len);
                    at += p.iov_len;
                }
            };
            // SAFETY: `len` is at most the size of the buffer, which is not guest memory, and the
            // caller guarantees the rest.
            unsafe {
                if write {
                    each(&|guest, own, n| std::ptr::copy_nonoverlapping(guest, own, n));
                }
                self.call(buffer, len, offset, write)?;
                if !write {
                    each(&|guest, own, n| std::ptr::copy_nonoverlapping(own, guest, n));
                }
            }
            offset += len as u64;
        }
        self.pieces = pieces;
        Ok(())
    }

    /// # Safety
    /// The buffer must be valid for the access.
    unsafe fn call(&self, mut buf: *mut u8, mut len: usize, mut offset: u64, write: bool) -> io::Result<()> {
        while len > 0 {
            let (part, mut done) = (len.min(1 << 30) as u32, 0);
            let mut at = OVERLAPPED::default();
            at.Anonymous.Anonymous.Offset = offset as u32;
            at.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
            let file = self.file.as_raw_handle();
            // SAFETY: the caller guarantees the buffer. The file is not in overlapped mode, so
            // nothing is used after the call.
            let ok = unsafe {
                if write {
                    WriteFile(file, buf, part, &mut done, &mut at)
                } else {
                    ReadFile(file, buf, part, &mut done, &mut at)
                }
            };
            if ok == 0 {
                let e = io::Error::last_os_error();
                let end = e.raw_os_error() == Some(ERROR_HANDLE_EOF as i32);
                return Err(if end { io::ErrorKind::UnexpectedEof.into() } else { e });
            }
            if done == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            // SAFETY: at most to the end of the buffer.
            buf = unsafe { buf.add(done as usize) };
            len -= done as usize;
            offset += u64::from(done);
        }
        Ok(())
    }
}

fn merge(iov: &[iovec], mut skip: usize, mut len: usize, out: &mut Vec<iovec>) {
    out.clear();
    for v in iov {
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let n = (v.iov_len - skip).min(len);
        if n == 0 {
            break;
        }
        let base = v.iov_base.cast::<u8>().wrapping_add(skip);
        match out.last_mut() {
            Some(l) if l.iov_base.cast::<u8>().wrapping_add(l.iov_len) == base => l.iov_len += n,
            _ => out.push(iovec { iov_base: base.cast(), iov_len: n }),
        }
        skip = 0;
        len -= n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scattered() {
        let path = std::env::temp_dir().join(format!("banka-io-{}", std::process::id()));
        let mut open = File::options();
        let file = open.read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        file.set_len(4 << 20).unwrap();
        let mut io = Io::new(&file, false).unwrap();
        let mut data: Vec<u8> = (0..2u32 << 20).map(|i| (i >> 8 ^ i) as u8).collect();
        let base = data.as_mut_ptr();
        let v = |at: usize, len: usize| iovec { iov_base: base.wrapping_add(at).cast(), iov_len: len };
        let mut iov: Vec<iovec> = (0..200).map(|i| v(i * 8192, 4096)).collect();
        iov.push(v(1 << 20 | 1, LARGE));
        iov.push(v((1 << 20 | 1) + LARGE, 7));
        iov.push(v(5, 1));
        let total: usize = iov.iter().map(|v| v.iov_len).sum();
        let mut merged = Vec::new();
        merge(&iov, 0, total, &mut merged);
        assert_eq!(merged.len(), 202);
        let flat = |iov: &[iovec]| {
            let mut out = vec![0; total];
            assert_eq!(crate::queue::copy_from_iov(iov, 0, &mut out), total);
            out
        };
        let want = flat(&iov);
        // SAFETY: all of it is in `data`.
        unsafe {
            io.write(&iov, 16, total - 16, 4096 + 16).unwrap();
            io.write(&iov, 0, 16, 4096).unwrap();
            data.fill(0);
            io.read(&iov, 0, total, 4096).unwrap();
        }
        assert!(flat(&iov) == want);
        // SAFETY: as above.
        let r = unsafe { io.read(&iov, 0, total, (4 << 20) - 100) };
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        drop(io);
        std::fs::remove_file(path).unwrap();
    }
}
