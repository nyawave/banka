use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use banka_os::iovec;

pub struct Io(File);

impl Io {
    pub fn new(file: &File, _read_only: bool) -> io::Result<Self> {
        file.try_clone().map(Self)
    }

    /// # Safety
    /// The buffers must be valid for writes.
    pub unsafe fn read(&mut self, iov: &[iovec], skip: usize, len: usize, offset: u64) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
        transfer(iov, skip, len, offset, |iov, n, off| {
            // SAFETY: guaranteed by the caller.
            unsafe { libc::preadv(fd, iov, n, off) }
        })
    }

    /// # Safety
    /// The buffers must be valid for reads.
    pub unsafe fn write(&mut self, iov: &[iovec], skip: usize, len: usize, offset: u64) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
        transfer(iov, skip, len, offset, |iov, n, off| {
            // SAFETY: guaranteed by the caller.
            unsafe { libc::pwritev(fd, iov, n, off) }
        })
    }
}

fn transfer(
    iov: &[iovec],
    mut skip: usize,
    mut len: usize,
    offset: u64,
    call: impl Fn(*const iovec, libc::c_int, libc::off_t) -> isize,
) -> io::Result<()> {
    let mut off = libc::off_t::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut batch: Vec<iovec> = Vec::with_capacity(iov.len());
    while len > 0 {
        batch.clear();
        let (mut s, mut left) = (skip, len);
        for v in iov {
            if s >= v.iov_len {
                s -= v.iov_len;
                continue;
            }
            let n = (v.iov_len - s).min(left);
            if n == 0 || batch.len() == libc::UIO_MAXIOV as usize {
                break;
            }
            // SAFETY: `s` is within the buffer.
            let base = unsafe { v.iov_base.cast::<u8>().add(s) };
            batch.push(iovec { iov_base: base.cast(), iov_len: n });
            left -= n;
            s = 0;
        }
        let n = call(batch.as_ptr(), batch.len() as libc::c_int, off);
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        skip += n as usize;
        len -= n as usize;
        off += n as libc::off_t;
    }
    Ok(())
}
