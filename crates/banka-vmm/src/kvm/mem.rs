use std::io;

use banka_os::Anonymous;

pub struct Ram(Anonymous);

impl Ram {
    pub fn new(len: usize) -> io::Result<Self> {
        let ram = Anonymous::new(len)?;
        // SAFETY: the range was just mapped.
        unsafe {
            libc::madvise(ram.as_ptr().cast(), len, libc::MADV_HUGEPAGE);
            libc::madvise(ram.as_ptr().cast(), len, libc::MADV_DONTDUMP);
        }
        Ok(Self(ram))
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.0.as_ptr()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn touch(&self, _offset: usize, _len: usize) -> io::Result<()> {
        Ok(())
    }

    pub fn discard(&self, offset: usize, len: usize) -> io::Result<()> {
        // SAFETY: the caller guarantees that the range is within our private mapping.
        if unsafe { libc::madvise(self.as_ptr().add(offset).cast(), len, libc::MADV_DONTNEED) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
