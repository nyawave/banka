use std::io;
use std::ptr::NonNull;

use crate::{map, unmap};

#[derive(Debug)]
pub struct Anonymous {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: a plain range of memory; accesses are up to the user of the pointer.
unsafe impl Send for Anonymous {}
// SAFETY: as above.
unsafe impl Sync for Anonymous {}

impl Anonymous {
    pub fn new(len: usize) -> io::Result<Self> {
        if len == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self { ptr: map(len)?, len })
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.len
    }
}

impl Drop for Anonymous {
    fn drop(&mut self) {
        // SAFETY: releases exactly what `new` has mapped.
        unsafe { unmap(self.ptr, self.len) };
    }
}
