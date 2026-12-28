use std::io;
use std::ptr::{NonNull, null};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

use super::api::Partition;
use crate::mem::{HIGH_RAM_START, MMIO_HOLE_START};

const CHUNK: usize = 2 << 20;
const PATIENCE: Duration = Duration::from_secs(1);

pub struct Ram {
    base: NonNull<u8>,
    len: usize,
    /// Changes only while `change` is locked.
    present: Box<[AtomicU64]>,
    change: Mutex<()>,
    partition: OnceLock<Partition>,
}

// SAFETY: a plain range of memory; accesses are up to the user of the pointer.
unsafe impl Send for Ram {}
// SAFETY: as above.
unsafe impl Sync for Ram {}

impl Ram {
    pub fn new(len: usize) -> io::Result<Self> {
        // SAFETY: fresh memory, nothing that exists is affected.
        let base = unsafe { VirtualAlloc(null(), len, MEM_RESERVE, PAGE_READWRITE) };
        Ok(Self {
            base: NonNull::new(base.cast()).ok_or_else(io::Error::last_os_error)?,
            len,
            present: (0..len.div_ceil(CHUNK).div_ceil(64)).map(|_| AtomicU64::new(0)).collect(),
            change: Mutex::new(()),
            partition: OnceLock::new(),
        })
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.base.as_ptr()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn attach(&self, partition: Partition) {
        let _ = self.partition.set(partition);
    }

    fn bit(&self, chunk: usize) -> (&AtomicU64, u64) {
        (&self.present[chunk / 64], 1 << (chunk % 64))
    }

    #[inline]
    pub fn touch(&self, offset: usize, len: usize) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        (offset / CHUNK..=(offset + len - 1) / CHUNK).try_for_each(|chunk| {
            let (word, bit) = self.bit(chunk);
            if word.load(Ordering::Acquire) & bit != 0 { Ok(()) } else { self.allocate(chunk) }
        })
    }

    pub fn fault(&self, offset: usize) -> io::Result<()> {
        self.allocate(offset / CHUNK)
    }

    #[cold]
    fn allocate(&self, chunk: usize) -> io::Result<()> {
        let started = Instant::now();
        let new = loop {
            match self.commit(chunk) {
                Err(_) if started.elapsed() < PATIENCE => std::thread::sleep(PATIENCE / 50),
                r => break r?,
            }
        };
        if new && let Some(p) = self.partition.get() {
            // Not while others wait for the lock, since this takes far longer.
            let start = (chunk * CHUNK) as u64;
            let hole = if start < MMIO_HOLE_START { 0 } else { HIGH_RAM_START - MMIO_HOLE_START };
            if let Err(e) = p.populate(start + hole, self.chunk_len(chunk) as u64) {
                tracing::debug!("populate: {e}");
            }
        }
        Ok(())
    }

    fn chunk_len(&self, chunk: usize) -> usize {
        CHUNK.min(self.len - chunk * CHUNK)
    }

    fn commit(&self, chunk: usize) -> io::Result<bool> {
        let _guard = self.change.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: within our reservation, and memory that is allocated keeps its contents.
        let ok = unsafe {
            let start = self.as_ptr().add(chunk * CHUNK);
            VirtualAlloc(start.cast(), self.chunk_len(chunk), MEM_COMMIT, PAGE_READWRITE)
        };
        if ok.is_null() {
            return Err(io::Error::last_os_error());
        }
        let (word, bit) = self.bit(chunk);
        Ok(word.fetch_or(bit, Ordering::Release) & bit == 0)
    }

    pub fn discard(&self, offset: usize, len: usize) -> io::Result<()> {
        let end = offset + len;
        let last = if end == self.len { self.len.div_ceil(CHUNK) } else { end / CHUNK };
        let chunks = offset.div_ceil(CHUNK)..last;
        let _guard = self.change.lock().unwrap_or_else(PoisonError::into_inner);
        let mut any = false;
        for chunk in chunks.clone() {
            let (word, bit) = self.bit(chunk);
            any |= word.fetch_and(!bit, Ordering::Relaxed) & bit != 0;
        }
        if !any {
            return Ok(());
        }
        // A guest that goes on using memory that it has reported can make accesses of ours fail.
        // That ends this process, and with it the guest; the addresses remain reserved.
        let len = (chunks.end * CHUNK).min(self.len) - chunks.start * CHUNK;
        // SAFETY: whole pages within our reservation, whose owner does not need them.
        if unsafe { VirtualFree(self.as_ptr().add(chunks.start * CHUNK).cast(), len, MEM_DECOMMIT) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Ram {
    fn drop(&mut self) {
        // SAFETY: releases exactly what `new` has reserved.
        unsafe { VirtualFree(self.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}
