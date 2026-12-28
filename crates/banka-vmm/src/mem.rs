use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU16, Ordering};

use tokio::sync::mpsc::UnboundedSender;

use crate::sys::Ram;
use crate::vm::Exit;

pub const NO_MEMORY: &str = "the host has no memory left for the guest";

pub const MMIO_HOLE_START: u64 = 0xC000_0000;
pub const HIGH_RAM_START: u64 = 1 << 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub gpa: u64,
    pub size: u64,
    pub offset: u64,
}

/// The guest changes this memory at any time, so there must never be Rust references into it, only
/// raw pointers with volatile or byte-wise access.
pub struct GuestMemory {
    ram: Ram,
    regions: Vec<Region>,
    exit: OnceLock<UnboundedSender<Exit>>,
}

/// # Safety
/// Every bit pattern must be valid and the type must have no padding.
pub unsafe trait Pod: Copy {}
// SAFETY: integers satisfy the contract.
unsafe impl Pod for u8 {}
// SAFETY: integers satisfy the contract.
unsafe impl Pod for u16 {}
// SAFETY: integers satisfy the contract.
unsafe impl Pod for u32 {}
// SAFETY: integers satisfy the contract.
unsafe impl Pod for u64 {}

impl GuestMemory {
    pub fn new(size: u64) -> io::Result<Self> {
        let len = usize::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
        if len == 0 || !size.is_multiple_of(4096) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let ram = Ram::new(len)?;
        let low = size.min(MMIO_HOLE_START);
        let mut regions = vec![Region { gpa: 0, size: low, offset: 0 }];
        if size > low {
            regions.push(Region { gpa: HIGH_RAM_START, size: size - low, offset: low });
        }
        Ok(Self { ram, regions, exit: OnceLock::new() })
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn report_to(&self, exit: UnboundedSender<Exit>) {
        let _ = self.exit.set(exit);
    }

    pub fn host_addr(&self, region: &Region) -> u64 {
        self.ram.as_ptr() as u64 + region.offset
    }

    #[cfg(windows)]
    pub fn ram(&self) -> &Ram {
        &self.ram
    }

    #[inline]
    pub fn offset(&self, gpa: u64, len: usize) -> Option<usize> {
        for r in &self.regions {
            if let Some(off) = gpa.checked_sub(r.gpa)
                && off < r.size
            {
                return (len as u64 <= r.size - off).then_some((r.offset + off) as usize);
            }
        }
        None
    }

    #[inline]
    pub fn ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let off = self.offset(gpa, len)?;
        if let Err(e) = self.ram.touch(off, len) {
            if let Some(exit) = self.exit.get() {
                let _ = exit.send(Exit::Error(format!("{NO_MEMORY}: {e}")));
            }
            return None;
        }
        // SAFETY: `off + len` is within the mapping.
        Some(unsafe { self.ram.as_ptr().add(off) })
    }

    pub fn locate(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        // SAFETY: as above.
        self.offset(gpa, len).map(|off| unsafe { self.ram.as_ptr().add(off) })
    }

    #[inline]
    pub fn read<T: Pod>(&self, gpa: u64) -> Option<T> {
        let p = self.ptr(gpa, size_of::<T>())?;
        // SAFETY: in bounds; T is Pod so any (even torn) value is valid.
        Some(unsafe { p.cast::<T>().read_unaligned() })
    }

    #[inline]
    pub fn write<T: Pod>(&self, gpa: u64, value: T) -> Option<()> {
        let p = self.ptr(gpa, size_of::<T>())?;
        // SAFETY: in bounds.
        unsafe { p.cast::<T>().write_unaligned(value) };
        Some(())
    }

    pub fn write_bytes(&self, gpa: u64, data: &[u8]) -> Option<()> {
        let p = self.ptr(gpa, data.len())?;
        // SAFETY: in bounds, and `data` cannot overlap guest memory because nobody can
        // hold a reference into it.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len()) };
        Some(())
    }

    #[inline]
    pub fn atomic_u16(&self, gpa: u64) -> Option<&AtomicU16> {
        let p = self.ptr(gpa, 2)?;
        // SAFETY: in bounds, aligned (checked) and valid for the life of `self`.
        p.cast::<u16>().is_aligned().then(|| unsafe { AtomicU16::from_ptr(p.cast()) })
    }

    #[inline]
    pub fn load_acquire(&self, gpa: u64) -> Option<u16> {
        Some(self.atomic_u16(gpa)?.load(Ordering::Acquire))
    }

    pub fn discard(&self, ptr: *mut u8, len: usize) -> io::Result<()> {
        let off = (ptr as usize).checked_sub(self.ram.as_ptr() as usize);
        let valid = |o: &usize| o.checked_add(len).is_some_and(|end| end <= self.ram.len());
        match off.filter(valid) {
            Some(o) if o.is_multiple_of(4096) && len.is_multiple_of(4096) => self.ram.discard(o, len),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        let m = GuestMemory::new(1 << 20).unwrap();
        assert!(m.ptr(0, 1 << 20).is_some());
        assert!(m.ptr(1, 1 << 20).is_none());
        assert!(m.ptr(u64::MAX, 2).is_none());
        assert!(m.ptr((1 << 20) - 1, 1).is_some());
        assert!(m.ptr(1 << 20, 0).is_none());
        m.write(100, 0xdead_beef_u32).unwrap();
        assert_eq!(m.read::<u32>(100), Some(0xdead_beef));
        assert!(m.atomic_u16(3).is_none());
    }

    #[test]
    fn split_around_hole() {
        let m = GuestMemory::new(MMIO_HOLE_START + (1 << 30)).unwrap();
        assert_eq!(m.regions().len(), 2);
        assert!(m.ptr(MMIO_HOLE_START, 1).is_none());
        assert!(m.ptr(MMIO_HOLE_START - 1, 2).is_none());
        m.write(HIGH_RAM_START, 7u8).unwrap();
        assert_eq!(m.read::<u8>(HIGH_RAM_START), Some(7));
        assert!(m.ptr(HIGH_RAM_START + (1 << 30), 1).is_none());
    }

    #[test]
    fn discard_zeroes() {
        const PART: u64 = 2 << 20;
        let m = GuestMemory::new(4 * PART).unwrap();
        m.write(PART, 1u8).unwrap();
        m.write(2 * PART, 2u8).unwrap();
        let at = |gpa, len: u64| (m.locate(gpa, len as usize).unwrap(), len as usize);
        let (p, len) = at(PART, PART);
        m.discard(p, len).unwrap();
        assert_eq!((m.read::<u8>(PART), m.read::<u8>(2 * PART)), (Some(0), Some(2)));
        assert!(m.discard(p.wrapping_add(100), len).is_err());
        assert!(m.discard(p, 4 * len).is_err());
        assert!(m.discard(p.wrapping_sub(2 * len), len).is_err());
    }
}
