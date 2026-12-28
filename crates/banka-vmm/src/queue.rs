use std::sync::Arc;
use std::sync::atomic::{Ordering, fence};

use banka_os::iovec;

use crate::mem::GuestMemory;

const F_NEXT: u16 = 1;
const F_WRITE: u16 = 2;
const F_INDIRECT: u16 = 4;

const MAX_CHAIN: usize = 1024;
/// Most bytes in a chain. The standard forbids more than 4 GiB, which guest memory does not
/// prevent, since descriptors may overlap.
const MAX_LEN: u64 = u32::MAX as u64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("guest driver violated the virtqueue protocol: {0}")]
pub struct QueueError(pub &'static str);

type Result<T> = std::result::Result<T, QueueError>;

#[derive(Debug, Clone, Copy, Default)]
pub struct QueueLayout {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

pub struct Queue {
    mem: Arc<GuestMemory>,
    layout: QueueLayout,
    event_idx: bool,
    next_avail: u16,
    next_used: u16,
    signalled_used: u16,
    signalled_valid: bool,
    access: bool,
}

#[derive(Default)]
pub struct Chain {
    pub head: u16,
    pub readable: Vec<iovec>,
    pub writable: Vec<iovec>,
}

// SAFETY: the pointers refer to guest RAM, which outlives all device threads and is not
// tied to a thread.
unsafe impl Send for Chain {}

impl Chain {
    pub fn readable_len(&self) -> usize {
        self.readable.iter().map(|v| v.iov_len).sum()
    }

    pub fn writable_len(&self) -> usize {
        self.writable.iter().map(|v| v.iov_len).sum()
    }
}

pub fn copy_from_iov(iov: &[iovec], mut skip: usize, dst: &mut [u8]) -> usize {
    let mut done = 0;
    for v in iov {
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let n = (v.iov_len - skip).min(dst.len() - done);
        if n == 0 {
            break;
        }
        // SAFETY: iovecs built by `Queue::pop` are in bounds, and `dst` is not guest memory.
        unsafe {
            std::ptr::copy_nonoverlapping(v.iov_base.cast::<u8>().add(skip), dst.as_mut_ptr().add(done), n);
        }
        done += n;
        skip = 0;
    }
    done
}

pub fn copy_to_iov(iov: &[iovec], mut skip: usize, src: &[u8]) -> usize {
    let mut done = 0;
    for v in iov {
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let n = (v.iov_len - skip).min(src.len() - done);
        if n == 0 {
            break;
        }
        // SAFETY: iovecs built by `Queue::pop` are in bounds, and `src` is not guest memory.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr().add(done), v.iov_base.cast::<u8>().add(skip), n);
        }
        done += n;
        skip = 0;
    }
    done
}

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

impl Queue {
    pub fn new(mem: Arc<GuestMemory>, layout: QueueLayout, event_idx: bool) -> Result<Self> {
        let n = usize::from(layout.size);
        if n == 0 || !n.is_power_of_two() {
            return Err(QueueError("bad queue size"));
        }
        let ok = layout.desc.is_multiple_of(16)
            && layout.avail.is_multiple_of(2)
            && layout.used.is_multiple_of(4)
            && mem.ptr(layout.desc, n * 16).is_some()
            && mem.ptr(layout.avail, 6 + n * 2).is_some()
            && mem.ptr(layout.used, 6 + n * 8).is_some();
        if !ok {
            return Err(QueueError("ring outside of guest memory"));
        }
        Ok(Self {
            mem,
            layout,
            event_idx,
            next_avail: 0,
            next_used: 0,
            signalled_used: 0,
            signalled_valid: false,
            access: true,
        })
    }

    pub fn without_access(self) -> Self {
        Self { access: false, ..self }
    }

    pub fn size(&self) -> u16 {
        self.layout.size
    }

    fn mask(&self, idx: u16) -> u64 {
        u64::from(idx & (self.layout.size - 1))
    }

    pub fn available(&self) -> Result<u16> {
        let idx = self.mem.load_acquire(self.layout.avail + 2).ok_or(QueueError("avail"))?;
        let n = idx.wrapping_sub(self.next_avail);
        if n > self.layout.size { Err(QueueError("avail index jumped")) } else { Ok(n) }
    }

    fn read_desc(&self, table: u64, idx: u16) -> Result<Desc> {
        let base = table + u64::from(idx) * 16;
        let raw: Option<(u64, u64)> = self.mem.read(base).zip(self.mem.read(base + 8));
        let (addr, rest) = raw.ok_or(QueueError("descriptor outside of guest memory"))?;
        Ok(Desc { addr, len: rest as u32, flags: (rest >> 32) as u16, next: (rest >> 48) as u16 })
    }

    pub fn pop(&mut self, chain: &mut Chain) -> Result<bool> {
        chain.readable.clear();
        chain.writable.clear();
        if self.available()? == 0 {
            return Ok(false);
        }
        let slot = self.layout.avail + 4 + self.mask(self.next_avail) * 2;
        let head: u16 = self.mem.read(slot).ok_or(QueueError("avail"))?;
        if head >= self.layout.size {
            return Err(QueueError("descriptor index out of range"));
        }
        chain.head = head;
        self.next_avail = self.next_avail.wrapping_add(1);

        let (mut table, mut limit, mut idx) = (self.layout.desc, u32::from(self.layout.size), head);
        let (mut indirect, mut total) = (false, 0);
        for _ in 0..MAX_CHAIN {
            let d = self.read_desc(table, idx)?;
            if d.flags & F_INDIRECT != 0 {
                if indirect || d.flags & F_NEXT != 0 || d.len == 0 || !d.len.is_multiple_of(16) {
                    return Err(QueueError("bad indirect descriptor"));
                }
                if self.mem.ptr(d.addr, d.len as usize).is_none() {
                    return Err(QueueError("indirect table outside of guest memory"));
                }
                indirect = true;
                (table, limit, idx) = (d.addr, d.len / 16, 0);
                continue;
            }
            let len = d.len as usize;
            let ptr = if self.access { self.mem.ptr(d.addr, len) } else { self.mem.locate(d.addr, len) };
            let ptr = ptr.ok_or(QueueError("buffer outside of guest memory"))?;
            total += u64::from(d.len);
            if total > MAX_LEN {
                return Err(QueueError("descriptor chain too large"));
            }
            let iov = iovec { iov_base: ptr.cast(), iov_len: len };
            if d.flags & F_WRITE != 0 {
                chain.writable.push(iov);
            } else if chain.writable.is_empty() {
                chain.readable.push(iov);
            } else {
                return Err(QueueError("readable buffer after writable one"));
            }
            if d.flags & F_NEXT == 0 {
                return Ok(true);
            }
            idx = d.next;
            if u32::from(idx) >= limit {
                return Err(QueueError("descriptor index out of range"));
            }
        }
        Err(QueueError("descriptor chain too long"))
    }

    pub fn unpop(&mut self, n: u16) {
        self.next_avail = self.next_avail.wrapping_sub(n);
    }

    pub fn stage_used(&mut self, ahead: u16, head: u16, len: u32) {
        let slot = self.layout.used + 4 + self.mask(self.next_used.wrapping_add(ahead)) * 8;
        self.mem.write(slot, u64::from(head) | u64::from(len) << 32);
    }

    pub fn publish_used(&mut self, n: u16) {
        self.next_used = self.next_used.wrapping_add(n);
        if let Some(idx) = self.mem.atomic_u16(self.layout.used + 2) {
            idx.store(self.next_used, Ordering::Release);
        }
    }

    pub fn push_used(&mut self, head: u16, len: u32) {
        self.stage_used(0, head, len);
        self.publish_used(1);
    }

    pub fn should_interrupt(&mut self) -> bool {
        // The used index must be visible before we look at the driver's threshold.
        fence(Ordering::SeqCst);
        if !self.event_idx {
            return self.mem.read::<u16>(self.layout.avail).is_none_or(|flags| flags & 1 == 0);
        }
        let size = u64::from(self.layout.size);
        let event = self.mem.load_acquire(self.layout.avail + 4 + size * 2).unwrap_or(0);
        let (new, old) = (self.next_used, self.signalled_used);
        let valid = std::mem::replace(&mut self.signalled_valid, true);
        self.signalled_used = new;
        !valid || new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
    }

    pub fn disable_kicks(&mut self) {
        if !self.event_idx {
            self.mem.write(self.layout.used, 1u16);
        }
    }

    /// Returns true if chains arrived meanwhile and must be handled first.
    pub fn enable_kicks(&mut self) -> Result<bool> {
        self.enable_kicks_after(0)
    }

    /// Asks for a kick when more than `n` chains are available, or returns true if they are.
    /// To be used when `n` chains stay in the ring because they do not suffice: the driver
    /// compares positions, and one that it has already passed never causes a kick.
    pub fn enable_kicks_after(&mut self, n: u16) -> Result<bool> {
        if self.event_idx {
            let at = self.layout.used + 4 + u64::from(self.layout.size) * 8;
            if let Some(event) = self.mem.atomic_u16(at) {
                event.store(self.next_avail.wrapping_add(n), Ordering::Release);
            }
        } else {
            self.mem.write(self.layout.used, 0u16);
        }
        fence(Ordering::SeqCst);
        Ok(self.available()? > n)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub struct Driver {
        pub mem: Arc<GuestMemory>,
        pub layout: QueueLayout,
        pub avail: u16,
    }

    impl Driver {
        pub fn new(size: u16) -> Self {
            let mem = Arc::new(GuestMemory::new(4 << 20).unwrap());
            let layout = QueueLayout { size, desc: 0x1000, avail: 0x5000, used: 0x6000 };
            Self { mem, layout, avail: 0 }
        }

        pub fn queue(&self, event_idx: bool) -> Queue {
            Queue::new(self.mem.clone(), self.layout, event_idx).unwrap()
        }

        pub fn desc(&self, table: u64, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
            let at = table + u64::from(i) * 16;
            self.mem.write(at, addr).unwrap();
            self.mem.write(at + 8, len).unwrap();
            self.mem.write(at + 12, flags).unwrap();
            self.mem.write(at + 14, next).unwrap();
        }

        pub fn wants_kick(&self, old: u16) -> bool {
            let event: u16 = self.mem.read(self.layout.used + 4 + u64::from(self.layout.size) * 8).unwrap();
            self.avail.wrapping_sub(event).wrapping_sub(1) < self.avail.wrapping_sub(old)
        }

        pub fn publish(&mut self, head: u16) {
            let slot = self.layout.avail + 4 + u64::from(self.avail % self.layout.size) * 2;
            self.mem.write(slot, head).unwrap();
            self.avail = self.avail.wrapping_add(1);
            self.mem.write(self.layout.avail + 2, self.avail).unwrap();
        }
    }

    #[test]
    fn direct_and_indirect_chains() {
        let mut d = Driver::new(8);
        let mut q = d.queue(false);
        let mut c = Chain::default();
        assert_eq!(q.pop(&mut c), Ok(false));

        d.desc(d.layout.desc, 0, 0x10000, 16, F_NEXT, 1);
        d.desc(d.layout.desc, 1, 0x11000, 32, F_WRITE, 0);
        d.publish(0);
        assert_eq!(q.pop(&mut c), Ok(true));
        assert_eq!((c.head, c.readable_len(), c.writable_len()), (0, 16, 32));

        d.desc(0x20000, 0, 0x10000, 1, F_NEXT, 1);
        d.desc(0x20000, 1, 0x10001, 2, F_NEXT, 2);
        d.desc(0x20000, 2, 0x10003, 3, F_WRITE, 0);
        d.desc(d.layout.desc, 5, 0x20000, 48, F_INDIRECT, 0);
        d.publish(5);
        assert_eq!(q.pop(&mut c), Ok(true));
        assert_eq!((c.head, c.readable_len(), c.writable_len()), (5, 3, 3));
    }

    #[test]
    fn hostile_descriptors_are_rejected() {
        let cases: &[(u64, u32, u16, u16)] = &[
            (0x10000, 16, F_NEXT, 0),          // loop
            (0x10000, 16, F_NEXT, 9),          // next out of range
            (4 << 20, 1, 0, 0),                // out of memory
            ((4 << 20) - 4, 8, 0, 0),          // crosses the end
            (0x20000, 15, F_INDIRECT, 0),      // misaligned table
            (1 << 40, 16, F_INDIRECT, 0),      // table out of memory
            (u64::MAX - 7, 16, F_INDIRECT, 0), // table wraps around
            (0x1000, 16, F_INDIRECT, 0),       // nested indirect (points at itself)
        ];
        for &(addr, len, flags, next) in cases {
            let mut d = Driver::new(8);
            let mut q = d.queue(false);
            d.desc(d.layout.desc, 0, addr, len, flags, next);
            d.publish(0);
            assert!(q.pop(&mut Chain::default()).is_err(), "{addr:#x} {len} {flags} {next}");
        }
        let mut d = Driver::new(8);
        let mut q = d.queue(false);
        d.publish(8);
        assert!(q.pop(&mut Chain::default()).is_err());
        d.mem.write(d.layout.avail + 2, 1000u16).unwrap();
        assert!(d.queue(false).available().is_err());
    }

    #[test]
    fn chains_are_limited_to_4_gib() {
        let mut d = Driver::new(8);
        let mut q = d.queue(false);
        let len = 4 << 20;
        for i in 0..1024u16 {
            d.desc(0x1_0000, i, 0, len, F_WRITE | if i < 1022 { F_NEXT } else { 0 }, i + 1);
        }
        d.desc(d.layout.desc, 0, 0x1_0000, 1023 * 16, F_INDIRECT, 0);
        d.publish(0);
        assert_eq!(q.pop(&mut Chain::default()), Ok(true));
        d.desc(0x1_0000, 0, 0, len, F_WRITE | F_NEXT, 0);
        d.publish(0);
        assert!(q.pop(&mut Chain::default()).is_err());
    }

    #[test]
    fn event_idx_suppresses_interrupts() {
        let d = Driver::new(8);
        let mut q = d.queue(true);
        let used_event = d.layout.avail + 4 + 16;
        q.push_used(0, 0);
        assert!(q.should_interrupt());
        d.mem.write(used_event, 3u16).unwrap();
        q.push_used(1, 0);
        assert!(!q.should_interrupt());
        q.push_used(2, 0);
        q.push_used(3, 0);
        assert!(q.should_interrupt());
    }

    #[test]
    fn iov_copies() {
        let d = Driver::new(8);
        let v = |gpa, len| iovec { iov_base: d.mem.ptr(gpa, len).unwrap().cast(), iov_len: len };
        let iov = [v(0x10000, 3), v(0x11000, 0), v(0x12000, 5)];
        assert_eq!(copy_to_iov(&iov, 1, b"abcdefghij"), 7);
        let mut out = [0u8; 16];
        assert_eq!(copy_from_iov(&iov, 2, &mut out), 6);
        assert_eq!(&out[..6], b"bcdefg");
    }
}
