use std::cell::RefCell;

use banka_os::Anonymous;

const KEEP: usize = 8;

/// Owner of one buffer. Whoever takes the slice out with [`RingMem::slice`] must drop it before
/// this value.
pub(super) struct RingMem {
    map: Anonymous,
    class: u8,
}

impl RingMem {
    /// # Safety
    ///
    /// The result must not be used after `self` is dropped or returned to a [`RingPool`], and
    /// the method must be called at most once in between.
    pub unsafe fn slice(&self) -> &'static mut [u8] {
        // SAFETY: the mapping is readable, writable, zero-initialized and `len` bytes long; the
        // caller guarantees exclusivity and lifetime.
        unsafe { std::slice::from_raw_parts_mut(self.map.as_ptr(), self.map.len()) }
    }
}

/// Buffer sizes are `65535 << class`. smoltcp treats the unscaled window of its SYN-ACK as if
/// it were scaled; with these sizes that still does not exceed the buffer.
pub(super) const MAX_CLASS: u8 = 4;

const fn class_size(class: u8) -> usize {
    65535 << class
}

#[derive(Default)]
pub(super) struct RingPool {
    free: RefCell<[Vec<RingMem>; MAX_CLASS as usize + 1]>,
}

impl RingPool {
    pub fn take(&self, class: u8) -> std::io::Result<RingMem> {
        let class = class.min(MAX_CLASS);
        match self.free.borrow_mut()[usize::from(class)].pop() {
            Some(m) => Ok(m),
            None => Ok(RingMem { map: Anonymous::new(class_size(class))?, class }),
        }
    }

    pub fn put(&self, mem: RingMem) {
        let mut free = self.free.borrow_mut();
        let list = &mut free[usize::from(mem.class)];
        if list.len() < KEEP {
            list.push(mem);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_reuses_and_is_bounded() {
        let pool = RingPool::default();
        let all: Vec<_> = (0..KEEP + 3).map(|_| pool.take(1).unwrap()).collect();
        for m in &all {
            // SAFETY: called once per buffer, the slice is dropped right away.
            let s = unsafe { m.slice() };
            assert_eq!(s.len(), 131_070);
            s[131_069] = 1;
        }
        all.into_iter().for_each(|m| pool.put(m));
        assert_eq!(pool.free.borrow()[1].len(), KEEP);
    }
}
