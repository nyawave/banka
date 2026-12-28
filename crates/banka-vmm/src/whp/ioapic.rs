use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::boot::IOAPIC_PINS;

const PINS: usize = IOAPIC_PINS as usize;
const MASKED: u64 = 1 << 16;
const READ_ONLY: u64 = 1 << 12 | 1 << 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupt {
    pub vector: u8,
    pub destination: u8,
    pub logical: bool,
    pub lowest_priority: bool,
}

pub struct IoApic {
    deliver: Box<dyn Fn(Interrupt) + Send + Sync>,
    index: AtomicU32,
    id: AtomicU32,
    entries: [AtomicU64; PINS],
    pending: AtomicU32,
}

impl IoApic {
    pub fn new(id: u8, deliver: impl Fn(Interrupt) + Send + Sync + 'static) -> Self {
        Self {
            deliver: Box::new(deliver),
            index: AtomicU32::new(0),
            id: AtomicU32::new(u32::from(id) << 24),
            entries: [const { AtomicU64::new(MASKED) }; PINS],
            pending: AtomicU32::new(0),
        }
    }

    pub fn trigger(&self, pin: usize) {
        let entry = self.entries[pin].load(Ordering::SeqCst);
        if entry & MASKED == 0 {
            return self.send(entry);
        }
        self.pending.fetch_or(1 << pin, Ordering::SeqCst);
        // The guest may just have unmasked it, without seeing that it is pending.
        self.catch_up(pin);
    }

    fn catch_up(&self, pin: usize) {
        let entry = self.entries[pin].load(Ordering::SeqCst);
        if entry & MASKED == 0 && self.pending.fetch_and(!(1 << pin), Ordering::SeqCst) & 1 << pin != 0 {
            self.send(entry);
        }
    }

    fn send(&self, entry: u64) {
        let mode = entry >> 8 & 7;
        if mode <= 1 && entry as u8 >= 16 {
            (self.deliver)(Interrupt {
                vector: entry as u8,
                destination: (entry >> 56) as u8,
                logical: entry & 1 << 11 != 0,
                lowest_priority: mode == 1,
            });
        }
    }

    pub fn read(&self, offset: u64) -> u32 {
        let index = self.index.load(Ordering::Relaxed);
        match (offset, index) {
            (0x00, _) => index,
            (0x10, 0) => self.id.load(Ordering::Relaxed),
            (0x10, 1) => 0x11 | (PINS as u32 - 1) << 16,
            (0x10, 0x10..) => match self.entries.get((index as usize - 0x10) / 2) {
                Some(e) => (e.load(Ordering::SeqCst) >> (32 * (index & 1))) as u32,
                None => 0,
            },
            _ => 0,
        }
    }

    pub fn write(&self, offset: u64, v: u32) {
        let index = self.index.load(Ordering::Relaxed);
        match (offset, index) {
            (0x00, _) => self.index.store(v & 0xff, Ordering::Relaxed),
            (0x10, 0) => self.id.store(v & 0x0f00_0000, Ordering::Relaxed),
            (0x10, 0x10..) => {
                let pin = (index as usize - 0x10) / 2;
                let Some(e) = self.entries.get(pin) else { return };
                let shift = 32 * (index & 1);
                let keep = !(0xffff_ffff << shift) | READ_ONLY;
                let new = u64::from(v) << shift & !READ_ONLY;
                let _ = e.try_update(Ordering::SeqCst, Ordering::SeqCst, |old| Some(old & keep | new));
                self.catch_up(pin);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn delivers_edges_and_remembers_masked_ones() {
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        let a = IoApic::new(3, move |i| seen.lock().unwrap().push(i));
        let set = |reg: u32, v: u32| {
            a.write(0, reg);
            a.write(0x10, v);
        };
        let get = |reg: u32| {
            a.write(0, reg);
            a.read(0x10)
        };
        assert_eq!((get(0), get(1)), (3 << 24, 0x0017_0011));
        assert_eq!(get(0x10 + 2 * 5), 1 << 16);
        a.trigger(5);
        a.trigger(5);
        assert!(got.lock().unwrap().is_empty());
        set(0x11 + 2 * 5, 2 << 24);
        set(0x10 + 2 * 5, 0x0000_0831);
        let one = Interrupt { vector: 0x31, destination: 2, logical: true, lowest_priority: false };
        assert_eq!(std::mem::take(&mut *got.lock().unwrap()), [one]);
        a.trigger(5);
        assert_eq!(std::mem::take(&mut *got.lock().unwrap()), [one]);
        assert_eq!((get(0x10 + 2 * 5), get(0x11 + 2 * 5)), (0x831, 2 << 24));

        set(0x10 + 2 * 5, 0x0000_0008);
        a.trigger(5);
        set(0x10 + 2 * 5, 0x0000_0431);
        a.trigger(5);
        set(0xff, 0);
        assert_eq!((get(0xff), a.read(0x20)), (0, 0));
        assert!(got.lock().unwrap().is_empty());
    }
}
