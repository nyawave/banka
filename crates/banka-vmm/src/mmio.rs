use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::Result;

use crate::mem::GuestMemory;
use crate::queue::{Queue, QueueLayout};
use crate::sys::{Kick, Line};

pub const NOTIFY: u64 = 0x50;
pub const WINDOW: u64 = 0x1000;

const F_VERSION_1: u64 = 1 << 32;
const F_INDIRECT_DESC: u64 = 1 << 28;
const F_EVENT_IDX: u64 = 1 << 29;

const STATUS_FEATURES_OK: u32 = 8;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_NEEDS_RESET: u32 = 64;

#[derive(Clone)]
pub struct Irq {
    status: Arc<AtomicU32>,
    line: Line,
}

impl Irq {
    fn raise(&self, bit: u32) {
        self.status.fetch_or(bit, Ordering::SeqCst);
        self.line.trigger();
    }

    pub fn queue(&self) {
        self.raise(1);
    }

    #[cfg(test)]
    pub fn for_test() -> Self {
        Self { status: Arc::default(), line: Line::for_test() }
    }
}

pub struct Active {
    pub mem: Arc<GuestMemory>,
    pub features: u64,
    pub queues: Vec<Option<(Queue, Kick)>>,
    pub irq: Irq,
}

impl Active {
    pub fn take_queue(&mut self, i: usize) -> Result<(Queue, Kick)> {
        self.queues
            .get_mut(i)
            .and_then(Option::take)
            .ok_or_else(|| anyhow::anyhow!("driver did not enable queue {i}"))
    }
}

pub trait VirtioDevice: Send {
    fn device_type(&self) -> u32;
    fn features(&self) -> u64 {
        0
    }
    fn queue_sizes(&self) -> &[u16];
    fn config(&self) -> &[u8] {
        &[]
    }
    fn activate(&mut self, active: Active) -> Result<()>;
}

#[derive(Default)]
struct QueueRegs {
    layout: QueueLayout,
    ready: bool,
}

pub struct Transport {
    device: Box<dyn VirtioDevice>,
    mem: Arc<GuestMemory>,
    irq: Irq,
    kicks: Vec<Kick>,
    regs: Vec<QueueRegs>,
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    queue_sel: u32,
    status: u32,
    activated: bool,
}

impl Transport {
    pub fn new(device: Box<dyn VirtioDevice>, mem: Arc<GuestMemory>, line: Line) -> std::io::Result<Self> {
        let n = device.queue_sizes().len();
        Ok(Self {
            irq: Irq { status: Arc::default(), line },
            kicks: (0..n).map(|_| Kick::new()).collect::<Result<_, _>>()?,
            regs: (0..n).map(|_| QueueRegs::default()).collect(),
            device,
            mem,
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            queue_sel: 0,
            status: 0,
            activated: false,
        })
    }

    pub fn kicks(&self) -> &[Kick] {
        &self.kicks
    }

    fn features(&self) -> u64 {
        self.device.features() | F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        if let Some(at) = offset.checked_sub(0x100) {
            let at = at as usize;
            data.fill(0);
            if let Some(src) = self.device.config().get(at..) {
                let n = src.len().min(data.len());
                data[..n].copy_from_slice(&src[..n]);
            }
            return;
        }
        let queue = self.regs.get(self.queue_sel as usize);
        let v = match offset {
            0x00 => u32::from_le_bytes(*b"virt"),
            0x04 => 2,
            0x08 => self.device.device_type(),
            0x0c => u32::from_le_bytes(*b"bnka"),
            0x10 => match self.device_features_sel {
                0 => self.features() as u32,
                1 => (self.features() >> 32) as u32,
                _ => 0,
            },
            0x34 => self.device.queue_sizes().get(self.queue_sel as usize).copied().unwrap_or(0).into(),
            0x44 => queue.is_some_and(|q| q.ready).into(),
            0x60 => self.irq.status.load(Ordering::SeqCst),
            0x70 => self.status,
            0xb0..=0xbc => u32::MAX, // no shared memory regions
            _ => 0,
        };
        let v = v.to_le_bytes();
        let n = data.len().min(4);
        data.fill(0);
        data[..n].copy_from_slice(&v[..n]);
    }

    pub fn write(&mut self, offset: u64, data: &[u8]) {
        let Ok(v) = data.try_into().map(u32::from_le_bytes) else {
            return;
        };
        match offset {
            0x14 => self.device_features_sel = v,
            0x24 => self.driver_features_sel = v,
            0x20 if self.status & STATUS_FEATURES_OK == 0 => {
                let (shift, v) = match self.driver_features_sel {
                    0 => (0, u64::from(v)),
                    1 => (32, u64::from(v)),
                    _ => return,
                };
                self.driver_features = self.driver_features & !(0xffff_ffff << shift) | v << shift;
            }
            0x30 => self.queue_sel = v,
            NOTIFY => {
                if let Some(k) = self.kicks.get(v as usize) {
                    let _ = k.ring();
                }
            }
            0x64 => {
                self.irq.status.fetch_and(!v, Ordering::SeqCst);
            }
            0x70 => self.set_status(v),
            _ => self.write_queue_reg(offset, v),
        }
    }

    fn write_queue_reg(&mut self, offset: u64, v: u32) {
        if self.activated {
            return;
        }
        let i = self.queue_sel as usize;
        let max = self.device.queue_sizes().get(i).copied().unwrap_or(0);
        let Some(q) = self.regs.get_mut(i) else {
            return;
        };
        let lo = |a: &mut u64| *a = *a & !0xffff_ffff | u64::from(v);
        let hi = |a: &mut u64| *a = *a & 0xffff_ffff | u64::from(v) << 32;
        match offset {
            0x38 => q.layout.size = u16::try_from(v).ok().filter(|v| *v <= max).unwrap_or(0),
            0x44 => q.ready = v == 1,
            0x80 => lo(&mut q.layout.desc),
            0x84 => hi(&mut q.layout.desc),
            0x90 => lo(&mut q.layout.avail),
            0x94 => hi(&mut q.layout.avail),
            0xa0 => lo(&mut q.layout.used),
            0xa4 => hi(&mut q.layout.used),
            _ => {}
        }
    }

    fn set_status(&mut self, v: u32) {
        if v == 0 {
            if self.activated {
                tracing::debug!("guest reset a running virtio device");
                self.status = STATUS_NEEDS_RESET;
                return;
            }
            self.status = 0;
            self.driver_features = 0;
            self.irq.status.store(0, Ordering::SeqCst);
            self.regs.iter_mut().for_each(|q| *q = QueueRegs::default());
            return;
        }
        self.status = v;
        if v & STATUS_FEATURES_OK != 0 && self.driver_features & !self.features() != 0 {
            self.status &= !STATUS_FEATURES_OK;
        }
        if v & STATUS_DRIVER_OK != 0 && !self.activated && self.status & STATUS_FEATURES_OK != 0 {
            self.activated = true;
            if let Err(e) = self.activate() {
                tracing::error!("virtio device {} failed: {e:#}", self.device.device_type());
                self.status |= STATUS_NEEDS_RESET;
            }
        }
    }

    fn activate(&mut self) -> Result<()> {
        let event_idx = self.driver_features & F_EVENT_IDX != 0;
        let queues = self
            .regs
            .iter()
            .zip(&self.kicks)
            .map(|(r, kick)| {
                r.ready
                    .then(|| {
                        let q = Queue::new(self.mem.clone(), r.layout, event_idx)?;
                        anyhow::Ok((q, kick.try_clone()?))
                    })
                    .transpose()
            })
            .collect::<Result<_>>()?;
        self.device.activate(Active {
            mem: self.mem.clone(),
            features: self.driver_features,
            queues,
            irq: self.irq.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Dummy(Arc<Mutex<Option<usize>>>);
    impl VirtioDevice for Dummy {
        fn device_type(&self) -> u32 {
            4
        }
        fn queue_sizes(&self) -> &[u16] {
            &[256]
        }
        fn config(&self) -> &[u8] {
            &[1, 2, 3]
        }
        fn activate(&mut self, a: Active) -> Result<()> {
            *self.0.lock().unwrap() = Some(a.queues.iter().flatten().count());
            Ok(())
        }
    }

    fn rd(t: &Transport, off: u64) -> u32 {
        let mut b = [0; 4];
        t.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn driver_handshake() {
        let state = Arc::new(Mutex::new(None));
        let mem = Arc::new(GuestMemory::new(1 << 20).unwrap());
        let mut t = Transport::new(Box::new(Dummy(state.clone())), mem, Line::for_test()).unwrap();
        let wr = |t: &mut Transport, off, v: u32| t.write(off, &v.to_le_bytes());
        assert_eq!(rd(&t, 0), 0x7472_6976);
        assert_eq!(rd(&t, 0x100), 0x0003_0201);
        assert_eq!(rd(&t, 0x34), 256);
        wr(&mut t, 0x70, 3);
        wr(&mut t, 0x24, 1);
        wr(&mut t, 0x20, 1);
        wr(&mut t, 0x70, 11);
        assert_eq!(rd(&t, 0x70), 11);
        for (reg, v) in [(0x38, 64), (0x80, 0x1000), (0x90, 0x2000), (0xa0, 0x3000), (0x44, 1)] {
            wr(&mut t, reg, v);
        }
        wr(&mut t, 0x70, 15);
        assert_eq!(rd(&t, 0x70), 15);
        assert_eq!(*state.lock().unwrap(), Some(1));
    }

    #[test]
    fn refuses_unknown_features_and_bad_rings() {
        let state = Arc::new(Mutex::new(None));
        let mem = Arc::new(GuestMemory::new(1 << 20).unwrap());
        let mut t = Transport::new(Box::new(Dummy(state.clone())), mem, Line::for_test()).unwrap();
        t.write(0x20, &1u32.to_le_bytes());
        t.write(0x70, &11u32.to_le_bytes());
        assert_eq!(rd(&t, 0x70) & 8, 0);
        t.write(0x70, &0u32.to_le_bytes());
        t.write(0x38, &64u32.to_le_bytes());
        t.write(0x84, &1u32.to_le_bytes());
        t.write(0x44, &1u32.to_le_bytes());
        t.write(0x70, &8u32.to_le_bytes());
        t.write(0x70, &15u32.to_le_bytes());
        assert_ne!(rd(&t, 0x70) & STATUS_NEEDS_RESET, 0);
        assert_eq!(*state.lock().unwrap(), None);
    }
}
