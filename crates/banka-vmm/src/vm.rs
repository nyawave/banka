use std::fs::File;
use std::io;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, ensure};
use tokio::sync::{mpsc, oneshot};

use crate::boot;
use crate::devices::balloon::Balloon;
use crate::devices::blk::{Blk, Disk};
use crate::devices::fs::Fs;
use crate::devices::net::Net;
use crate::devices::rng::Rng;
use crate::devices::vsock::Vsock;
use crate::mem::GuestMemory;
use crate::mmio::{Active, NOTIFY, Transport, VirtioDevice, WINDOW};
use crate::serial::{self, Serial};
use crate::sys::{self, Machine};

const MMIO_BASE: u64 = 0xd000_0000;
const FIRST_IRQ: u32 = 5;
pub const MAX_VCPUS: u8 = 128;

pub struct NetConfig {
    pub mac: [u8; 6],
    pub mtu: u16,
}

pub struct VmConfig<'a> {
    pub kernel: &'a [u8],
    pub initrd: &'a [u8],
    pub cmdline: &'a str,
    pub vcpus: u8,
    pub memory: u64,
    pub disks: Vec<Disk>,
    pub fs: Option<(Arc<banka_fs::Server>, &'a str)>,
    pub net: Option<NetConfig>,
    pub console: File,
    pub verbose_boot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    Shutdown,
    Error(String),
}

pub struct Vm {
    /// vCPU threads cannot be restarted: exit the process.
    pub exit: mpsc::UnboundedReceiver<Exit>,
    pub net: Option<oneshot::Receiver<Active>>,
    pub vsock: oneshot::Receiver<Active>,
}

pub struct Bus {
    devices: Vec<Mutex<Transport>>,
    serial: Mutex<Serial>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Bus {
    fn device(&self, addr: u64) -> Option<(&Mutex<Transport>, u64)> {
        let off = addr.checked_sub(MMIO_BASE)?;
        Some((self.devices.get(usize::try_from(off / WINDOW).ok()?)?, off % WINDOW))
    }

    pub fn mmio_read(&self, addr: u64, data: &mut [u8]) {
        match self.device(addr) {
            Some((dev, off)) => lock(dev).read(off, data),
            None => data.fill(0xff),
        }
    }

    pub fn mmio_write(&self, addr: u64, data: &[u8]) {
        if let Some((dev, off)) = self.device(addr) {
            lock(dev).write(off, data);
        }
    }

    fn serial_register(port: u16) -> Option<u16> {
        port.checked_sub(serial::BASE).filter(|r| *r < 8)
    }

    pub fn io_read(&self, port: u16, data: &mut [u8]) {
        match (Self::serial_register(port), data) {
            (Some(reg), [v]) => *v = lock(&self.serial).read(reg),
            (_, data) => data.fill(0xff),
        }
    }

    pub fn io_write(&self, port: u16, data: &[u8]) -> ControlFlow<()> {
        const KEYBOARD_COMMAND: u16 = 0x64;
        const PULSE_RESET: u8 = 0xfe;
        match (Self::serial_register(port), data) {
            (Some(reg), [v]) => lock(&self.serial).write(reg, *v),
            (_, [PULSE_RESET]) if port == KEYBOARD_COMMAND => return ControlFlow::Break(()),
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

pub struct Threads {
    bus: Arc<Bus>,
    exit: mpsc::UnboundedSender<Exit>,
}

impl Threads {
    pub fn spawn(&self, id: usize, run: impl FnOnce(&Bus) -> Result<()> + Send + 'static) -> io::Result<()> {
        let (bus, exit_tx) = (self.bus.clone(), self.exit.clone());
        std::thread::Builder::new().name(format!("vcpu{id}")).stack_size(256 << 10).spawn(move || {
            let exit = match run(&bus) {
                Ok(()) => Exit::Shutdown,
                Err(e) => Exit::Error(format!("vCPU {id}: {e:#}")),
            };
            lock(&bus.serial).flush();
            let _ = exit_tx.send(exit);
        })?;
        Ok(())
    }
}

impl Vm {
    pub fn start(cfg: VmConfig<'_>) -> Result<Self> {
        ensure!((1..=MAX_VCPUS).contains(&cfg.vcpus), "vCPU count must be 1..={MAX_VCPUS}");
        let mem = Arc::new(GuestMemory::new(cfg.memory).context("guest memory")?);
        let (exit_tx, exit) = mpsc::unbounded_channel();
        mem.report_to(exit_tx.clone());
        let machine = Machine::new(cfg.vcpus, mem.clone())?;

        let (vsock, vsock_ready) = Vsock::new();
        let mut devices: Vec<Box<dyn VirtioDevice>> = Vec::new();
        let blk_queues = u16::from(cfg.vcpus).min(4);
        for disk in cfg.disks {
            devices.push(Box::new(Blk::new(disk, blk_queues)?));
        }
        devices.push(Box::new(vsock));
        let net = cfg.net.map(|n| {
            let (dev, ready) = Net::new(n.mac, n.mtu);
            devices.push(Box::new(dev));
            ready
        });
        if let Some((server, tag)) = cfg.fs {
            devices.push(Box::new(Fs::new(server, tag, u32::from(cfg.vcpus).min(16))));
        }
        devices.push(Box::new(Rng));
        devices.push(Box::new(Balloon));
        let max = (boot::IOAPIC_PINS - FIRST_IRQ) as usize;
        ensure!(devices.len() <= max, "too many virtual devices ({} > {max})", devices.len());

        let mut cmdline = String::from(
            "reboot=t panic=-1 nomodule random.trust_cpu=on tsc=reliable mitigations=off \
             rcupdate.rcu_expedited=1 cryptomgr.notests",
        );
        cmdline.push_str(if cfg.verbose_boot { " console=ttyS0" } else { " console=ttyS0 quiet loglevel=4" });
        cmdline.push_str(sys::CMDLINE);
        let mut transports = Vec::with_capacity(devices.len());
        for (i, dev) in devices.into_iter().enumerate() {
            let (addr, irq) = (MMIO_BASE + i as u64 * WINDOW, FIRST_IRQ + i as u32);
            let t = Transport::new(dev, mem.clone(), machine.line(irq)?)?;
            machine.doorbells(addr + NOTIFY, t.kicks())?;
            cmdline.push_str(&format!(" virtio_mmio.device=4K@{addr:#x}:{irq}"));
            transports.push(Mutex::new(t));
        }
        if !cfg.cmdline.is_empty() {
            cmdline.push(' ');
            cmdline.push_str(cfg.cmdline);
        }

        let serial = Mutex::new(Serial::new(cfg.console, machine.line(serial::IRQ)?));
        let bus = Arc::new(Bus { devices: transports, serial });
        let entry = boot::setup(&mem, cfg.vcpus, cfg.kernel, cfg.initrd, &cmdline)?;
        machine.run(entry, &Threads { bus, exit: exit_tx })?;
        Ok(Self { exit, net, vsock: vsock_ready })
    }
}
