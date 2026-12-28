#![expect(non_upper_case_globals, reason = "names of Windows")]

mod api;
mod blk;
mod cpu;
mod event;
mod insn;
mod ioapic;
mod mem;
mod rtc;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use windows_sys::Win32::System::Hypervisor::*;

pub use blk::Io;
pub use event::{AsyncKick, BlockingKick, Kick, Line};
pub use mem::Ram;

use crate::boot::IOAPIC_BASE;
use crate::cpuid::{self, Regs};
use crate::mem::{GuestMemory, NO_MEMORY};
use crate::vm::{Bus, Threads};
use api::{Aligned, Api, Partition, value};
use insn::Operand;
use ioapic::{Interrupt, IoApic};
use rtc::Rtc;

const SYNTHETIC_FEATURES: u64 = {
    const PRESENT: u64 = 1 << 0;
    const HV1: u64 = 1 << 1;
    const RUN_TIME: u64 = 1 << 2;
    const REFERENCE_COUNTER: u64 = 1 << 3;
    const SYNTHETIC_INTERRUPTS: u64 = 1 << 4;
    const SYNTHETIC_TIMERS: u64 = 1 << 5;
    const APIC_REGISTERS: u64 = 1 << 6;
    const HYPERCALLS: u64 = 1 << 7;
    const VP_INDEX: u64 = 1 << 8;
    const REFERENCE_TSC: u64 = 1 << 9;
    const FREQUENCIES: u64 = 1 << 11;
    const EXTENDED_FLUSH_RANGES: u64 = 1 << 15;
    const DIRECT_TIMERS: u64 = 1 << 22;
    const EXTENDED_PROCESSOR_MASKS: u64 = 1 << 24;
    const FLUSH_TLB: u64 = 1 << 25;
    const SEND_IPI: u64 = 1 << 26;
    PRESENT
        | HV1
        | RUN_TIME
        | REFERENCE_COUNTER
        | SYNTHETIC_INTERRUPTS
        | SYNTHETIC_TIMERS
        | APIC_REGISTERS
        | HYPERCALLS
        | VP_INDEX
        | REFERENCE_TSC
        | FREQUENCIES
        | EXTENDED_FLUSH_RANGES
        | DIRECT_TIMERS
        | EXTENDED_PROCESSOR_MASKS
        | FLUSH_TLB
        | SEND_IPI
};

/// Starting CPUs one by one keeps the others from spinning until it is their turn. Hyper-V does not
/// notice that they do, so it can take seconds if the host has fewer CPUs.
pub const CMDLINE: &str = " cpuhp.parallel=0";

pub fn check_hypervisor() -> Result<()> {
    Partition::create(Api::get()?).context("the hypervisor refuses to create a virtual machine")?.delete();
    Ok(())
}

pub struct Machine {
    partition: Partition,
    mem: Arc<GuestMemory>,
    ioapic: Arc<IoApic>,
    rtc: Rtc,
    vcpus: u8,
    plain: Option<(u64, u64)>,
}

impl Machine {
    pub fn new(vcpus: u8, mem: Arc<GuestMemory>) -> Result<Self> {
        let api = Api::get()?;
        let p = Partition::create(api).context("the hypervisor refuses to create a virtual machine")?;
        p.set(WHvPartitionPropertyCodeProcessorCount, &[u32::from(vcpus)]).context("number of CPUs")?;
        let mode = WHvPartitionPropertyCodeLocalApicEmulationMode;
        p.set(mode, &[WHvX64LocalApicEmulationModeX2Apic])
            .or_else(|_| p.set(mode, &[WHvX64LocalApicEmulationModeXApic]))
            .context("interrupt controller")?;

        let _ = p.set(WHvPartitionPropertyCodeSeparateSecurityDomain, &[1i32]);

        // It offers the registers of AMX, but does not describe them all. Linux would not use AVX either
        // then. Older versions know no AMX, so there is nothing to do if this fails.
        const AMX: u64 = 0b1111 << 26 | 1 << 37;
        let xsave: u64 = api.capability(WHvCapabilityCodeProcessorXsaveFeatures).unwrap_or(0);
        if xsave & AMX != 0 {
            p.set(WHvPartitionPropertyCodeProcessorXsaveFeatures, &[xsave & !AMX])
                .context("features of the CPU")?;
        }

        const CPUID_EXITS: u64 = 1 << 0;
        const MSR_EXITS: u64 = 1 << 1;
        const UNHANDLED: u64 = 1 << 0;
        let exits = WHvPartitionPropertyCodeExtendedVmExits;
        p.set(exits, &[MSR_EXITS]).context("model-specific registers")?;
        p.set(WHvPartitionPropertyCodeX64MsrExitBitmap, &[UNHANDLED]).context("model-specific registers")?;

        let plain = if std::env::var_os("BANKA_WHP_PLAIN").is_none() && enlighten(api, &p) {
            None
        } else {
            p.set(exits, &[MSR_EXITS | CPUID_EXITS]).context("CPUID")?;
            let mut leaves = cpu::TOPOLOGY.to_vec();
            leaves.extend([vmware::SIGNATURE, vmware::FEATURES]);
            p.set(WHvPartitionPropertyCodeCpuidExitList, &leaves).context("CPUID")?;
            let tsc = api.capability(WHvCapabilityCodeProcessorClockFrequency);
            let apic = api.capability(WHvCapabilityCodeInterruptClockFrequency);
            Some((tsc.unwrap_or_else(|_| tsc_frequency()), apic.unwrap_or(200_000_000)))
        };
        p.setup().context("the hypervisor refuses to set up the virtual machine")?;

        for r in mem.regions() {
            // SAFETY: `mem` belongs to the guest, and the vCPU threads keep it alive.
            unsafe { p.map(mem.host_addr(r) as *mut u8, r.gpa, r.size) }.context("guest memory")?;
        }
        mem.ram().attach(p);
        let ioapic = Arc::new(IoApic::new(vcpus, move |i| interrupt(p, i)));
        Ok(Self { partition: p, mem, ioapic, rtc: Rtc::default(), vcpus, plain })
    }

    pub fn line(&self, irq: u32) -> Result<Line> {
        ensure!(irq < crate::boot::IOAPIC_PINS, "no such interrupt line");
        Ok(Line { ioapic: self.ioapic.clone(), pin: irq as usize })
    }

    pub fn doorbells(&self, addr: u64, kicks: &[Kick]) -> Result<()> {
        for (i, kick) in kicks.iter().enumerate() {
            // SAFETY: the event stays open until the process ends.
            unsafe { self.partition.doorbell(addr, i as u32, kick.leak()) }.context("doorbell")?;
        }
        Ok(())
    }

    pub fn run(self, entry: u64, threads: &Threads) -> Result<()> {
        // All vCPUs must exist before any of them runs.
        for id in 0..self.vcpus {
            self.partition.create_cpu(id.into()).context("virtual CPU")?;
        }
        if self.plain.is_none() {
            let list = cpu::overlay(self.vcpus);
            self.partition.set(WHvPartitionPropertyCodeCpuidResultList2, &list).context("CPUID")?;
        }
        cpu::setup(self.partition, entry).context("CPU registers")?;
        let count = self.vcpus;
        let machine = Arc::new(self);
        for id in 0..count {
            let machine = machine.clone();
            threads.spawn(id.into(), move |bus| Vcpu { id: id.into(), machine: &machine, bus }.run())?;
        }
        Ok(())
    }
}

fn tsc_frequency() -> u64 {
    let now = || {
        let one = |_| {
            let before = Instant::now();
            // SAFETY: every CPU that can run virtual machines has this instruction.
            let tsc = unsafe { std::arch::x86_64::_rdtsc() };
            (before.elapsed(), before, tsc)
        };
        (0..20).map(one).min().map_or((Instant::now(), 0), |(took, before, tsc)| (before + took / 2, tsc))
    };
    let (then, first) = now();
    std::thread::sleep(Duration::from_millis(50));
    let (now, last) = now();
    ((last - first) as f64 / (now - then).as_secs_f64()) as u64
}

fn enlighten(api: &Api, p: &Partition) -> bool {
    let banks: [u64; 2] =
        api.capability(WHvCapabilityCodeSyntheticProcessorFeaturesBanks).unwrap_or_default();
    let none = [WHV_X64_CPUID_RESULT2 { Function: vmware::FEATURES, ..Default::default() }];
    banks[1] & SYNTHETIC_FEATURES == SYNTHETIC_FEATURES
        && p.set(WHvPartitionPropertyCodeCpuidResultList2, &none).is_ok()
        && p.set(WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks, &[1, SYNTHETIC_FEATURES]).is_ok()
}

fn interrupt(p: Partition, i: Interrupt) {
    let kind = if i.lowest_priority { WHvX64InterruptTypeLowestPriority } else { WHvX64InterruptTypeFixed };
    let mode = if i.logical {
        WHvX64InterruptDestinationModeLogical
    } else {
        WHvX64InterruptDestinationModePhysical
    };
    let edge = WHvX64InterruptTriggerModeEdge;
    let control = WHV_INTERRUPT_CONTROL {
        _bitfield: kind as u64 | (mode as u64) << 8 | (edge as u64) << 12,
        Destination: i.destination.into(),
        Vector: i.vector.into(),
    };
    if let Err(e) = p.interrupt(&control) {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!("the hypervisor refuses to deliver {i:?}, and maybe others: {e}");
        }
    }
}

mod vmware {
    pub const SIGNATURE: u32 = 0x4000_0000;
    pub const FEATURES: u32 = 0x4000_0010;
    pub const PORT: u16 = 0x5658;
    pub const MAGIC: u32 = 0x564d_5868;
    pub const GET_FREQUENCIES: u16 = 45;
    pub const GET_CPU_INFO: u16 = 68;
    pub const X2APIC: u64 = 1 << 3;
}

struct Vcpu<'a> {
    id: u32,
    machine: &'a Machine,
    bus: &'a Bus,
}

impl Vcpu<'_> {
    fn run(&self) -> Result<()> {
        let mut exit = Aligned(WHV_RUN_VP_EXIT_CONTEXT::default());
        loop {
            self.machine.partition.run_cpu(self.id, &mut exit).context("cannot run the CPU")?;
            let exit = &exit.0;
            let rip = exit.VpContext.Rip;
            let next = rip + u64::from(exit.VpContext._bitfield & 0xf);
            match (exit.ExitReason, &exit.Anonymous) {
                (WHvRunVpExitReasonMemoryAccess, x) => {
                    // SAFETY: the reason tells which of the structures is valid.
                    self.memory(rip, unsafe { &x.MemoryAccess })?;
                }
                (WHvRunVpExitReasonX64IoPortAccess, x) => {
                    // SAFETY: as above.
                    if self.port(next, unsafe { &x.IoPortAccess })? {
                        return Ok(());
                    }
                }
                (WHvRunVpExitReasonX64Cpuid, x) => {
                    // SAFETY: as above.
                    self.cpuid(next, unsafe { &x.CpuidAccess })?;
                }
                (WHvRunVpExitReasonX64MsrAccess, x) => {
                    // SAFETY: as above.
                    self.msr(rip, unsafe { &x.MsrAccess })?;
                }
                // `reboot=t` ends in a triple fault.
                (WHvRunVpExitReasonUnrecoverableException, _) => return Ok(()),
                (WHvRunVpExitReasonCanceled | WHvRunVpExitReasonX64Halt | WHvRunVpExitReasonNone, _) => {}
                (WHvRunVpExitReasonInvalidVpRegisterValue, _) => {
                    bail!("the hypervisor refuses the state of the CPU, at {rip:#x}")
                }
                (reason, _) => bail!("unexpected exit {reason:#x} at {rip:#x}"),
            }
        }
    }

    fn set<const N: usize>(&self, registers: [(WHV_REGISTER_NAME, u64); N]) -> Result<()> {
        let registers = registers.map(|(name, v)| (name, value(v)));
        self.machine.partition.set_registers(self.id, registers).context("CPU registers")
    }

    fn memory(&self, rip: u64, x: &WHV_MEMORY_ACCESS_CONTEXT) -> Result<()> {
        if let Some(offset) = self.machine.mem.offset(x.Gpa, 1) {
            return self.machine.mem.ram().fault(offset).context(NO_MEMORY);
        }
        let mut code = x.InstructionBytes;
        let mut n = usize::from(x.InstructionByteCount).min(code.len());
        let mut op = insn::decode(&code[..n]);
        while op.is_none() && n < code.len() {
            let more =
                self.machine.partition.fetch(self.id, &self.machine.mem, rip + n as u64, &mut code[n..]);
            if more == 0 {
                break;
            }
            n += more;
            op = insn::decode(&code[..n]);
        }
        let op = op.ok_or_else(|| {
            anyhow!("unknown instruction {:02x?} at {rip:#x} accesses address {:#x}", &code[..n], x.Gpa)
        })?;
        let next = rip + u64::from(op.len);
        let register = |number: u8| WHvX64RegisterRax + WHV_REGISTER_NAME::from(number);
        let get =
            |number| self.machine.partition.register(self.id, register(number)).context("CPU registers");
        if op.write {
            let v = match op.operand {
                Operand::Immediate(v) => v,
                Operand::Register { number, high } => get(number)? >> if high { 8 } else { 0 },
            };
            self.write(x.Gpa, &v.to_le_bytes()[..op.size.into()]);
            return self.set([(WHvX64RegisterRip, next)]);
        }
        let mut data = [0; 8];
        self.read(x.Gpa, &mut data[..op.size.into()]);
        let Operand::Register { number, .. } = op.operand else { bail!("read without a destination") };
        let v = op.load(get(number)?, u64::from_le_bytes(data));
        self.set([(register(number), v), (WHvX64RegisterRip, next)])
    }

    fn read(&self, addr: u64, data: &mut [u8]) {
        match (addr.checked_sub(IOAPIC_BASE.into()), data) {
            (Some(off @ 0..0x1000), data) => {
                let v = self.machine.ioapic.read(off).to_le_bytes();
                data.iter_mut().zip(v).for_each(|(d, v)| *d = v);
            }
            (_, data) => self.bus.mmio_read(addr, data),
        }
    }

    fn write(&self, addr: u64, data: &[u8]) {
        match (addr.checked_sub(IOAPIC_BASE.into()), data.try_into()) {
            (Some(off @ 0..0x1000), Ok(v)) => self.machine.ioapic.write(off, u32::from_le_bytes(v)),
            _ => self.bus.mmio_write(addr, data),
        }
    }

    fn port(&self, next: u64, x: &WHV_X64_IO_PORT_ACCESS_CONTEXT) -> Result<bool> {
        // SAFETY: any bits are a valid integer.
        let info = unsafe { x.AccessInfo.AsUINT32 };
        let (write, size, string) = (info & 1 != 0, (info >> 1 & 7).clamp(1, 4) as usize, info & 1 << 4 != 0);
        let done = [(WHvX64RegisterRip, next)];
        if string {
            return self.set(done).map(|()| false);
        }
        if write {
            let data = &(x.Rax as u32).to_le_bytes()[..size];
            if (x.PortNumber, size) == (rtc::INDEX, 1) {
                self.machine.rtc.select(data[0]);
            } else if self.bus.io_write(x.PortNumber, data).is_break() {
                return Ok(true);
            }
            return self.set(done).map(|()| false);
        }
        let mut data = [0; 4];
        match (x.PortNumber, self.machine.plain) {
            (rtc::DATA, _) if size == 1 => data[0] = self.machine.rtc.read(),
            (vmware::PORT, Some((tsc, apic))) if x.Rax as u32 == vmware::MAGIC => {
                let command = self.machine.partition.register(self.id, WHvX64RegisterRcx);
                let (rax, rbx, rcx) = match command.context("CPU registers")? as u16 {
                    vmware::GET_FREQUENCIES => (tsc & 0xffff_ffff, tsc >> 32, apic),
                    vmware::GET_CPU_INFO => (vmware::X2APIC, 0, 0),
                    _ => (0xffff_ffff, 0, 0),
                };
                let [rip] = done;
                self.set([
                    (WHvX64RegisterRax, rax),
                    (WHvX64RegisterRbx, rbx),
                    (WHvX64RegisterRcx, rcx),
                    rip,
                ])?;
                return Ok(false);
            }
            (port, _) => self.bus.io_read(port, &mut data[..size]),
        }
        let v = u64::from(u32::from_le_bytes(data));
        let keep = if size == 4 { 0 } else { !0 << (size * 8) };
        self.set([(WHvX64RegisterRax, x.Rax & keep | v), (WHvX64RegisterRip, next)]).map(|()| false)
    }

    fn cpuid(&self, next: u64, x: &WHV_X64_CPUID_ACCESS_CONTEXT) -> Result<()> {
        let mut r = Regs {
            eax: x.DefaultResultRax as u32,
            ebx: x.DefaultResultRbx as u32,
            ecx: x.DefaultResultRcx as u32,
            edx: x.DefaultResultRdx as u32,
        };
        match x.Rax as u32 {
            vmware::SIGNATURE => {
                let text = |s: &[u8; 4]| u32::from_le_bytes(*s);
                r = Regs {
                    eax: vmware::FEATURES,
                    ebx: text(b"VMwa"),
                    ecx: text(b"reVM"),
                    edx: text(b"ware"),
                };
            }
            vmware::FEATURES => r = Regs::default(),
            function => {
                cpuid::specialise(function, x.Rcx as u32, &mut r, self.id as u8, self.machine.vcpus);
                match function {
                    1 => r.ecx |= 1 << 31, // hypervisor present
                    0x8000_0007 => r.edx |= cpuid::invariant_tsc(),
                    _ => {}
                }
            }
        }
        self.set([
            (WHvX64RegisterRax, r.eax.into()),
            (WHvX64RegisterRbx, r.ebx.into()),
            (WHvX64RegisterRcx, r.ecx.into()),
            (WHvX64RegisterRdx, r.edx.into()),
            (WHvX64RegisterRip, next),
        ])
    }

    fn msr(&self, rip: u64, x: &WHV_X64_MSR_ACCESS_CONTEXT) -> Result<()> {
        const LENGTH: u64 = 2;
        // SAFETY: any bits are a valid integer.
        let write = unsafe { x.AccessInfo.AsUINT32 } & 1 != 0;
        // Linux expects that every AMD CPU has this one, and that this bit is set.
        const HWCR: u32 = 0xc001_0015;
        const TSC_FREQUENCY_IS_FIXED: u64 = 1 << 24;
        if x.MsrNumber == HWCR {
            let next = (WHvX64RegisterRip, rip + LENGTH);
            return if write {
                self.set([next])
            } else {
                self.set([(WHvX64RegisterRax, TSC_FREQUENCY_IS_FIXED), (WHvX64RegisterRdx, 0), next])
            };
        }
        const PENDING: u64 = 1 << 0;
        const EXCEPTION: u64 = 3 << 1;
        const HAS_ERROR_CODE: u64 = 1 << 4;
        const GENERAL_PROTECTION: u64 = 13 << 16;
        let fault = PENDING | EXCEPTION | HAS_ERROR_CODE | GENERAL_PROTECTION;
        self.set([(WHvRegisterPendingInterruption, fault)])
    }
}
