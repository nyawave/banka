use anyhow::{Context, Result};
use kvm_bindings::{CpuId, KVM_MAX_CPUID_ENTRIES, Msrs, kvm_fpu, kvm_msr_entry, kvm_regs, kvm_segment};
use kvm_ioctls::{Kvm, VcpuFd};

use crate::boot;
use crate::cpuid::{self, Regs};

pub fn base_cpuid(kvm: &Kvm) -> Result<CpuId> {
    kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES).context("KVM_GET_SUPPORTED_CPUID")
}

fn cpuid_for(base: &CpuId, id: u8, count: u8) -> CpuId {
    let mut cpuid = base.clone();
    for e in cpuid.as_mut_slice() {
        let mut r = Regs { eax: e.eax, ebx: e.ebx, ecx: e.ecx, edx: e.edx };
        cpuid::specialise(e.function, e.index, &mut r, id, count);
        match e.function {
            1 => r.ecx |= 1 << 31 | 1 << 24, // hypervisor present, TSC deadline timer
            0x8000_0007 => r.edx |= cpuid::invariant_tsc(),
            _ => {}
        }
        (e.eax, e.ebx, e.ecx, e.edx) = (r.eax, r.ebx, r.ecx, r.edx);
    }
    cpuid
}

fn segment(index: usize) -> kvm_segment {
    let e = boot::GDT_TABLE[index];
    kvm_segment {
        base: 0,
        limit: 0xffff_ffff,
        selector: (index * 8) as u16,
        type_: (e >> 40 & 0xf) as u8,
        s: (e >> 44 & 1) as u8,
        dpl: 0,
        present: 1,
        l: (e >> 53 & 1) as u8,
        db: (e >> 54 & 1) as u8,
        g: (e >> 55 & 1) as u8,
        ..Default::default()
    }
}

fn set_msrs(vcpu: &VcpuFd) -> Result<()> {
    const MISC_ENABLE_FAST_STRING: u64 = 1;
    const MTRR_ENABLE_WRITEBACK: u64 = 1 << 11 | 6;
    let msr = |index, data| kvm_msr_entry { index, data, ..Default::default() };
    let msrs = Msrs::from_entries(&[
        msr(0x174, 0),       // SYSENTER_CS
        msr(0x175, 0),       // SYSENTER_ESP
        msr(0x176, 0),       // SYSENTER_EIP
        msr(0xc000_0081, 0), // STAR
        msr(0xc000_0082, 0), // LSTAR
        msr(0xc000_0083, 0), // CSTAR
        msr(0xc000_0084, 0), // SYSCALL_MASK
        msr(0xc000_0102, 0), // KERNEL_GS_BASE
        msr(0x10, 0),        // TSC
        msr(0x1a0, MISC_ENABLE_FAST_STRING),
        msr(0x2ff, MTRR_ENABLE_WRITEBACK),
    ])
    .context("MSR list")?;
    let n = vcpu.set_msrs(&msrs).context("KVM_SET_MSRS")?;
    anyhow::ensure!(n == msrs.as_slice().len(), "KVM rejected MSR #{n}");
    Ok(())
}

fn set_lapic(vcpu: &VcpuFd) -> Result<()> {
    let mut lapic = vcpu.get_lapic().context("KVM_GET_LAPIC")?;
    // Delivery mode of LINT0 = ExtINT (7), LINT1 = NMI (4).
    for (reg, mode) in [(0x350usize, 7u8), (0x360, 4)] {
        let b = &mut lapic.regs[reg + 1];
        *b = (*b as u8 & !7 | mode) as _;
    }
    vcpu.set_lapic(&lapic).context("KVM_SET_LAPIC")
}

pub fn setup_vcpu(vcpu: &VcpuFd, base: &CpuId, id: u8, count: u8, entry: u64) -> Result<()> {
    vcpu.set_cpuid2(&cpuid_for(base, id, count)).context("KVM_SET_CPUID2")?;
    set_msrs(vcpu)?;
    set_lapic(vcpu)?;
    if id != 0 {
        return Ok(());
    }
    vcpu.set_fpu(&kvm_fpu { fcw: 0x37f, mxcsr: 0x1f80, ..Default::default() }).context("KVM_SET_FPU")?;
    vcpu.set_regs(&kvm_regs {
        rflags: 2,
        rip: entry,
        rsp: boot::BOOT_STACK,
        rbp: boot::BOOT_STACK,
        rsi: boot::ZERO_PAGE,
        ..Default::default()
    })
    .context("KVM_SET_REGS")?;
    let mut s = vcpu.get_sregs().context("KVM_GET_SREGS")?;
    s.cs = segment(2);
    (s.ds, s.es, s.fs, s.gs, s.ss) = (segment(3), segment(3), segment(3), segment(3), segment(3));
    s.tr = segment(4);
    s.gdt.base = boot::GDT;
    s.gdt.limit = (size_of_val(&boot::GDT_TABLE) - 1) as u16;
    s.idt.base = boot::IDT;
    s.idt.limit = 7;
    s.cr3 = boot::PML4;
    s.cr4 |= 1 << 5; // PAE
    s.cr0 |= 1 | 1 << 31; // PE, PG
    s.efer |= 1 << 8 | 1 << 10; // LME, LMA
    vcpu.set_sregs(&s).context("KVM_SET_SREGS")
}
