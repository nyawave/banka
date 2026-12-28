mod blk;
mod cpu;
mod event;
mod mem;

use std::io;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use kvm_bindings::{KVM_PIT_SPEAKER_DUMMY, kvm_pit_config, kvm_userspace_memory_region};
use kvm_ioctls::{IoEventAddress, Kvm, VcpuExit, VcpuFd, VmFd};

pub use blk::Io;
pub use event::{AsyncKick, BlockingKick, Kick, Line};
pub use mem::Ram;

use crate::mem::GuestMemory;
use crate::vm::{Bus, Threads};

pub const CMDLINE: &str = "";

pub fn check_hypervisor() -> Result<()> {
    open_kvm().map(drop)
}

fn open_kvm() -> Result<Kvm> {
    let kvm = Kvm::new().map_err(|e| {
        let hint = match e.errno() {
            libc::ENOENT => {
                "this machine has no /dev/kvm. Enable virtualisation (VT-x/AMD-V) in the BIOS \
                 and load kvm_intel or kvm_amd; inside a VM, enable nested virtualisation"
            }
            libc::EACCES => {
                "no permission to use /dev/kvm. Run `sudo usermod -aG kvm $USER` and log in again"
            }
            _ => "cannot open /dev/kvm",
        };
        anyhow::Error::from(io::Error::from_raw_os_error(e.errno())).context(hint)
    })?;
    ensure!(kvm.get_api_version() == 12, "unsupported KVM API version");
    Ok(kvm)
}

pub struct Machine {
    kvm: Kvm,
    vm: VmFd,
    mem: Arc<GuestMemory>,
    vcpus: u8,
}

impl Machine {
    pub fn new(vcpus: u8, mem: Arc<GuestMemory>) -> Result<Self> {
        let kvm = open_kvm()?;
        let vm = kvm.create_vm().context("KVM_CREATE_VM")?;
        // Three pages that Intel CPUs without unrestricted guest support need.
        vm.set_tss_address(0xfffb_d000).context("KVM_SET_TSS_ADDR")?;
        vm.create_irq_chip().context("KVM_CREATE_IRQCHIP")?;
        vm.create_pit2(kvm_pit_config { flags: KVM_PIT_SPEAKER_DUMMY, ..Default::default() })
            .context("KVM_CREATE_PIT2")?;
        for (slot, r) in mem.regions().iter().enumerate() {
            let region = kvm_userspace_memory_region {
                slot: slot as u32,
                flags: 0,
                guest_phys_addr: r.gpa,
                memory_size: r.size,
                userspace_addr: mem.host_addr(r),
            };
            // SAFETY: the mapping is owned by `mem`, which the vCPU threads keep alive.
            unsafe { vm.set_user_memory_region(region) }.context("KVM_SET_USER_MEMORY_REGION")?;
        }
        Ok(Self { kvm, vm, mem, vcpus })
    }

    pub fn line(&self, irq: u32) -> Result<Line> {
        let line = Line::new()?;
        self.vm.register_irqfd(&line.0, irq).context("KVM_IRQFD")?;
        Ok(line)
    }

    pub fn doorbells(&self, addr: u64, kicks: &[Kick]) -> Result<()> {
        for (i, kick) in kicks.iter().enumerate() {
            self.vm
                .register_ioevent(&kick.0, &IoEventAddress::Mmio(addr), i as u32)
                .context("KVM_IOEVENTFD")?;
        }
        Ok(())
    }

    pub fn run(self, entry: u64, threads: &Threads) -> Result<()> {
        let cpuid = cpu::base_cpuid(&self.kvm)?;
        // All vCPUs must exist before any of them runs.
        let vcpus = (0..self.vcpus)
            .map(|id| {
                let v = self.vm.create_vcpu(u64::from(id)).context("KVM_CREATE_VCPU")?;
                cpu::setup_vcpu(&v, &cpuid, id, self.vcpus, entry)?;
                Ok(v)
            })
            .collect::<Result<Vec<_>>>()?;
        let keep = Arc::new((self.vm, self.mem));
        for (id, vcpu) in vcpus.into_iter().enumerate() {
            let keep = keep.clone();
            threads.spawn(id, move |bus| {
                let _keep = keep;
                run_vcpu(vcpu, bus)
            })?;
        }
        Ok(())
    }
}

fn run_vcpu(mut vcpu: VcpuFd, bus: &Bus) -> Result<()> {
    loop {
        match vcpu.run() {
            Ok(VcpuExit::MmioRead(addr, data)) => bus.mmio_read(addr, data),
            Ok(VcpuExit::MmioWrite(addr, data)) => bus.mmio_write(addr, data),
            Ok(VcpuExit::IoIn(port, data)) => bus.io_read(port, data),
            Ok(VcpuExit::IoOut(port, data)) => {
                if bus.io_write(port, data).is_break() {
                    return Ok(());
                }
            }
            // `reboot=t` ends in a triple fault.
            Ok(VcpuExit::Shutdown | VcpuExit::SystemEvent(..)) => return Ok(()),
            Ok(VcpuExit::Hlt | VcpuExit::Intr) => {}
            Ok(VcpuExit::FailEntry(reason, _)) => {
                bail!("hardware refused to enter the guest (reason {reason:#x})")
            }
            Ok(VcpuExit::InternalError) => {
                // SAFETY: this union member is valid for this exit reason.
                let e = unsafe { vcpu.get_kvm_run().__bindgen_anon_1.internal };
                let n = (e.ndata as usize).min(e.data.len());
                let (data, regs) = (&e.data[..n], vcpu.get_regs().unwrap_or_default());
                bail!("KVM internal error {}, data {data:x?}, {regs:x?}", e.suberror)
            }
            Ok(other) => bail!("unexpected exit: {other:?}"),
            Err(e) if matches!(e.errno(), libc::EINTR | libc::EAGAIN) => {}
            Err(e) => {
                return Err(io::Error::from_raw_os_error(e.errno())).context("KVM_RUN");
            }
        }
    }
}
