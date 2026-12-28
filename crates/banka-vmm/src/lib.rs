mod boot;
mod cpuid;
pub mod devices;
pub mod initrd;
pub mod mem;
mod mmio;
mod queue;
mod serial;
mod vm;

#[cfg(unix)]
#[path = "kvm/mod.rs"]
mod sys;
#[cfg(windows)]
#[path = "whp/mod.rs"]
mod sys;

pub use devices::blk::Disk;
pub use devices::net::NetLink;
pub use devices::vsock::{VsockHandle, VsockStream};
pub use mmio::Active;
pub use sys::check_hypervisor;
pub use vm::{Exit, NetConfig, Vm, VmConfig};
