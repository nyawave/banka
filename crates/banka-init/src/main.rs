use std::process::ExitCode;

use banka_init::{boot, serve, sys};

fn main() -> ExitCode {
    // SAFETY: trivial getter.
    if unsafe { libc::getpid() } != 1 {
        eprintln!("banka-init is the init process of banka sandboxes and cannot be run directly");
        return ExitCode::FAILURE;
    }
    std::panic::set_hook(Box::new(|p| sys::fatal(p)));
    if let Err(e) = boot::boot().and_then(serve::serve) {
        sys::sync();
        sys::fatal(e);
    }
    // Exiting would panic the kernel. Reboot ends in a triple fault, which stops the VM.
    sys::reboot()
}
