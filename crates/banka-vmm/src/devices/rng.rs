use anyhow::Result;

use super::spawn_queue_thread;
use crate::mmio::{Active, VirtioDevice};
use crate::queue::copy_to_iov;

pub struct Rng;

impl VirtioDevice for Rng {
    fn device_type(&self) -> u32 {
        4
    }

    fn queue_sizes(&self) -> &[u16] {
        &[16]
    }

    fn activate(&mut self, mut a: Active) -> Result<()> {
        let (queue, kick) = a.take_queue(0)?;
        spawn_queue_thread("rng".into(), queue, kick, a.irq, |chain| {
            let mut random = [0; 256];
            if let Err(e) = banka_os::fill_random(&mut random) {
                tracing::error!("random numbers: {e}");
                return 0;
            }
            copy_to_iov(&chain.writable, 0, &random) as u32
        })?;
        Ok(())
    }
}
