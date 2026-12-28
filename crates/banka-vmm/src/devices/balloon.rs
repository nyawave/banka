use anyhow::Result;

use super::spawn_queue_thread;
use crate::mmio::{Active, VirtioDevice};

const F_REPORTING: u64 = 1 << 5;

pub struct Balloon;

impl VirtioDevice for Balloon {
    fn device_type(&self) -> u32 {
        5
    }

    fn features(&self) -> u64 {
        F_REPORTING
    }

    /// Inflate, deflate, reporting. The first two stay idle: we never ask for inflation.
    fn queue_sizes(&self) -> &[u16] {
        &[128, 128, 128]
    }

    /// num_pages = 0, actual = 0, free_page_hint_cmd_id = 0, poison_val = 0
    fn config(&self) -> &[u8] {
        &[0; 16]
    }

    fn activate(&mut self, mut a: Active) -> Result<()> {
        if a.features & F_REPORTING == 0 {
            return Ok(());
        }
        let (queue, kick) = a.take_queue(2)?;
        let mem = a.mem;
        let mut warned = false;
        spawn_queue_thread("balloon".into(), queue.without_access(), kick, a.irq, move |chain| {
            for v in &chain.writable {
                if let Err(e) = mem.discard(v.iov_base.cast(), v.iov_len)
                    && !std::mem::replace(&mut warned, true)
                {
                    tracing::warn!("free page reporting: {e}");
                }
            }
            0
        })?;
        Ok(())
    }
}
