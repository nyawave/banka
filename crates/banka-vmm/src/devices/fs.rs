use std::sync::Arc;

use anyhow::Result;

use super::spawn_queue_thread;
use crate::mmio::{Active, VirtioDevice};

pub struct Fs {
    server: Arc<banka_fs::Server>,
    config: [u8; 40],
    queues: Vec<u16>,
}

impl Fs {
    pub fn new(server: Arc<banka_fs::Server>, tag: &str, request_queues: u32) -> Self {
        let mut config = [0; 40];
        let n = tag.len().min(36);
        config[..n].copy_from_slice(&tag.as_bytes()[..n]);
        config[36..].copy_from_slice(&request_queues.to_le_bytes());
        Self { server, config, queues: vec![512; 1 + request_queues as usize] }
    }
}

impl VirtioDevice for Fs {
    fn device_type(&self) -> u32 {
        26
    }

    fn queue_sizes(&self) -> &[u16] {
        &self.queues
    }

    fn config(&self) -> &[u8] {
        &self.config
    }

    fn activate(&mut self, mut a: Active) -> Result<()> {
        for i in 0..self.queues.len() {
            let Some((queue, kick)) = a.queues[i].take() else {
                continue;
            };
            let server = self.server.clone();
            let mut worker = server.worker();
            spawn_queue_thread(format!("fs-q{i}"), queue, kick, a.irq.clone(), move |c| {
                // SAFETY: the iovecs were validated by `Queue::pop` and stay mapped.
                unsafe { server.handle(&mut worker, &c.readable, &c.writable) as u32 }
            })?;
        }
        Ok(())
    }
}
