pub mod balloon;
pub mod blk;
pub mod fs;
pub mod net;
pub mod rng;
pub mod vsock;

use std::io;

use crate::mmio::Irq;
use crate::queue::{Chain, Queue};
use crate::sys::{BlockingKick, Kick};

pub(crate) fn spawn_queue_thread<H>(
    name: String,
    mut queue: Queue,
    kick: Kick,
    irq: Irq,
    mut handle: H,
) -> io::Result<()>
where
    H: FnMut(&Chain) -> u32 + Send + 'static,
{
    let kick = BlockingKick::new(kick)?;
    let label = name.clone();
    let mut run = move || -> anyhow::Result<()> {
        let mut chain = Chain::default();
        loop {
            queue.disable_kicks();
            while queue.pop(&mut chain)? {
                let written = handle(&chain);
                queue.push_used(chain.head, written);
                if queue.should_interrupt() {
                    irq.queue();
                }
            }
            if queue.enable_kicks()? {
                continue;
            }
            kick.wait()?;
        }
    };
    std::thread::Builder::new().name(name).stack_size(256 << 10).spawn(move || {
        if let Err(e) = run() {
            tracing::error!("{label}: {e:#}");
        }
    })?;
    Ok(())
}
