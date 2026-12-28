use std::task::{Context, Poll, ready};

use anyhow::Result;
use tokio::sync::oneshot;

use crate::mmio::{Active, Irq, VirtioDevice};
use crate::queue::{Chain, Queue, QueueError, copy_from_iov, copy_to_iov};
use crate::sys::{AsyncKick, Kick};

const F_CSUM: u64 = 1 << 0;
const F_GUEST_CSUM: u64 = 1 << 1;
const F_MTU: u64 = 1 << 3;
const F_MAC: u64 = 1 << 5;
const F_HOST_TSO4: u64 = 1 << 11;
const F_MRG_RXBUF: u64 = 1 << 15;

const HEADER: usize = 12;
const HDR_F_DATA_VALID: u8 = 2;
const MAX_FRAME: usize = 65535 + 14;

pub struct Net {
    config: [u8; 12],
    ready: Option<oneshot::Sender<Active>>,
}

impl Net {
    pub fn new(mac: [u8; 6], mtu: u16) -> (Self, oneshot::Receiver<Active>) {
        let mut config = [0; 12];
        config[..6].copy_from_slice(&mac);
        config[10..].copy_from_slice(&mtu.to_le_bytes());
        let (tx, rx) = oneshot::channel();
        (Self { config, ready: Some(tx) }, rx)
    }
}

impl VirtioDevice for Net {
    fn device_type(&self) -> u32 {
        1
    }

    /// Checksums never matter: the "wire" is memory. TSO lets containers in the guest,
    /// whose own MTU is 1500, still hand over 64 KiB segments.
    fn features(&self) -> u64 {
        F_CSUM | F_GUEST_CSUM | F_MTU | F_MAC | F_HOST_TSO4 | F_MRG_RXBUF
    }

    fn queue_sizes(&self) -> &[u16] {
        &[512, 256]
    }

    fn config(&self) -> &[u8] {
        &self.config
    }

    fn activate(&mut self, a: Active) -> Result<()> {
        if let Some(tx) = self.ready.take() {
            let _ = tx.send(a);
        }
        Ok(())
    }
}

struct Side {
    queue: Queue,
    kick: AsyncKick,
}

impl Side {
    fn new((queue, kick): (Queue, Kick)) -> Result<Self> {
        Ok(Self { queue, kick: AsyncKick::new(kick)? })
    }

    fn poll_available(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), QueueError>> {
        loop {
            if self.queue.available()? != 0 || self.queue.enable_kicks()? {
                return Poll::Ready(Ok(()));
            }
            if ready!(self.kick.poll_ring(cx)).is_err() {
                return Poll::Ready(Err(QueueError("doorbell")));
            }
        }
    }
}

pub struct NetLink {
    rx: Side,
    tx: Side,
    irq: Irq,
    mergeable: bool,
    chain: Chain,
    pending: Vec<Chain>,
    need: usize,
    frame: Vec<u8>,
    dead: bool,
}

impl NetLink {
    pub fn new(mut a: Active) -> Result<Self> {
        Ok(Self {
            rx: Side::new(a.take_queue(0)?)?,
            tx: Side::new(a.take_queue(1)?)?,
            irq: a.irq,
            mergeable: a.features & F_MRG_RXBUF != 0,
            chain: Chain::default(),
            pending: Vec::new(),
            need: 0,
            frame: vec![0; MAX_FRAME],
            dead: false,
        })
    }

    fn fail(&mut self, e: QueueError) {
        tracing::error!("virtio-net stopped: {e}");
        self.dead = true;
    }

    fn gather(&mut self, need: usize) -> Result<(u16, bool), QueueError> {
        let (mut used, mut room) = (0u16, 0);
        while room < need {
            if used > 0 && !self.mergeable {
                return Err(QueueError("receive buffer too small"));
            }
            if self.pending.len() == usize::from(used) {
                self.pending.push(Chain::default());
            }
            let chain = &mut self.pending[usize::from(used)];
            if !self.rx.queue.pop(chain)? {
                let full = used >= self.rx.queue.size();
                return if full { Err(QueueError("receive buffers too small")) } else { Ok((used, false)) };
            }
            room += chain.writable_len();
            used += 1;
        }
        Ok((used, true))
    }

    fn send(&mut self, frame: &[u8]) -> Result<bool, QueueError> {
        let need = HEADER + frame.len();
        let (used, enough) = self.gather(need)?;
        if !enough {
            self.rx.queue.unpop(used);
            self.need = need;
            return Ok(false);
        }
        let mut header = [0u8; HEADER];
        header[0] = HDR_F_DATA_VALID;
        header[10..].copy_from_slice(&used.to_le_bytes());
        let mut sent = 0;
        for (i, chain) in self.pending[..used.into()].iter().enumerate() {
            let skip = if i == 0 { copy_to_iov(&chain.writable, 0, &header) } else { 0 };
            if i == 0 && skip != HEADER {
                return Err(QueueError("receive buffer too small"));
            }
            let n = copy_to_iov(&chain.writable, skip, &frame[sent..]);
            sent += n;
            self.rx.queue.stage_used(i as u16, chain.head, (skip + n) as u32);
        }
        self.rx.queue.publish_used(used);
        Ok(true)
    }
}

impl NetLink {
    pub fn poll_recv(&mut self, cx: &mut Context<'_>, f: &mut dyn FnMut(&[u8])) -> Poll<()> {
        if self.dead {
            return Poll::Pending;
        }
        let popped = match ready!(self.tx.poll_available(cx)) {
            Ok(()) => self.tx.queue.pop(&mut self.chain),
            Err(e) => Err(e),
        };
        match popped {
            Ok(_) => {}
            Err(e) => {
                self.fail(e);
                return Poll::Pending;
            }
        }
        let n = copy_from_iov(&self.chain.readable, HEADER, &mut self.frame);
        if n > 0 {
            f(&self.frame[..n]);
        }
        self.tx.queue.push_used(self.chain.head, 0);
        Poll::Ready(())
    }

    pub fn try_send(&mut self, frame: &[u8]) -> bool {
        if self.dead {
            return true;
        }
        self.send(frame).unwrap_or_else(|e| {
            self.fail(e);
            true
        })
    }

    pub fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.dead {
            return Poll::Pending;
        }
        loop {
            let more = self.gather(self.need).and_then(|(used, enough)| {
                self.rx.queue.unpop(used);
                Ok(enough || self.rx.queue.enable_kicks_after(used)?)
            });
            match more {
                Ok(true) => return Poll::Ready(()),
                Ok(false) => {}
                Err(e) => {
                    self.fail(e);
                    return Poll::Pending;
                }
            }
            if ready!(self.rx.kick.poll_ring(cx)).is_err() {
                return Poll::Pending;
            }
        }
    }

    pub fn flush(&mut self) {
        // Both queues share a line; `|` so that both thresholds get updated.
        if self.rx.queue.should_interrupt() | self.tx.queue.should_interrupt() {
            self.irq.queue();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use super::*;
    use crate::queue::QueueLayout;
    use crate::queue::tests::Driver;

    const BUFFER: u32 = 1536;

    struct Rig {
        rx: Driver,
        kick: Kick,
        link: NetLink,
    }

    fn rig(features: u64) -> Rig {
        let rx = Driver::new(8);
        let mut tx = Driver::new(8);
        tx.mem = rx.mem.clone();
        tx.layout = QueueLayout { size: 8, desc: 0x8000, avail: 0x9000, used: 0xa000 };
        let kick = Kick::new().unwrap();
        let link = NetLink::new(Active {
            mem: rx.mem.clone(),
            features,
            queues: vec![
                Some((rx.queue(true), kick.try_clone().unwrap())),
                Some((tx.queue(true), Kick::new().unwrap())),
            ],
            irq: Irq::for_test(),
        });
        Rig { rx, kick, link: link.unwrap() }
    }

    impl Rig {
        fn post(&mut self, n: u16, len: u32) {
            let old = self.rx.avail;
            for i in (0..n).map(|i| (old + i) % 8) {
                self.rx.desc(self.rx.layout.desc, i, 0x10_0000 + u64::from(i) * 0x1000, len, 2, 0);
                self.rx.publish(i);
            }
            if self.rx.wants_kick(old) {
                self.kick.ring().unwrap();
            }
        }

        async fn ready(&mut self) -> bool {
            let wait = poll_fn(|cx| self.link.poll_send_ready(cx));
            tokio::time::timeout(Duration::from_millis(50), wait).await.is_ok()
        }
    }

    fn block_on<F: Future<Output = ()>>(f: F) {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f);
    }

    #[test]
    fn waits_for_as_many_buffers_as_the_frame_needs() {
        block_on(async {
            let mut r = rig(F_MRG_RXBUF);
            let frame = [7; 8000];
            r.post(3, BUFFER);
            assert!(!r.link.try_send(&frame));
            assert!(!r.ready().await);
            r.post(1, BUFFER);
            assert!(!r.ready().await, "two are missing");
            r.post(2, BUFFER);
            assert!(r.ready().await, "no kick although the buffers suffice");
            assert!(r.link.try_send(&frame));
            assert_eq!(r.rx.mem.read::<u16>(r.rx.layout.used + 2), Some(6));
            assert!(!r.link.dead);
        });
    }

    #[test]
    fn buffers_that_can_never_suffice_stop_the_device() {
        block_on(async {
            for (features, buffers) in [(F_MRG_RXBUF, 8), (0, 1)] {
                let mut r = rig(features);
                r.post(buffers, 16);
                r.link.try_send(&[7; 1000]);
                assert!(!r.ready().await);
                assert!(r.link.dead);
                assert!(r.link.try_send(&[7; 1000]), "swallowed from now on");
            }
        });
    }
}
