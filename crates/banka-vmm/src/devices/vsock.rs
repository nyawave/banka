use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::mmio::{Active, Irq, VirtioDevice};
use crate::queue::{Chain, Queue, QueueError, copy_from_iov, copy_to_iov};
use crate::sys::AsyncKick;

pub const GUEST_CID: u64 = 3;
const HOST_CID: u64 = 2;

const HEADER: usize = 44;
const TYPE_STREAM: u16 = 1;
const BUF_ALLOC: u32 = 256 << 10;
const MAX_CONNECTIONS: usize = 1024;
const MAX_CONTROL: usize = 4096;
/// Chains to take from the guest before other tasks get their turn. A guest that refills the
/// ring fast enough would otherwise keep the thread, on which everything else runs too.
const BUDGET: usize = 64;

const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;

const SHUT_RCV: u32 = 1;
const SHUT_SEND: u32 = 2;

pub struct Vsock {
    config: [u8; 8],
    ready: Option<oneshot::Sender<Active>>,
}

impl Vsock {
    pub fn new() -> (Self, oneshot::Receiver<Active>) {
        let (tx, rx) = oneshot::channel();
        (Self { config: GUEST_CID.to_le_bytes(), ready: Some(tx) }, rx)
    }
}

impl VirtioDevice for Vsock {
    fn device_type(&self) -> u32 {
        19
    }

    fn queue_sizes(&self) -> &[u16] {
        &[256, 256, 16]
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Packet {
    src_port: u32,
    dst_port: u32,
    len: u32,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
}

impl Packet {
    fn encode(&self) -> [u8; HEADER] {
        let mut b = [0; HEADER];
        b[0..8].copy_from_slice(&HOST_CID.to_le_bytes());
        b[8..16].copy_from_slice(&GUEST_CID.to_le_bytes());
        b[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        b[24..28].copy_from_slice(&self.len.to_le_bytes());
        b[28..30].copy_from_slice(&TYPE_STREAM.to_le_bytes());
        b[30..32].copy_from_slice(&self.op.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        b[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        b
    }

    fn decode(b: &[u8; HEADER]) -> Option<Self> {
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u64_at = |i: usize| u64::from(u32_at(i)) | u64::from(u32_at(i + 4)) << 32;
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let ours = u64_at(0) == GUEST_CID && u64_at(8) == HOST_CID && u16_at(28) == TYPE_STREAM;
        ours.then(|| Self {
            src_port: u32_at(16),
            dst_port: u32_at(20),
            len: u32_at(24),
            op: u16_at(30),
            flags: u32_at(32),
            buf_alloc: u32_at(36),
            fwd_cnt: u32_at(40),
        })
    }
}

type Key = (u32, u32);

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum State {
    Connecting,
    Open,
    Reset,
}

struct Conn {
    state: State,
    rx: VecDeque<u8>,
    fwd_cnt: u32,
    fwd_sent: u32,
    tx_cnt: u32,
    peer_alloc: u32,
    peer_fwd: u32,
    credit_requested: bool,
    peer_closed_send: bool,
    peer_closed_recv: bool,
    sent_shutdown: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl Conn {
    fn new(state: State) -> Self {
        Self {
            state,
            rx: VecDeque::new(),
            fwd_cnt: 0,
            fwd_sent: 0,
            tx_cnt: 0,
            peer_alloc: 0,
            peer_fwd: 0,
            credit_requested: false,
            peer_closed_send: false,
            peer_closed_recv: false,
            sent_shutdown: false,
            read_waker: None,
            write_waker: None,
        }
    }

    fn credit(&self) -> usize {
        self.peer_alloc.saturating_sub(self.tx_cnt.wrapping_sub(self.peer_fwd)) as usize
    }

    fn wake(&mut self) {
        self.read_waker.take().into_iter().chain(self.write_waker.take()).for_each(Waker::wake);
    }
}

struct Rings {
    rx: Queue,
    tx: Queue,
    irq: Irq,
    chain: Chain,
}

impl Rings {
    fn pop_rx(&mut self) -> Result<bool, QueueError> {
        loop {
            if self.rx.pop(&mut self.chain)? {
                return Ok(true);
            }
            if !self.rx.enable_kicks()? {
                return Ok(false);
            }
        }
    }
}

#[derive(Default)]
struct Core {
    rings: Option<Rings>,
    conns: HashMap<Key, Conn>,
    listeners: HashMap<u32, mpsc::Sender<VsockStream>>,
    control: VecDeque<Packet>,
    rx_waiters: Vec<Waker>,
    next_port: u32,
    dead: bool,
}

#[derive(Clone)]
pub struct VsockHandle {
    core: Rc<RefCell<Core>>,
}

impl Core {
    fn packet(&self, key: Key, op: u16) -> Packet {
        let fwd_cnt = self.conns.get(&key).map_or(0, |c| c.fwd_cnt);
        Packet { src_port: key.0, dst_port: key.1, op, buf_alloc: BUF_ALLOC, fwd_cnt, ..Default::default() }
    }

    fn control(&mut self, key: Key, op: u16, flags: u32) {
        let p = Packet { flags, ..self.packet(key, op) };
        if self.control.len() < MAX_CONTROL {
            self.control.push_back(p);
        } else {
            self.fail("guest does not drain control packets");
            return;
        }
        if let Some(c) = self.conns.get_mut(&key) {
            c.fwd_sent = c.fwd_cnt;
        }
        self.flush_control();
    }

    fn flush_control(&mut self) {
        while let Some(p) = self.control.front().copied() {
            match self.send(p, &[]) {
                Ok(true) => self.control.pop_front(),
                Ok(false) => return,
                Err(e) => return self.fail(e.0),
            };
        }
    }

    fn send(&mut self, p: Packet, data: &[u8]) -> Result<bool, QueueError> {
        let Some(r) = &mut self.rings else {
            return Ok(false);
        };
        if !r.pop_rx()? {
            return Ok(false);
        }
        if r.chain.writable_len() < HEADER + data.len() {
            return Err(QueueError("vsock receive buffer too small"));
        }
        copy_to_iov(&r.chain.writable, 0, &p.encode());
        copy_to_iov(&r.chain.writable, HEADER, data);
        r.rx.push_used(r.chain.head, (HEADER + data.len()) as u32);
        if r.rx.should_interrupt() {
            r.irq.queue();
        }
        Ok(true)
    }

    fn fail(&mut self, why: &str) {
        tracing::error!("virtio-vsock stopped: {why}");
        self.dead = true;
        self.rings = None;
        self.control.clear();
        self.listeners.clear();
        for c in self.conns.values_mut() {
            c.state = State::Reset;
            c.wake();
        }
        self.rx_waiters.drain(..).for_each(Waker::wake);
    }
}

impl VsockHandle {
    pub fn new() -> Self {
        Self { core: Rc::new(RefCell::new(Core { next_port: 1 << 20, ..Default::default() })) }
    }

    pub fn listen(&self, port: u32) -> mpsc::Receiver<VsockStream> {
        let (tx, rx) = mpsc::channel(16);
        self.core.borrow_mut().listeners.insert(port, tx);
        rx
    }

    pub async fn connect(&self, port: u32) -> io::Result<VsockStream> {
        let key = {
            let mut core = self.core.borrow_mut();
            if core.dead || core.rings.is_none() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            if core.conns.len() >= MAX_CONNECTIONS {
                return Err(io::Error::other("too many vsock connections"));
            }
            let key = loop {
                let key = (core.next_port, port);
                core.next_port = core.next_port.checked_add(1).unwrap_or(1 << 20);
                if !core.conns.contains_key(&key) {
                    break key;
                }
            };
            core.conns.insert(key, Conn::new(State::Connecting));
            core.control(key, OP_REQUEST, 0);
            key
        };
        let stream = VsockStream { core: self.core.clone(), key };
        poll_fn(|cx| {
            let mut core = self.core.borrow_mut();
            match core.conns.get_mut(&key) {
                Some(c) if c.state == State::Connecting => {
                    c.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                Some(c) if c.state == State::Open => Poll::Ready(Ok(())),
                _ => Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
            }
        })
        .await?;
        Ok(stream)
    }

    pub async fn run(self, active: oneshot::Receiver<Active>) -> Result<()> {
        let mut a = active.await?;
        let (rx, rx_kick) = a.take_queue(0)?;
        let (tx, tx_kick) = a.take_queue(1)?;
        let (rx_kick, tx_kick) = (AsyncKick::new(rx_kick)?, AsyncKick::new(tx_kick)?);
        self.core.borrow_mut().rings = Some(Rings { rx, tx, irq: a.irq, chain: Chain::default() });
        loop {
            match self.process() {
                Ok(true) => {
                    tokio::task::yield_now().await;
                    continue;
                }
                Ok(false) => {}
                Err(e) => self.core.borrow_mut().fail(e.0),
            }
            if self.core.borrow().dead {
                std::future::pending::<()>().await;
            }
            tokio::select! {
                r = poll_fn(|cx| rx_kick.poll_ring(cx)) => r?,
                r = poll_fn(|cx| tx_kick.poll_ring(cx)) => r?,
            }
        }
    }

    fn process(&self) -> Result<bool, QueueError> {
        let mut core = self.core.borrow_mut();
        core.flush_control();
        core.rx_waiters.drain(..).for_each(Waker::wake);
        let mut chain = Chain::default();
        for _ in 0..BUDGET {
            let Some(r) = &mut core.rings else {
                return Ok(false);
            };
            if !r.tx.pop(&mut chain)? {
                return r.tx.enable_kicks();
            }
            self.receive(&mut core, &chain)?;
            let Some(r) = &mut core.rings else {
                return Ok(false);
            };
            r.tx.push_used(chain.head, 0);
            if r.tx.should_interrupt() {
                r.irq.queue();
            }
        }
        Ok(true)
    }

    fn receive(&self, core: &mut Core, chain: &Chain) -> Result<(), QueueError> {
        let mut h = [0; HEADER];
        if copy_from_iov(&chain.readable, 0, &mut h) != HEADER {
            return Err(QueueError("short vsock header"));
        }
        let Some(p) = Packet::decode(&h) else {
            return Ok(());
        };
        let key = (p.dst_port, p.src_port);

        if p.op == OP_REQUEST {
            let full = core.conns.len() >= MAX_CONNECTIONS || core.conns.contains_key(&key);
            let permit = match core.listeners.get(&p.dst_port) {
                Some(l) if !full => l.clone().try_reserve_owned().ok(),
                _ => None,
            };
            let Some(permit) = permit else {
                core.control(key, OP_RST, 0);
                return Ok(());
            };
            let conn = Conn { peer_alloc: p.buf_alloc, peer_fwd: p.fwd_cnt, ..Conn::new(State::Open) };
            core.conns.insert(key, conn);
            core.control(key, OP_RESPONSE, 0);
            permit.send(VsockStream { core: self.core.clone(), key });
            return Ok(());
        }

        let Some(c) = core.conns.get_mut(&key).filter(|c| c.state != State::Reset) else {
            if p.op != OP_RST {
                core.control(key, OP_RST, 0);
            }
            return Ok(());
        };
        c.peer_alloc = p.buf_alloc;
        c.peer_fwd = p.fwd_cnt;
        if c.credit() > 0 {
            c.credit_requested = false;
            if c.state == State::Open {
                c.write_waker.take().into_iter().for_each(Waker::wake);
            }
        }
        match p.op {
            OP_RESPONSE if c.state == State::Connecting => {
                c.state = State::Open;
                c.wake();
            }
            OP_RST => {
                c.state = State::Reset;
                c.wake();
            }
            OP_RW => {
                let len = p.len as usize;
                let fits = c.rx.len() + len <= BUF_ALLOC as usize;
                if !fits || chain.readable_len() < HEADER + len {
                    c.state = State::Reset;
                    c.wake();
                    core.control(key, OP_RST, 0);
                    return Ok(());
                }
                let start = c.rx.len();
                c.rx.resize(start + len, 0);
                let (a, b) = c.rx.as_mut_slices();
                let in_a = a.len().saturating_sub(start);
                let mut at = HEADER;
                if in_a > 0 {
                    at += copy_from_iov(&chain.readable, at, &mut a[start..]);
                }
                let b_start = start.saturating_sub(a.len());
                copy_from_iov(&chain.readable, at, &mut b[b_start..]);
                c.read_waker.take().into_iter().for_each(Waker::wake);
            }
            OP_SHUTDOWN => {
                c.peer_closed_recv |= p.flags & SHUT_RCV != 0;
                c.peer_closed_send |= p.flags & SHUT_SEND != 0;
                let both = c.peer_closed_recv && c.peer_closed_send;
                c.wake();
                if both {
                    // The guest closed the socket and waits for our RST to free its port.
                    core.control(key, OP_RST, 0);
                }
            }
            OP_CREDIT_REQUEST => core.control(key, OP_CREDIT_UPDATE, 0),
            _ => {}
        }
        Ok(())
    }
}

impl Default for VsockHandle {
    fn default() -> Self {
        Self::new()
    }
}

pub struct VsockStream {
    core: Rc<RefCell<Core>>,
    key: Key,
}

impl AsyncRead for VsockStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut core = self.core.borrow_mut();
        let Some(c) = core.conns.get_mut(&self.key) else {
            return Poll::Ready(Ok(()));
        };
        if c.rx.is_empty() {
            if c.peer_closed_send {
                return Poll::Ready(Ok(()));
            }
            if c.state == State::Reset {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            c.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let (front, _) = c.rx.as_slices();
        let n = front.len().min(buf.remaining());
        buf.put_slice(&front[..n]);
        c.rx.drain(..n);
        c.fwd_cnt = c.fwd_cnt.wrapping_add(n as u32);
        let owed = c.fwd_cnt.wrapping_sub(c.fwd_sent);
        if owed >= BUF_ALLOC / 2 && c.state == State::Open {
            core.control(self.key, OP_CREDIT_UPDATE, 0);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for VsockStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let key = self.key;
        let mut core = self.core.borrow_mut();
        let Some(c) = core.conns.get_mut(&key) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if c.state == State::Reset || c.peer_closed_recv || c.sent_shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let credit = c.credit();
        if credit == 0 || c.state != State::Open {
            c.write_waker = Some(cx.waker().clone());
            if !std::mem::replace(&mut c.credit_requested, true) {
                core.control(key, OP_CREDIT_REQUEST, 0);
            }
            return Poll::Pending;
        }

        // Control packets go first so that a shutdown cannot overtake anything.
        core.flush_control();
        let blocked = !core.control.is_empty();
        let mut p = core.packet(key, OP_RW);
        let core = &mut *core;
        let Some(r) = &mut core.rings else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let popped = if blocked { Ok(false) } else { r.pop_rx() };
        match popped {
            Ok(true) => {}
            Ok(false) => {
                core.rx_waiters.push(cx.waker().clone());
                return Poll::Pending;
            }
            Err(e) => {
                core.fail(e.0);
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
        }
        let room = r.chain.writable_len().saturating_sub(HEADER);
        let n = data.len().min(credit).min(room);
        if n == 0 {
            core.fail("empty receive buffer");
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        p.len = n as u32;
        copy_to_iov(&r.chain.writable, 0, &p.encode());
        copy_to_iov(&r.chain.writable, HEADER, &data[..n]);
        r.rx.push_used(r.chain.head, (HEADER + n) as u32);
        if r.rx.should_interrupt() {
            r.irq.queue();
        }
        if let Some(c) = core.conns.get_mut(&key) {
            c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
            c.fwd_sent = c.fwd_cnt;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut core = self.core.borrow_mut();
        if let Some(c) = core.conns.get_mut(&self.key)
            && c.state == State::Open
            && !std::mem::replace(&mut c.sent_shutdown, true)
        {
            core.control(self.key, OP_SHUTDOWN, SHUT_SEND);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for VsockStream {
    fn drop(&mut self) {
        let mut core = self.core.borrow_mut();
        let Some(c) = core.conns.remove(&self.key) else {
            return;
        };
        let closed = c.peer_closed_recv && c.peer_closed_send;
        if c.state != State::Reset && !closed && !core.dead {
            // Without unread data and after our FIN this is a clean close; the guest keeps
            // whatever it has buffered and only loses the ability to send.
            let op = if c.sent_shutdown { OP_SHUTDOWN } else { OP_RST };
            core.control(self.key, op, SHUT_RCV | SHUT_SEND);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::mem::GuestMemory;
    use crate::queue::QueueLayout;
    use crate::queue::tests::Driver;
    use crate::sys::Kick;

    struct Guest {
        rx: Driver,
        tx: Driver,
        rx_used: u16,
        tx_n: u16,
        rx_kick: Kick,
        tx_kick: Kick,
    }

    fn rig() -> (Guest, VsockHandle, oneshot::Receiver<Active>) {
        let mem = Arc::new(GuestMemory::new(4 << 20).unwrap());
        let ring = |base| {
            let layout = QueueLayout { size: 8, desc: base, avail: base + 0x400, used: base + 0x800 };
            let mut d = Driver::new(8);
            d.mem = mem.clone();
            d.layout = layout;
            d
        };
        let (rx, tx) = (ring(0x1000), ring(0x2000));
        let (rx_kick, tx_kick) = (Kick::new().unwrap(), Kick::new().unwrap());
        let active = Active {
            mem: mem.clone(),
            features: 0,
            queues: vec![
                Some((rx.queue(false), rx_kick.try_clone().unwrap())),
                Some((tx.queue(false), tx_kick.try_clone().unwrap())),
            ],
            irq: Irq::for_test(),
        };
        let (send, recv) = oneshot::channel();
        send.send(active).ok().unwrap();
        let mut g = Guest { rx, tx, rx_used: 0, tx_n: 0, rx_kick, tx_kick };
        for i in 0..8 {
            g.post(i);
        }
        (g, VsockHandle::new(), recv)
    }

    impl Guest {
        fn post(&mut self, i: u16) {
            let at = 0x10_0000 + u64::from(i) * 0x1000;
            self.rx.desc(self.rx.layout.desc, i, at, 4096, 2, 0);
            self.rx.publish(i);
            self.rx_kick.ring().unwrap();
        }

        async fn recv(&mut self) -> (u16, u32, u32, Vec<u8>) {
            for _ in 0..1000 {
                let used: u16 = self.rx.mem.read(self.rx.layout.used + 2).unwrap();
                if used != self.rx_used {
                    let slot = self.rx.layout.used + 4 + u64::from(self.rx_used % 8) * 8;
                    let head = self.rx.mem.read::<u32>(slot).unwrap() as u16;
                    self.rx_used = self.rx_used.wrapping_add(1);
                    let at = 0x10_0000 + u64::from(head) * 0x1000;
                    let r32 = |o| self.rx.mem.read::<u32>(at + o).unwrap();
                    let op = self.rx.mem.read::<u16>(at + 30).unwrap();
                    let data = (0..r32(24)).map(|i| self.rx.mem.read(at + 44 + u64::from(i)).unwrap());
                    let r = (op, r32(16), r32(20), data.collect());
                    self.post(head);
                    return r;
                }
                tokio::task::yield_now().await;
            }
            panic!("no packet from the device");
        }

        fn send(&mut self, op: u16, host: u32, guest: u32, data: &[u8], flags: u32, fwd: u32) {
            let i = self.tx_n % 8;
            self.tx_n = self.tx_n.wrapping_add(1);
            let at = 0x20_0000 + u64::from(i) * 0x1_0000;
            let mut b = Packet {
                src_port: guest,
                dst_port: host,
                len: data.len() as u32,
                op,
                flags,
                buf_alloc: 8192,
                fwd_cnt: fwd,
            }
            .encode();
            let (dst, src) = b[..16].split_at_mut(8);
            dst.swap_with_slice(src);
            self.tx.mem.write_bytes(at, &b).unwrap();
            self.tx.mem.write_bytes(at + 44, data).unwrap();
            self.tx.desc(self.tx.layout.desc, i, at, 44 + data.len() as u32, 0, 0);
            self.tx.publish(i);
            self.tx_kick.ring().unwrap();
        }
    }

    fn block_on<F: Future<Output = ()>>(f: F) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            tokio::time::timeout(Duration::from_secs(10), f).await.unwrap();
        });
    }

    #[test]
    fn host_connects_and_transfers() {
        block_on(async {
            let (mut g, h, active) = rig();
            tokio::task::spawn_local(h.clone().run(active));
            tokio::task::yield_now().await;
            let h2 = h.clone();
            let conn = tokio::task::spawn_local(async move { h2.connect(1024).await });
            let (op, host, guest, _) = g.recv().await;
            assert_eq!((op, guest), (OP_REQUEST, 1024));
            g.send(OP_RESPONSE, host, 1024, b"", 0, 0);
            let mut s = conn.await.unwrap().unwrap();

            g.send(OP_RW, host, 1024, b"hello", 0, 0);
            let mut buf = [0; 5];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");

            let writer = tokio::task::spawn_local(async move {
                s.write_all(&[7u8; 12 << 10]).await.unwrap();
                s.shutdown().await.unwrap();
                s
            });
            let mut got = 0;
            while got < 8192 {
                let (op, _, _, data) = g.recv().await;
                assert_eq!(op, OP_RW);
                assert!(data.iter().all(|b| *b == 7));
                got += data.len();
            }
            assert_eq!(got, 8192);
            assert_eq!(g.recv().await.0, OP_CREDIT_REQUEST);
            g.send(OP_CREDIT_UPDATE, host, 1024, b"", 0, got as u32);
            while got < 12 << 10 {
                let (op, _, _, data) = g.recv().await;
                assert_eq!(op, OP_RW);
                got += data.len();
            }
            assert_eq!(g.recv().await.0, OP_SHUTDOWN);
            let mut s = writer.await.unwrap();
            g.send(OP_SHUTDOWN, host, 1024, b"", 3, got as u32);
            assert_eq!(s.read(&mut buf).await.unwrap(), 0);
            assert_eq!(g.recv().await.0, OP_RST);
        });
    }

    #[test]
    fn refused_and_accepted() {
        block_on(async {
            let (mut g, h, active) = rig();
            tokio::task::spawn_local(h.clone().run(active));
            tokio::task::yield_now().await;
            let h2 = h.clone();
            let conn = tokio::task::spawn_local(async move { h2.connect(9).await.map(|_| ()) });
            let (_, host, ..) = g.recv().await;
            g.send(OP_RST, host, 9, b"", 0, 0);
            assert_eq!(conn.await.unwrap().unwrap_err().kind(), io::ErrorKind::ConnectionRefused);

            g.send(OP_REQUEST, 77, 5000, b"", 0, 0);
            assert_eq!(g.recv().await.0, OP_RST);
            let mut l = h.listen(77);
            g.send(OP_REQUEST, 77, 5000, b"", 0, 0);
            assert_eq!(g.recv().await.0, OP_RESPONSE);
            let s = l.recv().await.unwrap();
            drop(s);
            assert_eq!(g.recv().await.0, OP_RST);
        });
    }

    #[test]
    fn control_packets_wait_for_buffers() {
        block_on(async {
            let (mut g, h, mut active) = rig();
            let mut a = active.try_recv().unwrap();
            a.queues[0].as_mut().unwrap().0 = g.rx.queue(true);
            let (send, active) = oneshot::channel();
            send.send(a).ok().unwrap();
            tokio::task::spawn_local(h.clone().run(active));
            tokio::task::yield_now().await;
            let h2 = h.clone();
            let conn = tokio::task::spawn_local(async move { h2.connect(1024).await });
            let used = |g: &Guest| g.rx.mem.read::<u16>(g.rx.layout.used + 2).unwrap();
            while used(&g) == 0 {
                tokio::task::yield_now().await;
            }
            let host = g.rx.mem.read::<u32>(0x10_0000 + 16).unwrap();
            g.send(OP_RESPONSE, host, 1024, b"", 0, 0);
            let mut s = conn.await.unwrap().unwrap();
            for _ in 0..7 {
                s.write_all(b"x").await.unwrap();
            }
            s.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!((used(&g), h.core.borrow().control.len()), (8, 1));

            let old = g.rx.avail;
            for i in 0..8 {
                g.rx.publish(i);
            }
            assert!(g.rx.wants_kick(old), "no doorbell although a packet waits");
            g.rx_kick.ring().unwrap();
            while used(&g) == 8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(g.rx.mem.read::<u16>(0x10_0000 + 30), Some(OP_SHUTDOWN));
        });
    }

    #[test]
    fn a_busy_guest_does_not_keep_the_thread() {
        block_on(async {
            let (mut g, h, mut active) = rig();
            let mut a = active.try_recv().unwrap();
            let layout = QueueLayout { size: 256, desc: 0x8000, avail: 0x9000, used: 0xa000 };
            g.tx.layout = layout;
            a.queues[1].as_mut().unwrap().0 = g.tx.queue(false);
            let (send, active) = oneshot::channel();
            send.send(a).ok().unwrap();
            for i in 0..1000 {
                g.tx.desc(0x30_0000, i, 0x20_0000, 1, u16::from(i < 999), i + 1);
            }
            for i in 0..256 {
                g.tx.desc(layout.desc, i, 0x30_0000, 16000, 4, 0);
                g.tx.mem.write(layout.avail + 4 + u64::from(i) * 2, i).unwrap();
            }
            let stop = Arc::new(AtomicBool::new(false));
            let refill = std::thread::spawn({
                let (mem, stop, kick) = (g.tx.mem.clone(), stop.clone(), g.tx_kick.try_clone().unwrap());
                move || {
                    let start = Instant::now();
                    while !stop.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(30) {
                        let used = mem.load_acquire(layout.used + 2).unwrap();
                        let avail = mem.atomic_u16(layout.avail + 2).unwrap();
                        if avail.swap(used.wrapping_add(256), Ordering::AcqRel) == used {
                            kick.ring().unwrap();
                        }
                    }
                }
            });
            tokio::task::spawn_local(h.clone().run(active));
            let start = Instant::now();
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let took = start.elapsed();
            stop.store(true, Ordering::Relaxed);
            refill.join().unwrap();
            assert!(took < Duration::from_secs(20), "{took:?}");
            assert!(!h.core.borrow().dead);
            assert!(g.tx.mem.read::<u16>(layout.used + 2).unwrap() > 0, "nothing was sent");
        });
    }
}
