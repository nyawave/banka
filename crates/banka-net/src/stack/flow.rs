use std::cell::{Cell, RefCell};
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::Device;
use smoltcp::socket::tcp::{RecvError, Socket, SocketBuffer, State};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use super::ring::RingMem;
use super::{FlowKey, Shared};
use crate::stats::Stats;

const LINGER: Duration = Duration::from_secs(60);
const LINGER_BYTES: usize = 1 << 20;

pub(super) struct Flow {
    pub id: u64,
    pub key: FlowKey,
    pub dirty: Cell<bool>,
    pub inner: RefCell<FlowInner>,
}

pub(super) struct FlowInner {
    iface: Interface,
    // Borrows the memory of `rings`; `release` drops them in the right order.
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    rings: Option<(RingMem, RingMem)>,
    pub scheduled: Option<Instant>,
    pub last_activity: Instant,
    orphaned: Option<usize>,
}

pub(super) enum Next {
    Dead,
    At(Instant),
    Idle,
}

impl Flow {
    pub fn accept(shared: &Shared, key: FlowKey, syn: &[u8]) -> io::Result<Self> {
        let class = shared.ring_class();
        let rx = shared.rings.take(class)?;
        let tx = shared.rings.take(class)?;
        // SAFETY: both slices end up in the socket, which `FlowInner::drop` destroys before the
        // rings; each ring is sliced once.
        let (rx_buf, tx_buf) = unsafe { (rx.slice(), tx.slice()) };
        let mut socket = Socket::new(SocketBuffer::new(rx_buf), SocketBuffer::new(tx_buf));
        socket.set_nagle_enabled(false);
        // ACKs are coalesced by batching in the driver. A timer on top would only add latency
        // for guests that wait for an ACK before they send more (Nagle).
        socket.set_ack_delay(None);

        let now = Instant::now();
        let mut device = shared.reply_device(Some(syn));
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = random_u64();
        let mut iface = Interface::new(config, &mut device, shared.to_smol(now));
        let local = IpAddress::Ipv4(key.dst_ip);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(local, 32));
        });
        let endpoint = IpListenEndpoint { addr: Some(local), port: key.dst_port };
        socket.listen(endpoint).map_err(|_| io::ErrorKind::AddrNotAvailable)?;

        let mut sockets = SocketSet::new(Vec::with_capacity(1));
        let handle = sockets.add(socket);
        let mut inner = FlowInner {
            iface,
            sockets,
            handle,
            rings: Some((rx, tx)),
            scheduled: None,
            last_activity: now,
            orphaned: None,
        };
        inner.iface.poll_ingress_single(shared.to_smol(now), &mut device, &mut inner.sockets);
        Ok(Self { id: shared.next_id(), key, dirty: Cell::new(false), inner: RefCell::new(inner) })
    }

    pub fn ingress(&self, shared: &Shared, packet: &[u8], now: Instant) {
        let mut inner = self.inner.borrow_mut();
        let inner = &mut *inner;
        inner.last_activity = now;
        let mut device = shared.reply_device(Some(packet));
        inner.iface.poll_ingress_single(shared.to_smol(now), &mut device, &mut inner.sockets);
        if inner.orphaned.is_some() {
            inner.discard();
        }
    }

    pub fn egress(&self, shared: &Shared, device: &mut impl Device, now: Instant) -> bool {
        let mut inner = self.inner.borrow_mut();
        let inner = &mut *inner;
        inner.iface.poll_egress(shared.to_smol(now), device, &mut inner.sockets)
            == PollResult::SocketStateChanged
    }

    pub fn next(&self, shared: &Shared, now: Instant) -> Next {
        let mut inner = self.inner.borrow_mut();
        let state = inner.socket().state();
        let gone = match state {
            State::Closed => inner.socket().remote_endpoint().is_none(),
            State::Listen => true,
            // The guest acknowledged everything. A retransmitted FIN would get a reset, which
            // is harmless at that point, so there is no reason to hold on to the buffers.
            State::TimeWait => true,
            _ => false,
        };
        let deadline = inner.orphaned.map(|_| inner.last_activity + LINGER);
        if let Some(deadline) = deadline
            && (gone || deadline <= now)
        {
            return Next::Dead;
        }
        let inner = &mut *inner;
        let soonest = now + Duration::from_millis(1);
        let poll_at = inner.iface.poll_at(shared.to_smol(now), &inner.sockets);
        let poll_at = poll_at.map(|t| shared.smol_instant(t).max(soonest));
        match (poll_at, deadline) {
            (Some(a), Some(b)) => Next::At(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Next::At(a),
            (None, None) => Next::Idle,
        }
    }

    pub fn is_finished(&self) -> bool {
        let mut inner = self.inner.borrow_mut();
        matches!(inner.socket().state(), State::Closed | State::Listen | State::TimeWait)
    }

    pub fn abort(&self) {
        self.inner.borrow_mut().socket().abort();
    }

    pub fn release(&self, shared: &Shared) {
        let mut inner = self.inner.borrow_mut();
        // The socket refers to the ring memory, so it goes first.
        inner.sockets = SocketSet::new(Vec::new());
        if let Some((rx, tx)) = inner.rings.take() {
            shared.rings.put(rx);
            shared.rings.put(tx);
        }
    }
}

impl FlowInner {
    fn socket(&mut self) -> &mut Socket<'static> {
        self.sockets.get_mut(self.handle)
    }

    /// Throws away data nobody is going to read. A reset would be simpler, but could make the
    /// guest lose the end of a response it has not read yet.
    fn discard(&mut self) {
        let socket = self.socket();
        let mut n = 0;
        while socket.can_recv()
            && socket
                .recv(|b| {
                    n += b.len();
                    (b.len(), ())
                })
                .is_ok()
        {}
        let total = self.orphaned.unwrap_or(0) + n;
        self.orphaned = Some(total);
        if total > LINGER_BYTES {
            self.socket().abort();
        }
    }
}

impl Drop for FlowInner {
    fn drop(&mut self) {
        self.sockets = SocketSet::new(Vec::new());
        self.rings = None;
    }
}

fn random_u64() -> u64 {
    getrandom::u64()
        .unwrap_or_else(|_| u64::from(std::process::id()) ^ Instant::now().elapsed().as_nanos() as u64)
}

fn reset() -> io::Error {
    io::ErrorKind::ConnectionReset.into()
}

pub(crate) struct GuestStream {
    flow: Rc<Flow>,
    shared: Rc<Shared>,
    finished: bool,
}

impl GuestStream {
    pub(super) fn new(flow: Rc<Flow>, shared: Rc<Shared>) -> Self {
        Self { flow, shared, finished: false }
    }

    pub fn poll_recv_with<R>(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&[u8]) -> (usize, R),
    ) -> Poll<io::Result<Option<R>>> {
        let mut inner = self.flow.inner.borrow_mut();
        let socket = inner.socket();
        if matches!(socket.state(), State::SynReceived) {
            socket.register_recv_waker(cx.waker());
            return Poll::Pending;
        }
        if socket.can_recv() {
            let mut used = 0;
            let r = socket.recv(|buf| {
                let (n, r) = f(buf);
                used = n;
                (n, r)
            });
            drop(inner);
            if used > 0 {
                Stats::add(&self.shared.stats.tcp_bytes_from_guest, used as u64);
                self.shared.mark_dirty(&self.flow);
            }
            return Poll::Ready(r.map(Some).map_err(|_| reset()));
        }
        match socket.recv(|_| (0, ())) {
            Ok(()) => {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
            Err(RecvError::Finished) => Poll::Ready(Ok(None)),
            Err(RecvError::InvalidState) => Poll::Ready(Err(reset())),
        }
    }

    pub fn poll_send_with<R>(
        &mut self,
        cx: &mut Context<'_>,
        min_free: usize,
        f: impl FnOnce(&mut [u8]) -> (usize, R),
    ) -> Poll<io::Result<R>> {
        let mut inner = self.flow.inner.borrow_mut();
        let now = self.shared.now();
        let socket = inner.socket();
        if !socket.may_send() {
            return match socket.state() {
                State::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                State::Closed | State::Listen => Poll::Ready(Err(reset())),
                _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
        }
        let free = socket.send_capacity() - socket.send_queue();
        if free < min_free.max(1).min(socket.send_capacity()) {
            socket.register_send_waker(cx.waker());
            return Poll::Pending;
        }
        let mut filled = 0;
        let r = socket.send(|buf| {
            let (n, r) = f(buf);
            filled = n;
            (n, r)
        });
        if filled > 0 {
            inner.last_activity = now;
            drop(inner);
            Stats::add(&self.shared.stats.tcp_bytes_to_guest, filled as u64);
            self.shared.mark_dirty(&self.flow);
        }
        Poll::Ready(r.map_err(|_| reset()))
    }

    pub fn poll_peek<R>(
        &mut self,
        cx: &mut Context<'_>,
        known: usize,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Poll<io::Result<Option<R>>> {
        let mut inner = self.flow.inner.borrow_mut();
        let socket = inner.socket();
        let len = socket.recv_queue();
        if len > known {
            return Poll::Ready(socket.peek(len).map(|b| Some(f(b))).map_err(|_| reset()));
        }
        match socket.state() {
            State::SynReceived => {}
            State::Closed | State::Listen => return Poll::Ready(Err(reset())),
            _ if len >= socket.recv_capacity() => return Poll::Ready(Ok(None)),
            State::CloseWait | State::LastAck | State::Closing | State::TimeWait => {
                return Poll::Ready(Ok(None));
            }
            _ => {}
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }

    pub fn poll_reset(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut inner = self.flow.inner.borrow_mut();
        let socket = inner.socket();
        if matches!(socket.state(), State::Closed | State::Listen) && !self.finished {
            return Poll::Ready(());
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    pub fn finish(&mut self) {
        self.finished = true;
        self.flow.inner.borrow_mut().socket().close();
        self.shared.mark_dirty(&self.flow);
    }

    pub fn abort(&mut self) {
        self.flow.abort();
        self.shared.mark_dirty(&self.flow);
    }

    pub fn last_activity(&self) -> Instant {
        self.flow.inner.borrow().last_activity
    }

    pub fn dst(&self) -> (Ipv4Addr, u16) {
        (self.flow.key.dst_ip, self.flow.key.dst_port)
    }
}

impl Drop for GuestStream {
    fn drop(&mut self) {
        let mut inner = self.flow.inner.borrow_mut();
        inner.orphaned = Some(0);
        inner.last_activity = Instant::now();
        // Without a shutdown the guest must not mistake the end for a clean one.
        if inner.socket().may_send() || inner.socket().state() == State::SynReceived {
            inner.socket().abort();
        } else {
            inner.discard();
        }
        drop(inner);
        self.shared.mark_dirty(&self.flow);
    }
}

impl AsyncRead for GuestStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(self.get_mut().poll_recv_with(cx, |data| {
            let n = data.len().min(buf.remaining());
            buf.put_slice(&data[..n]);
            (n, ())
        }))?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GuestStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.get_mut().poll_send_with(cx, 1, |buf| {
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            (n, n)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().finish();
        Poll::Ready(Ok(()))
    }
}
