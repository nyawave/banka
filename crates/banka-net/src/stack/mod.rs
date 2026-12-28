mod flow;
mod ring;
pub(crate) mod wire;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::poll_fn;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::wire::{Icmpv4DstUnreachable, IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use tokio::time::{Instant, Sleep};

pub(crate) use flow::GuestStream;
use flow::{Flow, Next};
use wire::{ETH_HEADER, ETHERTYPE_ARP, ETHERTYPE_IPV4, Mac};

use crate::link::Link;
use crate::stats::Stats;

const RX_BATCH: usize = 64;
const TX_BATCH: usize = 16;
const OUTBOX_SOFT: usize = 256;
const OUTBOX_HARD: usize = 1024;
const OUTBOX_BYTES: usize = 4 << 20;
const EVICT_IDLE: Duration = Duration::from_secs(60);
const MAX_SYN: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

pub(crate) struct StackConfig {
    pub guest_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub gateway_mac: Mac,
    pub guest_mac: Option<Mac>,
    pub mtu: usize,
    pub max_tcp: usize,
}

pub(crate) trait Handler {
    fn tcp(&self, conn: Incoming);
    fn udp(&self, src_port: u16, dst: (Ipv4Addr, u16), payload: &[u8], packet: &[u8]);
}

enum Slot {
    Pending { id: u64, syn: Box<[u8]> },
    Active(Rc<Flow>),
}

pub(crate) struct Shared {
    cfg: StackConfig,
    epoch: Instant,
    guest_mac: Cell<Mac>,
    flows: RefCell<HashMap<FlowKey, Slot>>,
    dirty: RefCell<VecDeque<Rc<Flow>>>,
    timers: RefCell<BTreeMap<(Instant, u64), Rc<Flow>>>,
    outbox: RefCell<VecDeque<Vec<u8>>>,
    outbox_bytes: Cell<usize>,
    waker: RefCell<Option<Waker>>,
    rings: ring::RingPool,
    ids: Cell<u64>,
    last_eviction: Cell<Option<Instant>>,
    stats: Arc<Stats>,
}

impl Shared {
    pub fn new(cfg: StackConfig, stats: Arc<Stats>) -> Rc<Self> {
        Rc::new(Self {
            guest_mac: Cell::new(cfg.guest_mac.unwrap_or([0xff; 6])),
            cfg,
            epoch: Instant::now(),
            flows: RefCell::default(),
            dirty: RefCell::default(),
            timers: RefCell::default(),
            outbox: RefCell::default(),
            outbox_bytes: Cell::new(0),
            waker: RefCell::default(),
            rings: ring::RingPool::default(),
            ids: Cell::new(0),
            last_eviction: Cell::new(None),
            stats,
        })
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn to_smol(&self, t: Instant) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(t.saturating_duration_since(self.epoch).as_micros() as i64)
    }

    fn smol_instant(&self, t: smoltcp::time::Instant) -> Instant {
        self.epoch + Duration::from_micros(t.total_micros().max(0) as u64)
    }

    fn next_id(&self) -> u64 {
        self.ids.set(self.ids.get() + 1);
        self.ids.get()
    }

    fn ring_class(&self) -> u8 {
        match self.flows.borrow().len() {
            0..=64 => 4,
            65..=256 => 2,
            _ => 1,
        }
    }

    fn mtu(&self) -> usize {
        self.cfg.mtu
    }

    pub fn max_udp_payload(&self) -> usize {
        wire::max_udp_payload(self.mtu())
    }

    fn wake(&self) {
        if let Some(w) = &*self.waker.borrow() {
            w.wake_by_ref();
        }
    }

    fn mark_dirty(&self, flow: &Rc<Flow>) {
        if !flow.dirty.replace(true) {
            let mut dirty = self.dirty.borrow_mut();
            dirty.push_back(flow.clone());
            if dirty.len() == 1 {
                self.wake();
            }
        }
    }

    pub fn send_packet(&self, mut frame: Vec<u8>) {
        let mut outbox = self.outbox.borrow_mut();
        if outbox.len() >= OUTBOX_HARD || self.outbox_bytes.get() + frame.len() > OUTBOX_BYTES {
            Stats::inc(&self.stats.dropped);
            return;
        }
        if frame[12..14] != ETHERTYPE_ARP.to_be_bytes() {
            wire::write_eth(&mut frame, self.cfg.gateway_mac, self.guest_mac.get(), ETHERTYPE_IPV4);
        }
        self.outbox_bytes.set(self.outbox_bytes.get() + frame.len());
        outbox.push_back(frame);
        if outbox.len() == 1 {
            self.wake();
        }
    }

    pub fn send_udp(&self, src: (Ipv4Addr, u16), dst_port: u16, payload: &[u8]) {
        if payload.len() > self.max_udp_payload() {
            Stats::inc(&self.stats.dropped);
            return;
        }
        self.send_packet(wire::udp(src, (self.cfg.guest_ip, dst_port), payload));
    }

    pub fn send_unreachable(&self, packet: &[u8], reason: Icmpv4DstUnreachable) {
        if let Some(f) = wire::unreachable(self.cfg.gateway_ip, packet, reason) {
            self.send_packet(f);
        }
    }

    fn reply_device<'a>(&'a self, packet: Option<&'a [u8]>) -> ReplyDevice<'a> {
        ReplyDevice { packet, shared: self }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu();
        caps.checksum = wire::checksums();
        caps
    }

    fn update_open(&self, flows: &HashMap<FlowKey, Slot>) {
        self.stats.tcp_open.store(flows.len() as u64, Relaxed);
    }

    fn forget(&self, flow: &Rc<Flow>) {
        let mut flows = self.flows.borrow_mut();
        if let Some(Slot::Active(f)) = flows.get(&flow.key)
            && Rc::ptr_eq(f, flow)
        {
            flows.remove(&flow.key);
            self.update_open(&flows);
        }
        drop(flows);
        self.unschedule(flow);
        flow.release(self);
    }

    fn schedule(&self, flow: &Rc<Flow>, at: Instant) {
        let mut inner = flow.inner.borrow_mut();
        if inner.scheduled.is_some_and(|t| t <= at) {
            return;
        }
        let mut timers = self.timers.borrow_mut();
        if let Some(old) = inner.scheduled.replace(at) {
            timers.remove(&(old, flow.id));
        }
        timers.insert((at, flow.id), flow.clone());
    }

    fn unschedule(&self, flow: &Rc<Flow>) {
        if let Some(old) = flow.inner.borrow_mut().scheduled.take() {
            self.timers.borrow_mut().remove(&(old, flow.id));
        }
    }

    pub fn evict_idle(&self) -> bool {
        let now = self.now();
        // The scan is linear, so do not let a SYN flood trigger it for every packet.
        if self.last_eviction.get().is_some_and(|t| now - t < Duration::from_millis(50)) {
            return false;
        }
        self.last_eviction.set(Some(now));
        let mut flows = self.flows.borrow_mut();
        let oldest = flows
            .values()
            .filter_map(|s| match s {
                Slot::Active(f) => Some((f.inner.borrow().last_activity, f)),
                Slot::Pending { .. } => None,
            })
            .min_by_key(|(t, _)| *t)
            .filter(|(t, _)| now - *t >= EVICT_IDLE)
            .map(|(_, f)| f.clone());
        let Some(flow) = oldest else { return false };
        tracing::debug!(key = ?flow.key, "evicting idle connection");
        flow.abort();
        flows.remove(&flow.key);
        self.update_open(&flows);
        drop(flows);
        self.mark_dirty(&flow);
        true
    }
}

pub(crate) struct Incoming {
    shared: Rc<Shared>,
    pub key: FlowKey,
    id: u64,
}

impl Incoming {
    fn take_syn(&self) -> Option<Box<[u8]>> {
        let mut flows = self.shared.flows.borrow_mut();
        if !matches!(flows.get(&self.key), Some(Slot::Pending { id, .. }) if *id == self.id) {
            return None;
        }
        let slot = flows.remove(&self.key);
        self.shared.update_open(&flows);
        match slot {
            Some(Slot::Pending { syn, .. }) => Some(syn),
            _ => None,
        }
    }

    pub fn accept(self) -> Option<GuestStream> {
        let syn = self.take_syn()?;
        let flow = match Flow::accept(&self.shared, self.key, &syn) {
            Ok(f) => Rc::new(f),
            Err(e) => {
                tracing::debug!("cannot accept a guest connection: {e}");
                self.reset(&syn);
                return None;
            }
        };
        let mut flows = self.shared.flows.borrow_mut();
        flows.insert(self.key, Slot::Active(flow.clone()));
        self.shared.update_open(&flows);
        drop(flows);
        self.shared.mark_dirty(&flow);
        Some(GuestStream::new(flow, self.shared.clone()))
    }

    fn reset(&self, syn: &[u8]) {
        let Ok(ip) = Ipv4Packet::new_checked(syn) else {
            return;
        };
        if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
            let src = (self.key.dst_ip, self.key.dst_port);
            self.shared.send_packet(wire::tcp_reset(src, (ip.src_addr(), self.key.src_port), &tcp));
        }
    }

    pub fn refuse(self) {
        if let Some(syn) = self.take_syn() {
            self.reset(&syn);
        }
    }

    pub fn unreachable(self) {
        if let Some(syn) = self.take_syn() {
            self.shared.send_unreachable(&syn, Icmpv4DstUnreachable::HostUnreachable);
        }
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.take_syn();
    }
}

struct ReplyDevice<'a> {
    packet: Option<&'a [u8]>,
    shared: &'a Shared,
}

struct PacketToken<'a>(&'a [u8]);

impl RxToken for PacketToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

struct OutboxToken<'a>(&'a Shared);

impl TxToken for OutboxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; ETH_HEADER + len];
        let r = f(&mut frame[ETH_HEADER..]);
        self.0.send_packet(frame);
        r
    }
}

impl Device for ReplyDevice<'_> {
    type RxToken<'a>
        = PacketToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = OutboxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(PacketToken<'_>, OutboxToken<'_>)> {
        self.packet.take().map(|p| (PacketToken(p), OutboxToken(self.shared)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<OutboxToken<'_>> {
        None
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.shared.capabilities()
    }
}

struct LinkDevice<'a, L> {
    link: &'a mut L,
    scratch: &'a mut [u8],
    shared: &'a Shared,
    blocked: bool,
}

struct LinkToken<'a, L> {
    link: &'a mut L,
    scratch: &'a mut [u8],
    shared: &'a Shared,
    blocked: &'a mut bool,
}

impl<L: Link> TxToken for LinkToken<'_, L> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let frame = &mut self.scratch[..ETH_HEADER + len];
        let r = f(&mut frame[ETH_HEADER..]);
        wire::write_eth(frame, self.shared.cfg.gateway_mac, self.shared.guest_mac.get(), ETHERTYPE_IPV4);
        if self.link.try_send(frame) {
            Stats::inc(&self.shared.stats.frames_to_guest);
        } else {
            *self.blocked = true;
            self.shared.send_packet(frame.to_vec());
        }
        r
    }
}

impl<L: Link> Device for LinkDevice<'_, L> {
    type RxToken<'a>
        = PacketToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = LinkToken<'a, L>
    where
        Self: 'a;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(PacketToken<'_>, Self::TxToken<'_>)> {
        None
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        if self.blocked {
            return None;
        }
        Some(LinkToken {
            link: self.link,
            scratch: self.scratch,
            shared: self.shared,
            blocked: &mut self.blocked,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.shared.capabilities()
    }
}

pub(crate) struct Driver<L> {
    link: L,
    shared: Rc<Shared>,
    handler: Rc<dyn Handler>,
    scratch: Box<[u8]>,
    sleep: Pin<Box<Sleep>>,
}

impl<L: Link> Driver<L> {
    pub fn new(link: L, shared: Rc<Shared>, handler: Rc<dyn Handler>) -> Self {
        let scratch = vec![0; ETH_HEADER + usize::from(u16::MAX)].into_boxed_slice();
        Self { link, shared, handler, scratch, sleep: Box::pin(tokio::time::sleep(Duration::ZERO)) }
    }

    pub async fn run(mut self) {
        poll_fn(|cx| self.poll(cx)).await
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut waker = self.shared.waker.borrow_mut();
        if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            *waker = Some(cx.waker().clone());
        }
        drop(waker);

        let mut now = Instant::now();
        self.expire_timers(now);
        let mut blocked = !self.transmit(now);
        if blocked && self.link.poll_send_ready(cx).is_ready() {
            now = Instant::now();
            blocked = !self.transmit(now);
            if blocked {
                cx.waker().wake_by_ref();
            }
        }

        let received = self.receive(cx, now);
        if received || (!blocked && self.shared.has_output()) {
            // Come back after the connection tasks had a chance to consume the data and to
            // produce answers, so that ACKs, window updates and data share segments.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        let next = self.shared.timers.borrow().first_key_value().map(|((t, _), _)| *t);
        if let Some(t) = next {
            if self.sleep.deadline() != t {
                self.sleep.as_mut().reset(t);
            }
            if self.sleep.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }

    fn expire_timers(&self, now: Instant) {
        loop {
            let mut timers = self.shared.timers.borrow_mut();
            let Some(entry) = timers.first_entry() else {
                return;
            };
            if entry.key().0 > now {
                return;
            }
            let flow = entry.remove();
            drop(timers);
            flow.inner.borrow_mut().scheduled = None;
            self.shared.mark_dirty(&flow);
        }
    }

    fn transmit(&mut self, now: Instant) -> bool {
        let shared = &*self.shared;
        let mut sent = false;
        while let Some(frame) = shared.pop_packet() {
            if !self.link.try_send(&frame) {
                shared.unpop_packet(frame);
                if sent {
                    self.link.flush();
                }
                return false;
            }
            Stats::inc(&shared.stats.frames_to_guest);
            sent = true;
        }

        let mut device =
            LinkDevice { link: &mut self.link, scratch: &mut self.scratch, shared, blocked: false };
        let turns = shared.dirty.borrow().len();
        for _ in 0..turns {
            let Some(flow) = shared.dirty.borrow_mut().pop_front() else {
                break;
            };
            flow.dirty.set(false);
            let mut more = true;
            for _ in 0..TX_BATCH {
                more = flow.egress(shared, &mut device, now);
                sent |= more;
                if !more || device.blocked {
                    break;
                }
            }
            if device.blocked || more {
                shared.mark_dirty(&flow);
                if device.blocked {
                    break;
                }
                continue;
            }
            match flow.next(shared, now) {
                Next::Dead => shared.forget(&flow),
                Next::At(t) => shared.schedule(&flow, t),
                Next::Idle => {}
            }
        }
        let blocked = device.blocked;
        if sent {
            self.link.flush();
        }
        !blocked
    }

    fn receive(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let Self { link, shared, handler, .. } = self;
        for n in 0..RX_BATCH {
            if shared.outbox.borrow().len() >= OUTBOX_SOFT {
                return n > 0;
            }
            if link.poll_recv(cx, &mut |frame| shared.on_frame(handler, frame, now)).is_pending() {
                return n > 0;
            }
        }
        true
    }
}

impl Shared {
    fn has_output(&self) -> bool {
        !self.dirty.borrow().is_empty() || !self.outbox.borrow().is_empty()
    }

    fn pop_packet(&self) -> Option<Vec<u8>> {
        let frame = self.outbox.borrow_mut().pop_front()?;
        self.outbox_bytes.set(self.outbox_bytes.get() - frame.len());
        Some(frame)
    }

    fn unpop_packet(&self, frame: Vec<u8>) {
        self.outbox_bytes.set(self.outbox_bytes.get() + frame.len());
        self.outbox.borrow_mut().push_front(frame);
    }

    fn drop_frame(&self) {
        Stats::inc(&self.stats.dropped);
    }

    fn on_frame(self: &Rc<Self>, handler: &Rc<dyn Handler>, frame: &[u8], now: Instant) {
        Stats::inc(&self.stats.frames_from_guest);
        if frame.len() < ETH_HEADER {
            return self.drop_frame();
        }
        let (eth, packet) = frame.split_at(ETH_HEADER);
        if eth[6] & 1 == 0 {
            self.guest_mac.set([eth[6], eth[7], eth[8], eth[9], eth[10], eth[11]]);
        }
        match u16::from_be_bytes([eth[12], eth[13]]) {
            ETHERTYPE_ARP => {
                if let Some(reply) = wire::arp_reply(packet, self.cfg.gateway_ip, self.cfg.gateway_mac) {
                    self.send_packet(reply);
                }
            }
            ETHERTYPE_IPV4 => self.on_ipv4(handler, packet, now),
            _ => {}
        }
    }

    fn on_ipv4(self: &Rc<Self>, handler: &Rc<dyn Handler>, packet: &[u8], now: Instant) {
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return self.drop_frame();
        };
        let dst = ip.dst_addr();
        if ip.version() != 4 || ip.src_addr() != self.cfg.guest_ip || ip.more_frags() || ip.frag_offset() != 0
        {
            return self.drop_frame();
        }
        if dst.is_multicast() || dst.is_broadcast() || dst.is_unspecified() || dst == self.cfg.guest_ip {
            return;
        }
        let packet = &packet[..usize::from(ip.total_len())];
        match ip.next_header() {
            IpProtocol::Tcp => self.on_tcp(handler, dst, packet, ip.payload(), now),
            IpProtocol::Udp => {
                let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                    return self.drop_frame();
                };
                if udp.src_port() == 0 || udp.dst_port() == 0 {
                    return self.drop_frame();
                }
                handler.udp(udp.src_port(), (dst, udp.dst_port()), udp.payload(), packet);
            }
            IpProtocol::Icmp if dst == self.cfg.gateway_ip => {
                if let Some(reply) = wire::echo_reply(dst, self.cfg.guest_ip, ip.payload()) {
                    self.send_packet(reply);
                }
            }
            IpProtocol::Icmp if ip.payload().first() != Some(&8) => {}
            _ => self.send_unreachable(packet, Icmpv4DstUnreachable::HostProhibited),
        }
    }

    fn on_tcp(
        self: &Rc<Self>,
        handler: &Rc<dyn Handler>,
        dst_ip: Ipv4Addr,
        packet: &[u8],
        segment: &[u8],
        now: Instant,
    ) {
        let Ok(tcp) = TcpPacket::new_checked(segment) else {
            return self.drop_frame();
        };
        let key = FlowKey { src_port: tcp.src_port(), dst_ip, dst_port: tcp.dst_port() };
        if key.src_port == 0 || key.dst_port == 0 {
            return self.drop_frame();
        }
        let is_syn = tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin();
        let mut flows = self.flows.borrow_mut();
        match flows.get(&key) {
            Some(Slot::Active(flow)) if !(is_syn && flow.is_finished()) => {
                let flow = flow.clone();
                drop(flows);
                flow.ingress(self, packet, now);
                self.mark_dirty(&flow);
                return;
            }
            Some(Slot::Active(_)) => {
                flows.remove(&key);
            }
            Some(Slot::Pending { .. }) => {
                if tcp.rst() {
                    flows.remove(&key);
                    self.update_open(&flows);
                }
                return;
            }
            None => {}
        }
        if !is_syn {
            drop(flows);
            if !tcp.rst() {
                let reset = wire::tcp_reset((dst_ip, key.dst_port), (self.cfg.guest_ip, key.src_port), &tcp);
                self.send_packet(reset);
            }
            return;
        }
        if packet.len() > MAX_SYN {
            return self.drop_frame();
        }
        if flows.len() >= self.cfg.max_tcp {
            drop(flows);
            if !self.evict_idle() {
                Stats::inc(&self.stats.tcp_shed);
                let reset = wire::tcp_reset((dst_ip, key.dst_port), (self.cfg.guest_ip, key.src_port), &tcp);
                self.send_packet(reset);
                return;
            }
            flows = self.flows.borrow_mut();
        }
        let id = self.next_id();
        flows.insert(key, Slot::Pending { id, syn: packet.into() });
        self.update_open(&flows);
        drop(flows);
        Stats::inc(&self.stats.tcp_total);
        handler.tcp(Incoming { shared: self.clone(), key, id });
    }
}
