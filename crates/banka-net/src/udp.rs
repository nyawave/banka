use std::cell::{Cell, OnceCell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::time::Duration;

use lru::LruCache;
use smoltcp::wire::Icmpv4DstUnreachable;
use socket2::SockRef;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::dns::both;
use crate::events::Protocol;
use crate::gateway::{Gateway, Verdict};
use crate::stats::Stats;
use crate::sys::{self, is_resource_error};

const MAX_QUEUED_BYTES: usize = 1 << 20;
const MAX_QUEUED_PER_FLOW: usize = 16;
const QUOTE: usize = 28;
const UNANSWERED_IDLE: Duration = Duration::from_secs(30);

type Key = (u16, Ipv4Addr, u16);

struct Flow {
    socket: OnceCell<UdpSocket>,
    queue: RefCell<VecDeque<Vec<u8>>>,
    last: Cell<Instant>,
    quote: [u8; QUOTE],
}

struct Entry {
    flow: Rc<Flow>,
    id: u64,
    task: AbortHandle,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn is_refusal(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset)
}

pub(crate) struct Nat {
    flows: RefCell<LruCache<Key, Entry>>,
    queued: Cell<usize>,
    next_id: Cell<u64>,
    scratch: RefCell<Box<[u8]>>,
}

impl Nat {
    pub fn new() -> Self {
        Self {
            flows: RefCell::new(LruCache::unbounded()),
            queued: Cell::new(0),
            next_id: Cell::new(0),
            scratch: RefCell::new(vec![0; 65536].into_boxed_slice()),
        }
    }

    fn update_open(gw: &Gateway, n: usize) {
        gw.cfg.stats.udp_open.store(n as u64, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn outbound(gw: &Rc<Gateway>, src_port: u16, dst: (Ipv4Addr, u16), payload: &[u8], packet: &[u8]) {
        let nat = &gw.nat;
        let key = (src_port, dst.0, dst.1);
        if let Some(e) = nat.flows.borrow_mut().get(&key) {
            nat.forward(gw, &e.flow, payload);
            return;
        }
        // QUIC cannot be attributed to a host reliably. Clients fall back to TCP at once when
        // the port is unreachable.
        let refused = || gw.shared.send_unreachable(packet, Icmpv4DstUnreachable::PortUnreachable);
        if dst.1 == 443 {
            return refused();
        }
        let verdict = gw.check(dst.0, dst.1, Protocol::Udp);
        if matches!(verdict, Verdict::Deny) {
            return refused();
        }
        // Options would move the ports out of the quoted part.
        let Some(quote) = packet.first_chunk::<QUOTE>().filter(|p| p[0] == 0x45) else {
            Stats::inc(&gw.cfg.stats.dropped);
            return;
        };
        let mut flows = nat.flows.borrow_mut();
        while flows.len() >= gw.cfg.limits.udp_flows.max(1) {
            if let Some((_, old)) = flows.pop_lru() {
                old.flow.discard(nat);
            }
        }
        let flow = Rc::new(Flow {
            socket: OnceCell::new(),
            queue: RefCell::default(),
            last: Cell::new(Instant::now()),
            quote: *quote,
        });
        nat.forward(gw, &flow, payload);
        let id = nat.next_id.get();
        nat.next_id.set(id + 1);
        let task = tokio::task::spawn_local({
            let (gw, flow) = (gw.clone(), flow.clone());
            async move {
                if let Err(e) = flow.run(&gw, key, verdict).await {
                    tracing::debug!(?dst, "UDP mapping: {e}");
                    if is_resource_error(&e) {
                        gw.shed(&e);
                    }
                    flow.port_unreachable(&gw);
                }
                flow.discard(&gw.nat);
                let mut flows = gw.nat.flows.borrow_mut();
                if flows.peek(&key).is_some_and(|e| e.id == id) {
                    flows.pop(&key);
                }
                Self::update_open(&gw, flows.len());
            }
        });
        flows.put(key, Entry { flow, id, task: task.abort_handle() });
        Stats::inc(&gw.cfg.stats.udp_total);
        Self::update_open(gw, flows.len());
    }

    fn forward(&self, gw: &Gateway, flow: &Flow, payload: &[u8]) {
        flow.last.set(Instant::now());
        let sent = match flow.socket.get() {
            Some(s) => match s.try_send(payload) {
                // Reports a previous datagram, this one was not sent.
                Err(e) if is_refusal(&e) => {
                    flow.port_unreachable(gw);
                    s.try_send(payload).is_ok()
                }
                r => r.is_ok(),
            },
            None => {
                let mut queue = flow.queue.borrow_mut();
                let fits = queue.len() < MAX_QUEUED_PER_FLOW
                    && self.queued.get() + payload.len() <= MAX_QUEUED_BYTES;
                if fits {
                    self.queued.set(self.queued.get() + payload.len());
                    queue.push_back(payload.to_vec());
                }
                fits
            }
        };
        if !sent {
            Stats::inc(&gw.cfg.stats.dropped);
        }
    }
}

impl Flow {
    fn discard(&self, nat: &Nat) {
        let bytes: usize = self.queue.borrow_mut().drain(..).map(|d| d.len()).sum();
        nat.queued.set(nat.queued.get() - bytes);
    }

    fn port_unreachable(&self, gw: &Gateway) {
        let mut packet = self.quote;
        packet[2..4].copy_from_slice(&(QUOTE as u16).to_be_bytes());
        gw.shared.send_unreachable(&packet, Icmpv4DstUnreachable::PortUnreachable);
    }

    async fn run(&self, gw: &Rc<Gateway>, key: Key, verdict: Verdict) -> io::Result<()> {
        let (guest_port, dst_ip, port) = key;
        let ip = match verdict {
            Verdict::Deny => return Ok(()),
            Verdict::Host => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Verdict::Allow(target) => match (target.addrs.first(), &target.name) {
                (Some(ip), _) => *ip,
                (None, Some(name)) => {
                    let policy = gw.cfg.policy.load();
                    let addrs = both(&gw.dialer.resolver, name).await.map_err(io::Error::other)?;
                    let usable = addrs.into_iter().find(|ip| policy.check_resolved(*ip, port).allow);
                    usable.ok_or(io::ErrorKind::HostUnreachable)?
                }
                (None, None) => return Err(io::ErrorKind::HostUnreachable.into()),
            },
        };
        let socket = sys::connect_udp((ip, port).into()).await?;
        let next = || self.queue.borrow_mut().pop_front();
        while let Some(d) = next() {
            gw.nat.queued.set(gw.nat.queued.get() - d.len());
            socket.send(&d).await?;
        }
        let socket = self.socket.get_or_init(|| socket);
        let mut answered = false;
        loop {
            let idle =
                if answered { gw.cfg.limits.udp_idle } else { UNANSWERED_IDLE.min(gw.cfg.limits.udp_idle) };
            let ready = tokio::select! {
                r = socket.ready(Interest::READABLE | Interest::ERROR) => r?,
                () = tokio::time::sleep_until(self.last.get() + idle) => {
                    if self.last.get().elapsed() >= idle {
                        return Ok(());
                    }
                    continue;
                }
            };
            if ready.is_error() {
                let mut pending = None;
                let _ = socket.try_io(Interest::ERROR, || {
                    pending = SockRef::from(socket).take_error()?;
                    Err::<(), _>(io::ErrorKind::WouldBlock.into())
                });
                match pending {
                    Some(e) if is_refusal(&e) => self.port_unreachable(gw),
                    Some(e) => return Err(e),
                    None => {}
                }
            }
            let mut buf = gw.nat.scratch.borrow_mut();
            match socket.try_recv(&mut buf) {
                Ok(n) => {
                    answered = true;
                    self.last.set(Instant::now());
                    gw.shared.send_udp((dst_ip, port), guest_port, &buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if is_refusal(&e) => self.port_unreachable(gw),
                Err(e) => return Err(e),
            }
        }
    }
}
