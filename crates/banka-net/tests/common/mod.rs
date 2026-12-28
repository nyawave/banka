#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use banka_net::{GatewayConfig, Link, PolicyConfig, PolicyEvent, PolicyHandle, Stats};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{JoinHandle, spawn_local};
use tokio::time::{Instant, timeout};

pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);
pub const GUEST: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
pub const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const GUEST_MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];
const MTU: usize = 65520;
const RING: usize = 128;

#[derive(Default)]
struct Wire {
    to_gateway: VecDeque<Vec<u8>>,
    to_guest: VecDeque<Vec<u8>>,
    gateway_waker: Option<Waker>,
    guest_waker: Option<Waker>,
    stalled: bool,
}

fn wake(w: &mut Option<Waker>) {
    if let Some(w) = w.take() {
        w.wake();
    }
}

struct MemoryLink(Rc<RefCell<Wire>>);

impl Link for MemoryLink {
    fn poll_recv(&mut self, cx: &mut Context<'_>, f: &mut dyn FnMut(&[u8])) -> Poll<()> {
        let mut w = self.0.borrow_mut();
        match w.to_gateway.pop_front() {
            Some(frame) => {
                wake(&mut w.guest_waker);
                drop(w);
                f(&frame);
                Poll::Ready(())
            }
            None => {
                w.gateway_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn try_send(&mut self, frame: &[u8]) -> bool {
        let mut w = self.0.borrow_mut();
        if w.stalled || w.to_guest.len() >= RING {
            return false;
        }
        w.to_guest.push_back(frame.to_vec());
        true
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut w = self.0.borrow_mut();
        if !w.stalled && w.to_guest.len() < RING {
            return Poll::Ready(());
        }
        w.gateway_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn flush(&mut self) {
        wake(&mut self.0.borrow_mut().guest_waker);
    }
}

struct GuestDevice {
    wire: Rc<RefCell<Wire>>,
    other: Rc<RefCell<Vec<Vec<u8>>>>,
    raw: Rc<RefCell<Vec<Vec<u8>>>>,
    capture: Rc<Cell<bool>>,
}

struct Rx(Vec<u8>);
struct Tx(Rc<RefCell<Wire>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0[14..])
    }
}

impl TxToken for Tx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; 14 + len];
        frame[..14].copy_from_slice(&eth_header(0x0800));
        let r = f(&mut frame[14..]);
        let mut w = self.0.borrow_mut();
        w.to_gateway.push_back(frame);
        wake(&mut w.gateway_waker);
        r
    }
}

pub fn eth_header(ethertype: u16) -> [u8; 14] {
    let mut h = [0xff; 14];
    h[6..12].copy_from_slice(&GUEST_MAC);
    h[12..].copy_from_slice(&ethertype.to_be_bytes());
    h
}

impl Device for GuestDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx)> {
        loop {
            let mut w = self.wire.borrow_mut();
            let frame = w.to_guest.pop_front()?;
            wake(&mut w.gateway_waker);
            let ipv4 = frame[12..14] == [8, 0];
            if ipv4 && frame[23] == 6 && self.capture.get() {
                self.raw.borrow_mut().push(frame);
                continue;
            }
            if ipv4 && matches!(frame[23], 6 | 17) {
                return Some((Rx(frame), Tx(self.wire.clone())));
            }
            self.other.borrow_mut().push(frame);
        }
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx> {
        (self.wire.borrow().to_gateway.len() < RING).then(|| Tx(self.wire.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c.checksum = ChecksumCapabilities::ignored();
        c
    }
}

struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: GuestDevice,
    epoch: Instant,
    driver: Option<Waker>,
    next_port: u16,
}

impl Stack {
    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    fn kick(&mut self) {
        if let Some(w) = &self.driver {
            w.wake_by_ref();
        }
    }
}

#[derive(Clone)]
pub struct Guest {
    stack: Rc<RefCell<Stack>>,
    wire: Rc<RefCell<Wire>>,
    pub other: Rc<RefCell<Vec<Vec<u8>>>>,
    pub raw: Rc<RefCell<Vec<Vec<u8>>>>,
    capture: Rc<Cell<bool>>,
}

impl Guest {
    fn new(wire: Rc<RefCell<Wire>>) -> Self {
        let other = Rc::new(RefCell::new(Vec::new()));
        let (raw, capture) = (Rc::default(), Rc::new(Cell::new(false)));
        let mut device = GuestDevice {
            wire: wire.clone(),
            other: other.clone(),
            raw: Rc::clone(&raw),
            capture: capture.clone(),
        };
        let zero = smoltcp::time::Instant::ZERO;
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, zero);
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv4(GUEST), 30)).unwrap());
        iface.routes_mut().add_default_ipv4_route(GATEWAY).unwrap();
        let stack = Rc::new(RefCell::new(Stack {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            epoch: Instant::now(),
            driver: None,
            next_port: 20_000,
        }));
        let guest = Self { stack: stack.clone(), wire: wire.clone(), other, raw, capture };
        spawn_local(async move {
            let mut sleep = Box::pin(tokio::time::sleep(Duration::ZERO));
            poll_fn(move |cx| {
                let mut s = stack.borrow_mut();
                s.driver = Some(cx.waker().clone());
                wire.borrow_mut().guest_waker = Some(cx.waker().clone());
                s.poll();
                let now = s.now();
                let Stack { iface, sockets, .. } = &mut *s;
                if let Some(d) = iface.poll_delay(now, sockets) {
                    sleep.as_mut().reset(Instant::now() + Duration::from_micros(d.total_micros().max(500)));
                    if sleep.as_mut().poll(cx).is_ready() {
                        cx.waker().wake_by_ref();
                    }
                }
                Poll::<()>::Pending
            })
            .await
        });
        guest
    }

    pub fn port(&self) -> u16 {
        let mut s = self.stack.borrow_mut();
        s.next_port += 1;
        s.next_port
    }

    pub async fn connect(&self, ip: Ipv4Addr, port: u16) -> io::Result<GuestTcp> {
        self.connect_from(self.port(), ip, port, 256 * 1024).await
    }

    pub async fn connect_from(
        &self,
        local: u16,
        ip: Ipv4Addr,
        port: u16,
        buffer: usize,
    ) -> io::Result<GuestTcp> {
        let buffer = || tcp::SocketBuffer::new(vec![0; buffer]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_nagle_enabled(false);
        let handle = {
            let mut s = self.stack.borrow_mut();
            socket
                .connect(s.iface.context(), (IpAddress::Ipv4(ip), port), local)
                .map_err(io::Error::other)?;
            let h = s.sockets.add(socket);
            s.kick();
            h
        };
        let stream = GuestTcp { stack: self.stack.clone(), handle };
        poll_fn(|cx| {
            let mut s = stream.stack.borrow_mut();
            let socket = s.sockets.get_mut::<tcp::Socket>(handle);
            match socket.state() {
                tcp::State::Closed => Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
                tcp::State::SynSent => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                _ => Poll::Ready(Ok(())),
            }
        })
        .await?;
        Ok(stream)
    }

    pub fn udp(&self) -> GuestUdp {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 256 * 1024]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        let port = self.port();
        socket.bind(port).unwrap();
        let handle = self.stack.borrow_mut().sockets.add(socket);
        GuestUdp { stack: self.stack.clone(), handle, port }
    }

    pub fn send_raw(&self, frame: Vec<u8>) {
        let mut w = self.wire.borrow_mut();
        w.to_gateway.push_back(frame);
        wake(&mut w.gateway_waker);
    }

    pub fn capture_raw(&self, on: bool) {
        self.capture.set(on);
    }

    pub fn stall(&self, stalled: bool) {
        let mut w = self.wire.borrow_mut();
        w.stalled = stalled;
        wake(&mut w.gateway_waker);
    }

    pub async fn other_frame(&self) -> Vec<u8> {
        for _ in 0..200 {
            if let Some(f) = self.other.borrow_mut().pop() {
                return f;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no frame");
    }

    pub async fn dig(&self, name: &str, qtype: u16) -> (u8, Vec<Ipv4Addr>) {
        self.dig_at(GATEWAY, name, qtype).await
    }

    pub async fn dig_at(&self, server: Ipv4Addr, name: &str, qtype: u16) -> (u8, Vec<Ipv4Addr>) {
        let s = self.udp();
        s.send_to(&dns_query(name, qtype), server, 53);
        let (r, from) = timeout(Duration::from_secs(10), s.recv()).await.expect("DNS response");
        assert_eq!(from, (server, 53).into());
        dns_result(&r)
    }

    pub async fn resolve(&self, name: &str) -> Ipv4Addr {
        let (rcode, addrs) = self.dig(name, 1).await;
        assert_eq!(rcode, 0, "{name}");
        addrs[0]
    }
}

pub fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend(l.as_bytes());
    }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend([0, 1]);
    q
}

pub fn dns_result(r: &[u8]) -> (u8, Vec<Ipv4Addr>) {
    assert_eq!(r[..2], [0x12, 0x34]);
    let answers = usize::from(r[7]);
    let start = r.len() - answers * 16;
    let addrs = r[start..].chunks(16).map(|c| Ipv4Addr::new(c[12], c[13], c[14], c[15])).collect();
    (r[3] & 0xf, addrs)
}

pub struct GuestUdp {
    stack: Rc<RefCell<Stack>>,
    handle: SocketHandle,
    pub port: u16,
}

impl GuestUdp {
    pub fn send_to(&self, data: &[u8], ip: Ipv4Addr, port: u16) {
        let mut s = self.stack.borrow_mut();
        let dst = IpEndpoint::new(IpAddress::Ipv4(ip), port);
        s.sockets.get_mut::<udp::Socket>(self.handle).send_slice(data, dst).unwrap();
        s.kick();
    }

    pub async fn recv(&self) -> (Vec<u8>, SocketAddr) {
        poll_fn(|cx| {
            let mut s = self.stack.borrow_mut();
            let socket = s.sockets.get_mut::<udp::Socket>(self.handle);
            match socket.recv() {
                Ok((data, meta)) => Poll::Ready((data.to_vec(), meta.endpoint.into())),
                Err(_) => {
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

impl Drop for GuestUdp {
    fn drop(&mut self) {
        self.stack.borrow_mut().sockets.remove(self.handle);
    }
}

pub struct GuestTcp {
    stack: Rc<RefCell<Stack>>,
    handle: SocketHandle,
}

impl GuestTcp {
    fn with<R>(&self, f: impl FnOnce(&mut tcp::Socket) -> R) -> R {
        let mut s = self.stack.borrow_mut();
        let r = f(s.sockets.get_mut(self.handle));
        s.kick();
        r
    }

    pub fn abort(&self) {
        self.with(|s| s.abort());
    }

    pub fn received(&self) -> usize {
        self.with(|s| s.recv_queue())
    }
}

impl AsyncRead for GuestTcp {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.with(|s| {
            let r = s.recv(|data| {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                (n, n)
            });
            match r {
                Ok(0) => {
                    s.register_recv_waker(cx.waker());
                    Poll::Pending
                }
                Ok(_) | Err(tcp::RecvError::Finished) => Poll::Ready(Ok(())),
                Err(_) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            }
        })
    }
}

impl AsyncWrite for GuestTcp {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.with(|s| match s.send_slice(data) {
            Ok(0) => {
                s.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(n) => Poll::Ready(Ok(n)),
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|s| s.close());
        Poll::Ready(Ok(()))
    }
}

impl Drop for GuestTcp {
    fn drop(&mut self) {
        let mut s = self.stack.borrow_mut();
        s.sockets.get_mut::<tcp::Socket>(self.handle).abort();
        s.poll();
        s.sockets.remove(self.handle);
    }
}

pub type Zone = Rc<RefCell<HashMap<String, Vec<IpAddr>>>>;

pub struct World {
    pub guest: Guest,
    pub policy: PolicyHandle,
    pub stats: Arc<Stats>,
    pub events: Rc<RefCell<Vec<PolicyEvent>>>,
    pub zone: Zone,
    pub dns_hits: Rc<Cell<usize>>,
    _gateway: JoinHandle<()>,
}

impl World {
    pub async fn new(preset: &str, allow: &[&str], edit: impl FnOnce(&mut GatewayConfig)) -> Self {
        let wire = Rc::new(RefCell::new(Wire::default()));
        let zone = Zone::default();
        let dns_hits = Rc::new(Cell::new(0));
        let dns = spawn_dns(zone.clone(), dns_hits.clone()).await;
        let events = Rc::new(RefCell::new(Vec::new()));
        let sink = events.clone();
        let mut cfg = GatewayConfig {
            policy: PolicyHandle::new(policy(preset, allow, &[])),
            events: Some(Rc::new(move |e: &PolicyEvent| sink.borrow_mut().push(e.clone()))),
            ..Default::default()
        };
        cfg.dns.servers = Some(vec![dns]);
        cfg.dns.hosts_file = false;
        edit(&mut cfg);
        let (policy, stats) = (cfg.policy.clone(), cfg.stats.clone());
        let link = MemoryLink(wire.clone());
        let gateway = spawn_local(async move {
            banka_net::run(link, cfg, std::future::pending()).await.unwrap();
        });
        Self { guest: Guest::new(wire), policy, stats, events, zone, dns_hits, _gateway: gateway }
    }

    pub fn name(&self, name: &str, addrs: &[&str]) {
        self.zone.borrow_mut().insert(name.into(), addrs.iter().map(|a| a.parse().unwrap()).collect());
    }

    pub fn denied(&self, host: &str) -> bool {
        self.events.borrow().iter().any(|e| !e.allow && e.host == host)
    }
}

pub fn policy(preset: &str, allow: &[&str], deny: &[&str]) -> PolicyConfig {
    let rules = |l: &[&str]| l.iter().map(|r| r.parse().unwrap()).collect();
    PolicyConfig { preset: preset.parse().unwrap(), allow: rules(allow), deny: rules(deny) }
}

async fn spawn_dns(zone: Zone, hits: Rc<Cell<usize>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    spawn_local(async move {
        let mut buf = [0; 1500];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            hits.set(hits.get() + 1);
            let q = &buf[..n];
            let (mut at, mut name) = (12, String::new());
            while q[at] != 0 {
                let l = usize::from(q[at]);
                name.push_str(std::str::from_utf8(&q[at + 1..at + 1 + l]).unwrap());
                name.push('.');
                at += 1 + l;
            }
            name.pop();
            let qtype = q[at + 2];
            let addrs = zone.borrow().get(&name).cloned();
            let hits: Vec<&IpAddr> = addrs
                .iter()
                .flatten()
                .filter(|a| a.is_ipv4() == (qtype == 1) && matches!(qtype, 1 | 28))
                .collect();
            let mut r = q[..at + 5].to_vec();
            r[2] = 0x81;
            r[3] = if addrs.is_some() { 0x80 } else { 0x83 };
            r[6..12].copy_from_slice(&[0, hits.len() as u8, 0, 0, 0, 0]);
            for a in hits {
                r.extend([0xc0, 12, 0, qtype, 0, 1, 0, 0, 1, 0]);
                match a {
                    IpAddr::V4(a) => r.extend([&[0, 4][..], &a.octets()].concat()),
                    IpAddr::V6(a) => r.extend([&[0, 16][..], &a.octets()].concat()),
                }
            }
            socket.send_to(&r, from).await.unwrap();
        }
    });
    addr
}

pub async fn serve<F: Future<Output = ()> + 'static>(f: impl Fn(TcpStream) -> F + 'static) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    spawn_local(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            s.set_nodelay(true).unwrap();
            spawn_local(f(s));
        }
    });
    port
}

pub async fn echo_server() -> u16 {
    serve(|mut s| async move {
        let (mut r, mut w) = s.split();
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    })
    .await
}

pub fn run(test: impl Future<Output = ()>) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async { timeout(Duration::from_secs(50), test).await.expect("test timed out") });
}

pub struct Pattern(u64);

impl Pattern {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u8
    }

    pub async fn write(mut self, s: &mut (impl AsyncWrite + Unpin), len: usize) -> io::Result<()> {
        let mut left = len;
        while left > 0 {
            let chunk: Vec<u8> = (0..left.min(100_000)).map(|_| self.next()).collect();
            s.write_all(&chunk).await?;
            left -= chunk.len();
        }
        Ok(())
    }

    pub async fn verify(mut self, s: &mut (impl AsyncRead + Unpin), len: usize) -> io::Result<()> {
        let mut buf = vec![0; 100_000];
        let mut left = len;
        while left > 0 {
            let want = left.min(buf.len());
            let n = s.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            assert!(
                buf[..n].iter().all(|b| *b == self.next()),
                "corrupted data, {left} bytes before the end"
            );
            left -= n;
        }
        Ok(())
    }
}
