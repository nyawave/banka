use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::time::Duration;

use http::StatusCode;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::spawn_local;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

use crate::config::GatewayConfig;
use crate::dial::{DialError, Dialer, Target};
use crate::dns::{Resolver, server};
use crate::events::{Events, Protocol};
use crate::http::{HttpClient, Interceptor, Mode, Session, raw_response, serve};
use crate::names::{NameTable, Origin};
use crate::policy::{Decision, Reason};
use crate::proxy::HostRef;
use crate::relay::relay;
use crate::sniff::{MAX_SNIFF, Sniffed, sniff};
use crate::stack::{GuestStream, Handler, Incoming, Shared, StackConfig};
use crate::stats::Stats;
use crate::throttle::Throttle;
use crate::udp::Nat;

const DNS_PORT: u16 = 53;
const FIRST_BYTE: Duration = Duration::from_secs(120);
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const SERVER_FIRST: Duration = Duration::from_millis(1000);
const TLS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

const ACCESS_DENIED: u8 = 49;
const DECODE_ERROR: u8 = 50;

#[derive(Debug)]
pub(crate) enum Verdict {
    Deny,
    Host,
    Allow(Target),
}

pub(crate) struct Gateway {
    pub cfg: GatewayConfig,
    pub shared: Rc<Shared>,
    pub names: RefCell<NameTable>,
    pub dialer: Rc<Dialer>,
    pub events: Rc<Events>,
    pub nat: Nat,
    pub client: HttpClient,
    dns_running: Cell<usize>,
    last_shed: Cell<Option<Instant>>,
    warnings: Rc<Throttle>,
}

pub(crate) struct Dispatcher(pub Rc<Gateway>);

impl Handler for Dispatcher {
    fn tcp(&self, conn: Incoming) {
        spawn_local(self.0.clone().tcp(conn));
    }

    fn udp(&self, src_port: u16, dst: (Ipv4Addr, u16), payload: &[u8], packet: &[u8]) {
        let gw = &self.0;
        if gw.is_dns(dst) {
            gw.dns_datagram(src_port, dst, payload);
        } else {
            Nat::outbound(gw, src_port, dst, payload, packet);
        }
    }
}

impl Gateway {
    pub fn new(cfg: GatewayConfig) -> Rc<Self> {
        let shared = Shared::new(
            StackConfig {
                guest_ip: cfg.guest_ip,
                gateway_ip: cfg.gateway_ip,
                gateway_mac: cfg.gateway_mac,
                guest_mac: cfg.guest_mac,
                mtu: cfg.mtu.into(),
                max_tcp: cfg.limits.tcp_connections.max(1),
            },
            cfg.stats.clone(),
        );
        let dialer = Rc::new(Dialer { proxy: cfg.proxy.clone(), resolver: Resolver::new(cfg.dns.clone()) });
        if cfg.interceptor.is_some() && cfg.ca.is_none() {
            tracing::warn!("no CA configured, TLS interception is off");
        }
        Rc::new(Self {
            shared,
            names: RefCell::new(NameTable::new()),
            events: Rc::new(Events::new(cfg.events.clone(), cfg.stats.clone())),
            nat: Nat::new(),
            client: HttpClient::with_dialer(dialer.clone(), cfg.extra_roots.clone()),
            dialer,
            dns_running: Cell::new(0),
            last_shed: Cell::new(None),
            warnings: Rc::default(),
            cfg,
        })
    }

    fn is_dns(&self, dst: (Ipv4Addr, u16)) -> bool {
        dst.1 == DNS_PORT
            && (dst.0 == self.cfg.gateway_ip || {
                let d = self.cfg.policy.load().check_addr(dst.0.into(), DNS_PORT);
                !(d.allow && d.explicit())
            })
    }

    fn dns_datagram(self: &Rc<Self>, src_port: u16, dst: (Ipv4Addr, u16), payload: &[u8]) {
        if self.dns_running.get() >= self.cfg.limits.dns_queries.max(1) {
            Stats::inc(&self.cfg.stats.dropped);
            return;
        }
        self.dns_running.set(self.dns_running.get() + 1);
        let (gw, msg) = (self.clone(), payload.to_vec());
        spawn_local(async move {
            if let Some(r) = server::answer_udp(&gw, &msg, gw.shared.max_udp_payload()).await {
                gw.shared.send_udp(dst, src_port, &r);
            }
            gw.dns_running.set(gw.dns_running.get() - 1);
        });
    }

    fn record(&self, d: &Decision, proto: Protocol, host: &str, port: u16, addr: Option<Ipv4Addr>) {
        self.events.record(d, proto, host, port, addr.map(IpAddr::V4));
    }

    pub fn check(&self, ip: Ipv4Addr, port: u16, proto: Protocol) -> Verdict {
        let policy = self.cfg.policy.load();
        if ip == self.cfg.gateway_ip {
            let d = policy.check_host(port);
            self.record(&d, proto, &self.cfg.host_name, port, None);
            return if d.allow { Verdict::Host } else { Verdict::Deny };
        }
        let origin = self.names.borrow_mut().origin(ip);
        let mut denied = None;
        for name in origin.names() {
            let mut d = policy.check_name(name, port);
            if !d.allow {
                denied.get_or_insert((name, d));
                continue;
            }
            let mut addrs = Vec::new();
            if !matches!(origin, Origin::Synthetic(_)) {
                let resolved = policy.check_resolved(ip.into(), port);
                if !resolved.allow {
                    d = resolved;
                }
                addrs.push(ip.into());
            }
            self.record(&d, proto, name, port, Some(ip));
            return match d.allow {
                true => Verdict::Allow(Target { name: Some(name.clone()), addrs, port }),
                false => Verdict::Deny,
            };
        }
        let by_addr = match origin {
            Origin::Stale => {
                Decision::deny(Reason::Unsupported("unknown stand-in address, resolve the name again"))
            }
            _ => policy.check_addr(ip.into(), port),
        };
        if let Some((name, d)) = denied
            && !(by_addr.allow && by_addr.explicit() && !d.explicit())
        {
            self.record(&d, proto, name, port, Some(ip));
            return Verdict::Deny;
        }
        self.record(&by_addr, proto, &ip.to_string(), port, Some(ip));
        match by_addr.allow {
            true => Verdict::Allow(Target { name: None, addrs: vec![ip.into()], port }),
            false => Verdict::Deny,
        }
    }

    /// Checks a destination whose name the client has sent. That name is not trusted: unless
    /// the address itself is allowed, the connection goes to an address the host has resolved.
    fn check_named(&self, name: &Rc<str>, ip: Ipv4Addr, port: u16) -> Result<Target, Decision> {
        let policy = self.cfg.policy.load();
        let origin = self.names.borrow_mut().origin(ip);
        let target = |addrs| Target { name: Some(name.clone()), addrs, port };
        let by_name = policy.check_name(name, port);
        let by_addr = policy.check_addr(ip.into(), port);
        let stand_in = matches!(origin, Origin::Synthetic(_) | Origin::Stale);
        let result = if by_name.allow {
            if origin.is(name) {
                let d = policy.check_resolved(ip.into(), port);
                if d.allow { Ok(target(vec![ip.into()])) } else { Err(d) }
            } else if by_addr.allow && !stand_in {
                Ok(target(vec![ip.into()]))
            } else {
                Ok(target(Vec::new()))
            }
        } else if by_addr.allow && by_addr.explicit() && !by_name.explicit() && !stand_in {
            Ok(Target { name: None, addrs: vec![ip.into()], port })
        } else {
            Err(by_name.clone())
        };
        self.record(result.as_ref().err().unwrap_or(&by_name), Protocol::Tcp, name, port, Some(ip));
        result
    }

    fn interceptor_for(&self, host: &str, port: u16) -> Option<&Rc<dyn Interceptor>> {
        self.cfg.ca.as_ref()?;
        self.cfg.interceptor.as_ref().filter(|i| i.intercepts(host, port))
    }

    async fn tcp(self: Rc<Self>, conn: Incoming) {
        let (ip, port) = (conn.key.dst_ip, conn.key.dst_port);
        if self.is_dns((ip, port)) {
            if let Some(s) = conn.accept() {
                server::serve_tcp(self, s).await;
            }
            return;
        }
        if ip != self.cfg.gateway_ip {
            let origin = self.names.borrow_mut().origin(ip);
            let intercepted = origin.names().iter().any(|n| self.interceptor_for(n, port).is_some());
            if intercepted || self.cfg.sniff_ports.contains(&port) {
                if let Some(s) = conn.accept() {
                    self.sniffed(s, intercepted).await;
                }
                return;
            }
        }
        let dialled = match self.check(ip, port, Protocol::Tcp) {
            Verdict::Deny => return conn.refuse(),
            Verdict::Host => self.dialer.connect_local(port).await,
            Verdict::Allow(target) => self.dial(&target).await,
        };
        match dialled {
            Ok(upstream) => {
                if let Some(s) = conn.accept() {
                    relay(s, upstream, self.cfg.limits.tcp_idle).await;
                }
            }
            Err(e) => {
                self.dial_failed(&e, &format!("{ip}:{port}"));
                match e {
                    DialError::Unreachable(_) | DialError::Timeout | DialError::Resolve(_) => {
                        conn.unreachable()
                    }
                    _ => conn.refuse(),
                }
            }
        }
    }

    async fn dial(&self, target: &Target) -> Result<TcpStream, DialError> {
        let policy = self.cfg.policy.load();
        let result = self.dialer.connect(target, &|ip| policy.check_resolved(ip, target.port)).await;
        if let (Err(DialError::Denied(d)), Some(name)) = (&result, &target.name) {
            self.record(d, Protocol::Tcp, name, target.port, None);
        }
        result
    }

    fn dial_failed(&self, e: &DialError, dst: &str) {
        match e {
            DialError::Resources(e) => self.shed(e),
            DialError::Proxy(e) if self.warnings.permit() => tracing::warn!("{dst}: {e}"),
            e => tracing::debug!("{dst}: {e}"),
        }
    }

    pub fn shed(&self, e: &io::Error) {
        Stats::inc(&self.cfg.stats.tcp_shed);
        let evicted = self.shared.evict_idle();
        if self.last_shed.get().is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
            self.last_shed.set(Some(Instant::now()));
            tracing::warn!(evicted, "refusing guest connections: {e}");
        }
    }

    /// Whether to let the server speak first on a port that usually is TLS or HTTP. Not if a
    /// name sent later on could have changed the decision.
    fn may_stay_silent(&self, ip: Ipv4Addr, port: u16) -> bool {
        let policy = self.cfg.policy.load();
        !policy.denies_names() && policy.check_addr(ip.into(), port).allow
    }

    async fn sniffed(self: Rc<Self>, mut s: GuestStream, intercepted: bool) {
        let (ip, port) = s.dst();
        let silent_ok = !intercepted && self.may_stay_silent(ip, port);
        let Some(hint) = read_hint(&mut s, silent_ok).await else {
            return;
        };
        let tls = matches!(hint, Hint::Is(Sniffed::Tls(_)));
        let http = matches!(hint, Hint::Is(Sniffed::Http(_)));
        let target = match hint {
            Hint::Is(Sniffed::Tls(Some(name)) | Sniffed::Http(Some(name))) => {
                let name: Rc<str> = name.into();
                match self.check_named(&name, ip, port) {
                    Ok(target) => Ok((target, Some(name))),
                    Err(d) => Err(format!("{name}:{port} ({})", d.reason)),
                }
            }
            Hint::Malformed { tls: true } => return reply(s, &alert(DECODE_ERROR)).await,
            Hint::Malformed { tls: false } => {
                return reply(s, &raw_response(StatusCode::BAD_REQUEST, "banka: malformed request")).await;
            }
            Hint::Is(_) | Hint::Silent => match self.check(ip, port, Protocol::Tcp) {
                Verdict::Allow(target) => Ok((target, None)),
                Verdict::Deny | Verdict::Host => Err(format!("{ip}:{port}")),
            },
        };
        let (target, name) = match target {
            Ok(t) => t,
            Err(_) if tls => return reply(s, &alert(ACCESS_DENIED)).await,
            Err(what) if http => {
                let text = format!("Blocked by the banka network policy: {what}.");
                return reply(s, &raw_response(StatusCode::FORBIDDEN, &text)).await;
            }
            Err(_) => return,
        };
        if tls
            && let Some(name) = &name
            && let Some(interceptor) = self.interceptor_for(name, port)
        {
            let interceptor = interceptor.clone();
            return self.intercept(s, name.clone(), interceptor).await;
        }
        if http {
            let host = match &target.name {
                Some(n) => HostRef::Name(n),
                None => HostRef::Ip(ip.into()),
            };
            if let Some(proxy) = self.cfg.proxy.plain_http(host, port) {
                return serve(self.session(Mode::PlainProxy(proxy.clone()), port), s).await;
            }
        }
        match self.dial(&target).await {
            Ok(upstream) => relay(s, upstream, self.cfg.limits.tcp_idle).await,
            Err(e) => {
                let dst = format!("{}:{port}", name.as_deref().map_or_else(|| ip.to_string(), str::to_owned));
                self.dial_failed(&e, &dst);
                if http {
                    let status = match e {
                        DialError::Denied(_) => StatusCode::FORBIDDEN,
                        DialError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                        _ => StatusCode::BAD_GATEWAY,
                    };
                    reply(s, &raw_response(status, &format!("banka: {dst}: {e}"))).await;
                } else if tls && matches!(e, DialError::Denied(_)) {
                    reply(s, &alert(ACCESS_DENIED)).await;
                }
            }
        }
    }

    fn session(&self, mode: Mode, port: u16) -> Session {
        Session {
            mode,
            port,
            client: self.client.clone(),
            policy: self.cfg.policy.clone(),
            events: self.events.clone(),
            stats: self.cfg.stats.clone(),
            warnings: self.warnings.clone(),
        }
    }

    async fn intercept(&self, s: GuestStream, host: Rc<str>, interceptor: Rc<dyn Interceptor>) {
        let (ip, port) = s.dst();
        let Some(ca) = &self.cfg.ca else { return };
        let config = match ca.server_config(&host) {
            Ok(c) => c,
            Err(e) => {
                if self.warnings.permit() {
                    tracing::error!(host = &*host, "cannot create a certificate: {e}");
                }
                return;
            }
        };
        let tls = match timeout(TLS_ACCEPT_TIMEOUT, TlsAcceptor::from(config).accept(s)).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => {
                if self.warnings.permit() {
                    tracing::info!(host = &*host, "TLS handshake with the guest failed: {e}");
                }
                return;
            }
            Err(_) => return,
        };
        // Secrets go nowhere but to addresses the host has resolved.
        let known = self.names.borrow_mut().origin(ip).is(&host);
        let addrs = if known { vec![IpAddr::V4(ip)] } else { Vec::new() };
        serve(self.session(Mode::Intercept { host, addrs, interceptor }, port), tls).await;
    }

    pub fn housekeeping(&self) {
        self.events.flush();
        self.client.close_expired();
    }
}

enum Hint {
    Is(Sniffed),
    Malformed { tls: bool },
    Silent,
}

async fn read_hint(s: &mut GuestStream, silent_ok: bool) -> Option<Hint> {
    let mut deadline = Instant::now() + if silent_ok { SERVER_FIRST } else { FIRST_BYTE };
    let mut known = 0;
    let mut tls = false;
    loop {
        let more = poll_fn(|cx| s.poll_peek(cx, known, |b| (b.len(), b.first() == Some(&22), sniff(b))));
        match timeout_at(deadline, more).await {
            Err(_) if known == 0 && silent_ok => return Some(Hint::Silent),
            Err(_) | Ok(Err(_)) => return None,
            Ok(Ok(None)) if known == 0 => {
                s.finish();
                return None;
            }
            Ok(Ok(None)) => return Some(Hint::Malformed { tls }),
            Ok(Ok(Some((_, tls, Sniffed::Malformed(why))))) => {
                tracing::debug!(dst = ?s.dst(), "{why}");
                return Some(Hint::Malformed { tls });
            }
            Ok(Ok(Some((len, first_tls, Sniffed::Partial)))) => {
                if len > MAX_SNIFF {
                    return Some(Hint::Malformed { tls: first_tls });
                }
                if known == 0 {
                    deadline = Instant::now() + HEAD_TIMEOUT;
                }
                (known, tls) = (len, first_tls);
            }
            Ok(Ok(Some((_, _, sniffed)))) => return Some(Hint::Is(sniffed)),
        }
    }
}

fn alert(description: u8) -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, description]
}

async fn reply(mut s: GuestStream, data: &[u8]) {
    if timeout(HEAD_TIMEOUT, s.write_all(data)).await.is_ok_and(|r| r.is_ok()) {
        s.finish();
    }
}
