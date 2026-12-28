use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use futures_util::future;
use futures_util::stream::{FuturesUnordered, StreamExt};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::dns::{PATIENCE, ResolveError, Resolver, both};
use crate::policy::Decision;
use crate::proxy::{HandshakeError, HostRef, ProxyConfig, ProxyUrl, Route, handshake};
use crate::sys::{self, is_resource_error};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const STAGGER: Duration = Duration::from_millis(250);
const VET_TIMEOUT: Duration = Duration::from_millis(3 * PATIENCE / 2);

#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub name: Option<Rc<str>>,
    pub addrs: Vec<IpAddr>,
    pub port: u16,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DialError {
    #[error("connection refused")]
    Refused,
    #[error("host unreachable: {0}")]
    Unreachable(String),
    #[error("connection timed out")]
    Timeout,
    #[error("out of resources: {0}")]
    Resources(io::Error),
    #[error("blocked: {}", .0.reason)]
    Denied(Decision),
    #[error("{0}")]
    Resolve(#[from] ResolveError),
    #[error("{0}")]
    Proxy(String),
}

impl From<io::Error> for DialError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            _ if is_resource_error(&e) => Self::Resources(e),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => Self::Refused,
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Unreachable(e.to_string()),
        }
    }
}

pub(crate) type Guard<'a> = &'a dyn Fn(IpAddr) -> Decision;

pub(crate) struct Dialer {
    pub proxy: ProxyConfig,
    pub resolver: Resolver,
}

impl Dialer {
    pub async fn connect(&self, target: &Target, guard: Guard<'_>) -> Result<TcpStream, DialError> {
        let port = target.port;
        let host = match (&target.name, target.addrs.first()) {
            (Some(n), _) => HostRef::Name(n),
            (None, Some(ip)) => HostRef::Ip(*ip),
            (None, None) => return Err(DialError::Unreachable("no address".into())),
        };
        let route = self.proxy.route(host, port);
        if let Route::Proxy(p) = route {
            self.vet(target, guard).await?;
            return self.through(p, host, port).await;
        }
        let resolved = match &target.name {
            Some(name) if target.addrs.is_empty() => match both(&self.resolver, name).await {
                Ok(a) if a.is_empty() => Err(ResolveError::NoSuchName),
                r => r,
            },
            _ => Ok(target.addrs.clone()),
        };
        let mut addrs = match (resolved, route) {
            (Ok(a), _) => a,
            (Err(e @ ResolveError::Unreachable), Route::Fallback(_)) if !self.resolver.is_down() => {
                return Err(e.into());
            }
            (Err(_), Route::Fallback(p)) => return self.through(p, host, port).await,
            (Err(e), _) => return Err(e.into()),
        };
        let mut v6_known = addrs.iter().any(IpAddr::is_ipv6);
        if let Some(name) = &target.name
            && !v6_known
            && let Some(v6) = self.resolver.cached_v6(name)
        {
            addrs.extend(v6.iter());
            v6_known = true;
        }
        let result = happy_eyeballs(&vetted(addrs, guard)?, port).await;
        match (&target.name, result) {
            (_, Ok(s)) => Ok(s),
            (Some(name), Err(e)) if !v6_known && !matches!(e, DialError::Resources(_)) => {
                let v6 = self.resolver.lookup_v6(name).await.0.map(|a| a.to_vec()).unwrap_or_default();
                match vetted(v6, guard) {
                    Ok(v6) if !v6.is_empty() => happy_eyeballs(&v6, port).await.map_err(|_| e),
                    _ => Err(e),
                }
            }
            (_, Err(e)) => Err(e),
        }
    }

    pub async fn connect_local(&self, port: u16) -> Result<TcpStream, DialError> {
        happy_eyeballs(&[Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()], port).await
    }

    async fn connect_trusted(&self, host: &str, port: u16) -> Result<TcpStream, DialError> {
        let addrs = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => both(&self.resolver, &host.to_ascii_lowercase().into()).await?,
        };
        happy_eyeballs(&addrs, port).await
    }

    /// A proxy resolves names itself, but do not let it be used to reach internal addresses that
    /// the host can see through. Names the host cannot resolve are up to the proxy.
    pub async fn vet(&self, target: &Target, guard: Guard<'_>) -> Result<(), DialError> {
        let addrs = match &target.name {
            Some(name) if target.addrs.is_empty() => self.addrs_to_vet(name).await?,
            _ => target.addrs.clone(),
        };
        if addrs.is_empty() { Ok(()) } else { vetted(addrs, guard).map(|_| ()) }
    }

    /// The addresses of a name as far as the host knows them. It is an error if only this name
    /// goes unanswered: its owner could delay the answer until nobody waits for it any more.
    async fn addrs_to_vet(&self, name: &Rc<str>) -> Result<Vec<IpAddr>, DialError> {
        let r = &self.resolver;
        if r.is_down() {
            return Ok(Vec::new());
        }
        let mut lookup = std::pin::pin!(future::join(r.lookup_v4(name), r.lookup_v6(name)));
        let ((v4, _), (v6, _)) = match timeout(VET_TIMEOUT, &mut lookup).await {
            Ok(found) => found,
            Err(_) if !r.answers().await => return Ok(Vec::new()),
            Err(_) => lookup.await,
        };
        let mut addrs = Vec::new();
        addrs.extend(v4.iter().chain(&v6).flat_map(|a| a.iter()));
        let unanswered = |r: &Result<_, _>| matches!(r, Err(ResolveError::Unreachable));
        // Some name servers never answer questions for IPv6 addresses.
        if (unanswered(&v4) || (unanswered(&v6) && addrs.is_empty())) && !r.is_down() {
            return Err(ResolveError::Unreachable.into());
        }
        Ok(addrs)
    }

    async fn through(&self, proxy: &ProxyUrl, host: HostRef<'_>, port: u16) -> Result<TcpStream, DialError> {
        let mut s = self.connect_proxy(proxy).await?;
        match timeout(HANDSHAKE_TIMEOUT, handshake(&mut s, proxy, host, port)).await {
            Ok(Ok(())) => Ok(s),
            Ok(Err(HandshakeError::Io(e))) => Err(DialError::Proxy(format!("proxy handshake failed: {e}"))),
            Ok(Err(HandshakeError::Unreachable(e))) => Err(DialError::Unreachable(e)),
            Ok(Err(e @ HandshakeError::Refused(_))) => Err(DialError::Proxy(e.to_string())),
            Err(_) => Err(DialError::Timeout),
        }
    }

    pub async fn connect_proxy(&self, proxy: &ProxyUrl) -> Result<TcpStream, DialError> {
        self.connect_trusted(&proxy.host, proxy.port).await.map_err(|e| match e {
            DialError::Resources(_) => e,
            e => DialError::Proxy(format!("cannot reach the proxy {proxy}: {e}")),
        })
    }
}

fn vetted(addrs: Vec<IpAddr>, guard: Guard<'_>) -> Result<Vec<IpAddr>, DialError> {
    let mut denied = None;
    let mut ok = Vec::with_capacity(addrs.len());
    for a in addrs {
        let d = guard(a);
        if d.allow {
            ok.push(a);
        } else {
            denied = Some(d);
        }
    }
    match denied {
        Some(d) if ok.is_empty() => Err(DialError::Denied(d)),
        _ => Ok(ok),
    }
}

fn interleave(addrs: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    let first_v6 = addrs.first().is_some_and(IpAddr::is_ipv6);
    let (a, b): (Vec<IpAddr>, Vec<IpAddr>) = addrs.iter().partition(|a| a.is_ipv6() == first_v6);
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    let mut out = Vec::with_capacity(addrs.len());
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() {
            return out;
        }
        out.extend(x.into_iter().chain(y).map(|ip| SocketAddr::new(ip, port)));
    }
}

async fn happy_eyeballs(addrs: &[IpAddr], port: u16) -> Result<TcpStream, DialError> {
    let mut queue = interleave(addrs, port).into_iter();
    let mut running = FuturesUnordered::new();
    let mut failure: Option<DialError> = None;
    let attempt = async {
        loop {
            if let Some(a) = queue.next() {
                running.push(connect_one(a));
            } else if running.is_empty() {
                return Err(failure.take().unwrap_or_else(|| DialError::Unreachable("no address".into())));
            }
            tokio::select! {
                Some(r) = running.next() => match r {
                    Ok(s) => return Ok(s),
                    Err(e @ DialError::Resources(_)) => return Err(e),
                    Err(e) if !matches!(failure, Some(DialError::Refused)) => failure = Some(e),
                    Err(_) => {}
                },
                () = tokio::time::sleep(STAGGER), if queue.len() > 0 => {}
            }
        }
    };
    timeout(TOTAL_TIMEOUT, attempt).await.unwrap_or(Err(DialError::Timeout))
}

async fn connect_one(addr: SocketAddr) -> Result<TcpStream, DialError> {
    let new = || {
        let sock = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        let sref = SockRef::from(&sock);
        let _ = sref.set_tcp_nodelay(true);
        let _ = sref.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(60))
                .with_interval(Duration::from_secs(20))
                .with_retries(4),
        );
        Ok(sock)
    };
    Ok(timeout(ATTEMPT_TIMEOUT, sys::connect(new, addr)).await.map_err(|_| DialError::Timeout)??)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsConfig;
    use crate::policy::Reason;

    fn dialer(proxy: ProxyConfig) -> Dialer {
        Dialer { proxy, resolver: Resolver::new(DnsConfig { servers: Some(vec![]), hosts_file: false }) }
    }

    fn allow_all(_: IpAddr) -> Decision {
        Decision { allow: true, reason: Reason::Unsupported("test") }
    }

    #[test]
    fn families_alternate() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let l = interleave(&[ip("1.1.1.1"), ip("1.1.1.2"), ip("1.1.1.3"), ip("::1")], 1);
        let got: Vec<_> = l.iter().map(|a| a.ip()).collect();
        assert_eq!(got, [ip("1.1.1.1"), ip("::1"), ip("1.1.1.2"), ip("1.1.1.3")]);
    }

    #[tokio::test]
    async fn falls_through_to_a_working_address() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let target = Target { name: None, addrs: vec![[127, 0, 0, 2].into(), [127, 0, 0, 1].into()], port };
        dialer(ProxyConfig::default()).connect(&target, &allow_all).await.unwrap();
        drop(l);
        let e = dialer(ProxyConfig::default()).connect(&target, &allow_all).await.unwrap_err();
        assert!(matches!(e, DialError::Refused), "{e:?}");
    }

    #[tokio::test]
    async fn guard_blocks_every_address() {
        let deny = |_| Decision::deny(Reason::Unsupported("test"));
        let target = Target { name: None, addrs: vec![[127, 0, 0, 1].into()], port: 1 };
        let e = dialer(ProxyConfig::default()).connect(&target, &deny).await.unwrap_err();
        assert!(matches!(e, DialError::Denied(_)));
        let proxy = ProxyConfig { all: "http://127.0.0.1:1".parse().ok(), ..Default::default() };
        let target = Target { name: Some("a.com".into()), addrs: vec![[10, 0, 0, 1].into()], port: 1 };
        let e = dialer(proxy).connect(&target, &deny).await.unwrap_err();
        assert!(matches!(e, DialError::Denied(_)));
    }

    #[tokio::test]
    async fn an_unanswered_name_is_not_left_to_the_proxy() {
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let servers = Some(vec![dns.local_addr().unwrap()]);
        let answer = async {
            let mut buf = [0; 512];
            loop {
                let (n, from) = dns.recv_from(&mut buf).await.unwrap();
                let q = crate::dns::wire::Query::parse(&buf[..n]).unwrap();
                if q.name != "slow.test" {
                    dns.send_to(&q.respond(3), from).await.unwrap();
                }
            }
        };
        let proxy = ProxyConfig { all: "http://127.0.0.1:1".parse().ok(), ..Default::default() };
        let d = Dialer { proxy, resolver: Resolver::new(DnsConfig { servers, hosts_file: false }) };
        let target = |name: &str| Target { name: Some(name.into()), addrs: vec![], port: 443 };
        let checks = async {
            d.vet(&target("missing.test"), &allow_all).await.unwrap();
            let e = d.vet(&target("slow.test"), &allow_all).await.unwrap_err();
            assert!(matches!(e, DialError::Resolve(ResolveError::Unreachable)), "{e:?}");
            assert!(!d.resolver.is_down());
            assert!(d.vet(&target("slow.test"), &allow_all).await.is_err());
        };
        tokio::task::LocalSet::new()
            .run_until(async {
                tokio::select! {
                    () = answer => {}
                    () = checks => {}
                }
            })
            .await;
    }

    #[tokio::test]
    async fn proxies_keep_early_server_data() {
        for kind in ["http", "socks5"] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("{kind}://u:p@{}", l.local_addr().unwrap());
            let server = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = vec![0; 1024];
                if kind == "http" {
                    let n = s.read(&mut buf).await.unwrap();
                    let req = String::from_utf8(buf[..n].to_vec()).unwrap();
                    assert!(req.starts_with("CONNECT a.test:22 HTTP/1.1\r\nHost: a.test:22\r\n"), "{req}");
                    assert!(req.contains("Proxy-Authorization: Basic dTpw\r\n"));
                    s.write_all(b"HTTP/1.1 200 OK\r\nX: ").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    s.write_all(b"y\r\n\r\nSSH-2.0").await.unwrap();
                } else {
                    s.read_exact(&mut buf[..4]).await.unwrap();
                    s.write_all(&[5, 2]).await.unwrap();
                    s.read_exact(&mut buf[..5]).await.unwrap();
                    assert_eq!(&buf[..5], b"\x01\x01u\x01p");
                    s.write_all(&[1, 0]).await.unwrap();
                    s.read_exact(&mut buf[..5 + 6 + 2]).await.unwrap();
                    assert_eq!(&buf[..13], b"\x05\x01\x00\x03\x06a.test\x00\x16");
                    s.write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00SSH-2.0").await.unwrap();
                }
                s
            });
            let proxy = ProxyConfig { all: Some(url.parse().unwrap()), ..Default::default() };
            let target = Target { name: Some("a.test".into()), addrs: vec![], port: 22 };
            let d = dialer(proxy);
            let local = tokio::task::LocalSet::new();
            let mut s = local.run_until(d.connect(&target, &allow_all)).await.unwrap();
            let mut banner = [0; 7];
            tokio::io::AsyncReadExt::read_exact(&mut s, &mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0");
            server.await.unwrap();
        }
    }
}
