use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use futures_util::future::{LocalBoxFuture, Shared};
use futures_util::stream::{FuturesUnordered, StreamExt};
use futures_util::{FutureExt, future};
use lru::LruCache;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use super::wire::{self, qtype, rcode};

#[cfg_attr(unix, path = "host_unix.rs")]
#[cfg_attr(windows, path = "host_windows.rs")]
mod host;

pub(crate) const PATIENCE: u64 = if cfg!(test) { 100 } else { 1000 };
const MAX_CACHE: usize = 4096;
const MIN_TTL: Duration = Duration::from_secs(5);
const MAX_TTL: Duration = Duration::from_secs(3600);
const MAX_NEGATIVE_TTL: Duration = Duration::from_secs(60);
const STAGGER: Duration = Duration::from_millis(800);
const QUERY_TIMEOUT: Duration = Duration::from_millis(5 * PATIENCE);
/// Asked for when a name goes unanswered, to tell dead servers from a slow domain. The guest has
/// no influence on this one.
const PROBE_NAME: &str = "a.root-servers.net";
const PROBE_AFTER: Duration = Duration::from_millis(PATIENCE);
const PROBE_TIMEOUT: Duration = Duration::from_millis(5 * PATIENCE / 2);
const PROBE_VALID: Duration = Duration::from_secs(30);
const DOWN: Duration = Duration::from_secs(30);
const RECHECK: Duration = Duration::from_secs(2);
const MAX_SERVERS: usize = 4;
const MAX_ADDRS: usize = 32;

#[derive(Clone, Debug)]
pub struct DnsConfig {
    pub servers: Option<Vec<SocketAddr>>,
    pub hosts_file: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self { servers: None, hosts_file: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error("no such host")]
    NoSuchName,
    #[error("the name server failed")]
    ServerFailure,
    #[error("no name server answered")]
    Unreachable,
}

pub(crate) type Addrs = Rc<[IpAddr]>;

#[derive(Clone)]
struct Answer {
    result: Result<Addrs, ResolveError>,
    expires: Instant,
}

type Key = (Rc<str>, bool);
type Lookup = Shared<LocalBoxFuture<'static, Answer>>;

#[derive(Clone, Copy, Debug)]
enum Server {
    At(SocketAddr),
    #[cfg(windows)]
    System,
}

impl Server {
    async fn ask(self, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
        match self {
            Self::At(addr) => ask(addr, name, qtype).await,
            #[cfg(windows)]
            Self::System => host::ask(name, qtype, false).await,
        }
    }

    async fn probe(self) -> io::Result<Vec<u8>> {
        match self {
            Self::At(addr) => ask(addr, PROBE_NAME, qtype::A).await,
            #[cfg(windows)]
            Self::System => host::ask(PROBE_NAME, qtype::A, true).await,
        }
    }
}

struct Files {
    checked: Option<Instant>,
    host: Option<host::Stamp>,
    hosts: Option<SystemTime>,
    servers: Rc<[Server]>,
    names: Rc<HashMap<String, Vec<IpAddr>>>,
}

struct Inner {
    cfg: DnsConfig,
    cache: RefCell<LruCache<Key, Answer>>,
    in_flight: RefCell<HashMap<Key, Lookup>>,
    files: RefCell<Files>,
    down_until: Cell<Option<Instant>>,
    probed: Cell<Option<Instant>>,
}

#[derive(Clone)]
pub(crate) struct Resolver(Rc<Inner>);

impl Resolver {
    pub fn new(cfg: DnsConfig) -> Self {
        Self(Rc::new(Inner {
            cfg,
            cache: RefCell::new(LruCache::unbounded()),
            in_flight: RefCell::default(),
            files: RefCell::new(Files {
                checked: None,
                host: None,
                hosts: None,
                servers: Rc::new([]),
                names: Rc::default(),
            }),
            down_until: Cell::new(None),
            probed: Cell::new(None),
        }))
    }

    pub async fn lookup_v4(&self, name: &Rc<str>) -> (Result<Addrs, ResolveError>, Duration) {
        self.lookup(name, false).await
    }

    pub async fn lookup_v6(&self, name: &Rc<str>) -> (Result<Addrs, ResolveError>, Duration) {
        self.lookup(name, true).await
    }

    pub fn cached_v6(&self, name: &Rc<str>) -> Option<Addrs> {
        let mut cache = self.0.cache.borrow_mut();
        let a = cache.get(&(name.clone(), true))?;
        if a.expires <= Instant::now() {
            return None;
        }
        a.result.clone().ok()
    }

    pub fn is_down(&self) -> bool {
        self.0.down_until.get().is_some_and(|t| t > Instant::now())
    }

    pub async fn answers(&self) -> bool {
        self.0.refresh_files();
        self.0.probe().await
    }

    async fn lookup(&self, name: &Rc<str>, v6: bool) -> (Result<Addrs, ResolveError>, Duration) {
        self.0.refresh_files();
        let now = Instant::now();
        let names = self.0.files.borrow().names.clone();
        if let Some(addrs) = names.get(&**name) {
            let addrs = addrs.iter().copied().filter(|a| a.is_ipv6() == v6).collect();
            return (Ok(addrs), MIN_TTL);
        }
        let key: Key = (name.clone(), v6);
        if let Some(a) = self.0.cache.borrow_mut().get(&key)
            && a.expires > now
        {
            return (a.result.clone(), a.expires - now);
        }
        let running = self.0.in_flight.borrow().get(&key).cloned();
        let lookup = running.unwrap_or_else(|| {
            let inner = self.0.clone();
            let k = key.clone();
            let f = async move {
                let answer = inner.query_addrs(&k.0, v6).await;
                let mut cache = inner.cache.borrow_mut();
                cache.put(k.clone(), answer.clone());
                if cache.len() > MAX_CACHE {
                    cache.pop_lru();
                }
                inner.in_flight.borrow_mut().remove(&k);
                answer
            };
            let f = f.boxed_local().shared();
            self.0.in_flight.borrow_mut().insert(key.clone(), f.clone());
            tokio::task::spawn_local(f.clone());
            f
        });
        let a = lookup.await;
        (a.result, a.expires.saturating_duration_since(Instant::now()))
    }

    pub async fn forward(&self, name: &str, qtype: u16) -> Result<Vec<u8>, ResolveError> {
        self.0.refresh_files();
        self.0.exchange(name, qtype).await
    }
}

impl Inner {
    async fn query_addrs(&self, name: &str, v6: bool) -> Answer {
        let qtype = if v6 { qtype::AAAA } else { qtype::A };
        let now = Instant::now();
        let failed = |e, ttl| Answer { result: Err(e), expires: now + ttl };
        let msg = match self.exchange(name, qtype).await {
            Ok(m) => m,
            Err(e) => return failed(e, MIN_TTL),
        };
        let Some(r) = wire::parse_response(&msg, name) else {
            return failed(ResolveError::ServerFailure, MIN_TTL);
        };
        let ttl = Duration::from_secs(r.ttl.unwrap_or(30).into());
        match r.rcode {
            rcode::NOERROR if r.addrs.is_empty() => {
                Answer { result: Ok(Rc::new([])), expires: now + ttl.clamp(MIN_TTL, MAX_NEGATIVE_TTL) }
            }
            rcode::NOERROR => Answer {
                result: Ok(r.addrs.iter().copied().take(MAX_ADDRS).collect()),
                expires: now + ttl.clamp(MIN_TTL, MAX_TTL),
            },
            rcode::NXDOMAIN => failed(ResolveError::NoSuchName, ttl.clamp(MIN_TTL, MAX_NEGATIVE_TTL)),
            _ => failed(ResolveError::ServerFailure, MIN_TTL),
        }
    }

    async fn exchange(&self, name: &str, qtype: u16) -> Result<Vec<u8>, ResolveError> {
        let servers = self.files.borrow().servers.clone();
        let mut attempts: FuturesUnordered<_> = servers
            .iter()
            .enumerate()
            .map(|(i, s)| async move {
                tokio::time::sleep(STAGGER * i as u32).await;
                s.ask(name, qtype).await
            })
            .collect();
        let mut failure = ResolveError::Unreachable;
        let first_good = async {
            while let Some(r) = attempts.next().await {
                match r {
                    Ok(m) if matches!(m[3] & 0xf, rcode::NOERROR | rcode::NXDOMAIN) => {
                        return Some(m);
                    }
                    Ok(_) => failure = ResolveError::ServerFailure,
                    Err(e) => tracing::debug!(name, qtype, "DNS query failed: {e}"),
                }
            }
            None
        };
        let alive = Cell::new(false);
        let watch = async {
            tokio::time::sleep(PROBE_AFTER).await;
            alive.set(self.probe().await);
            future::pending::<()>().await;
        };
        let answer = tokio::select! {
            r = timeout(QUERY_TIMEOUT, first_good) => r.ok().flatten(),
            () = watch => None,
        };
        // A domain whose own servers are silent must not make ours look dead: the guest may have
        // chosen it for that.
        let silent = answer.is_none() && failure == ResolveError::Unreachable && !alive.get();
        // Windows gives up on such a domain by itself, perhaps before the probe was sent.
        #[cfg(windows)]
        let silent = silent && !(matches!(*servers, [Server::System]) && self.probe().await);
        self.down_until.set(silent.then(|| Instant::now() + DOWN));
        answer.ok_or(failure)
    }

    async fn probe(&self) -> bool {
        if self.probed.get().is_some_and(|t| t.elapsed() < PROBE_VALID) {
            return true;
        }
        let servers = self.files.borrow().servers.clone();
        let mut attempts: FuturesUnordered<_> = servers.iter().map(|s| s.probe()).collect();
        let any = async {
            while let Some(r) = attempts.next().await {
                if r.is_ok() {
                    return true;
                }
            }
            false
        };
        let ok = timeout(PROBE_TIMEOUT, any).await.unwrap_or(false);
        self.probed.set(ok.then(Instant::now));
        ok
    }

    fn refresh_files(&self) {
        let mut f = self.files.borrow_mut();
        let now = Instant::now();
        if f.checked.is_some_and(|t| now - t < RECHECK) {
            return;
        }
        let first = f.checked.replace(now).is_none();
        match &self.cfg.servers {
            Some(s) if first => {
                f.servers = s.iter().copied().take(MAX_SERVERS).map(Server::At).collect();
            }
            Some(_) => {}
            None => {
                let stamp = Some(host::stamp());
                if first || stamp != f.host {
                    f.host = stamp;
                    f.servers = host::servers().into();
                    self.down_until.set(None);
                    self.probed.set(None);
                    tracing::debug!(servers = ?f.servers, "host name servers");
                }
            }
        }
        if self.cfg.hosts_file {
            let path = host::hosts_path();
            let changed = mtime(&path);
            if first || changed != f.hosts {
                f.hosts = changed;
                f.names = Rc::new(parse_hosts(&std::fs::read_to_string(path).unwrap_or_default()));
            }
        }
    }
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

async fn ask(server: SocketAddr, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let id = getrandom::u32().map_err(io::Error::other)? as u16;
    let query = wire::build_query(id, name, qtype);
    let sock = crate::sys::connect_udp(server).await?;
    let mut buf = vec![0; 4096];
    let mut wait = Duration::from_millis(1500);
    for _ in 0..3 {
        sock.send(&query).await?;
        let response = timeout(wait, async {
            loop {
                let n = sock.recv(&mut buf).await?;
                if wire::is_response_to(&buf[..n], id, name, qtype) {
                    return io::Result::Ok(n);
                }
            }
        });
        match response.await {
            Ok(n) => {
                buf.truncate(n?);
                let truncated = buf[2] & 2 != 0;
                return if truncated { ask_tcp(server, &query, id, name, qtype).await } else { Ok(buf) };
            }
            Err(_) => wait *= 2,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

async fn ask_tcp(server: SocketAddr, query: &[u8], id: u16, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(server).await?;
    let mut msg = (query.len() as u16).to_be_bytes().to_vec();
    msg.extend(query);
    s.write_all(&msg).await?;
    let len = s.read_u16().await?;
    let mut buf = vec![0; usize::from(len)];
    s.read_exact(&mut buf).await?;
    if wire::is_response_to(&buf, id, name, qtype) { Ok(buf) } else { Err(io::ErrorKind::InvalidData.into()) }
}

fn parse_hosts(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut out: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        let Some(ip) = words.next().and_then(|w| w.parse::<IpAddr>().ok()) else {
            continue;
        };
        for name in words.filter_map(crate::policy::normalize_name) {
            let addrs = out.entry(name).or_default();
            if !addrs.contains(&ip) && addrs.len() < MAX_ADDRS {
                addrs.push(ip);
            }
        }
    }
    out
}

pub(crate) async fn both(r: &Resolver, name: &Rc<str>) -> Result<Vec<IpAddr>, ResolveError> {
    let ((v4, _), (v6, _)) = future::join(r.lookup_v4(name), r.lookup_v6(name)).await;
    match (v4, v6) {
        (Err(e), Err(_)) => Err(e),
        (v4, v6) => {
            let list = |r: Result<Addrs, _>| r.map(|a| a.to_vec()).unwrap_or_default();
            Ok([list(v4), list(v6)].concat())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::UdpSocket;

    use super::*;

    #[test]
    fn hosts_file() {
        let h = parse_hosts("127.0.0.1 localhost # c\n10.0.0.1\tDB.corp db\n::1 localhost\n");
        assert_eq!(h["localhost"].len(), 2);
        assert_eq!(h["db.corp"], ["10.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn caches_and_coalesces() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let hits = Rc::new(Cell::new(0));
        let h = hits.clone();
        tokio::task::LocalSet::new()
            .run_until(async move {
                tokio::task::spawn_local(async move {
                    let mut buf = [0; 512];
                    loop {
                        let (n, from) = server.recv_from(&mut buf).await.unwrap();
                        h.set(h.get() + 1);
                        let q = wire::Query::parse(&buf[..n]).unwrap();
                        let r = match q.name.as_str() {
                            "nx.test" => q.respond(rcode::NXDOMAIN),
                            _ => q.respond_a(0, &[Ipv4Addr::new(1, 2, 3, 4)], 60, None),
                        };
                        server.send_to(&r, from).await.unwrap();
                    }
                });
                let r = Resolver::new(DnsConfig { servers: Some(vec![addr]), hosts_file: false });
                let name: Rc<str> = "a.test".into();
                let all = future::join_all((0..10).map(|_| r.lookup_v4(&name))).await;
                for (a, ttl) in all {
                    assert_eq!(*a.unwrap(), [IpAddr::from([1, 2, 3, 4])]);
                    assert!(ttl > Duration::from_secs(50));
                }
                assert_eq!(hits.get(), 1);
                r.lookup_v4(&name).await.0.unwrap();
                assert_eq!(hits.get(), 1);
                assert_eq!(r.lookup_v4(&"nx.test".into()).await.0, Err(ResolveError::NoSuchName));
                assert!(!r.is_down());
            })
            .await;
    }

    async fn choosy_server() -> SocketAddr {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::task::spawn_local(async move {
            let mut buf = [0; 512];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let q = wire::Query::parse(&buf[..n]).unwrap();
                if q.name != "slow.test" {
                    server.send_to(&q.respond(rcode::NXDOMAIN), from).await.unwrap();
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_silent_domain_is_not_a_dead_server() {
        tokio::task::LocalSet::new()
            .run_until(async move {
                let servers = Some(vec![choosy_server().await]);
                let r = Resolver::new(DnsConfig { servers, hosts_file: false });
                assert_eq!(r.lookup_v4(&"slow.test".into()).await.0, Err(ResolveError::Unreachable));
                assert!(!r.is_down());
                assert!(r.answers().await);
            })
            .await;
    }

    #[tokio::test]
    async fn dead_servers_are_remembered() {
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        tokio::task::LocalSet::new()
            .run_until(async move {
                let r = Resolver::new(DnsConfig { servers: Some(vec![closed]), hosts_file: false });
                assert_eq!(r.lookup_v4(&"a.test".into()).await.0, Err(ResolveError::Unreachable));
                assert!(r.is_down());
            })
            .await;
    }
}
