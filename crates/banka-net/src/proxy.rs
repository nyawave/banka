use std::fmt;
use std::io;
use std::net::IpAddr;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::policy::{IpNet, canonical, normalize_name};

const MAX_HEAD: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Http,
    Socks5,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProxyUrl {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    auth: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid proxy URL: {0}")]
pub struct ProxyUrlError(&'static str);

impl FromStr for ProxyUrl {
    type Err = ProxyUrlError;

    fn from_str(s: &str) -> Result<Self, ProxyUrlError> {
        let (scheme, rest) = s.trim().split_once("://").unwrap_or(("http", s.trim()));
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyKind::Http,
            "socks5" | "socks5h" | "socks" => ProxyKind::Socks5,
            "https" => {
                return Err(ProxyUrlError("TLS connections to the proxy are not supported"));
            }
            _ => return Err(ProxyUrlError("unsupported scheme")),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (auth, addr) = match authority.rsplit_once('@') {
            Some((a, rest)) => {
                let (user, pass) = a.split_once(':').unwrap_or((a, ""));
                let decode = |s| percent_decode(s).ok_or(ProxyUrlError("bad escape in credentials"));
                (Some((decode(user)?, decode(pass)?)), rest)
            }
            None => (None, authority),
        };
        let bad_port = ProxyUrlError("bad port");
        let (host, port) = match addr.strip_prefix('[') {
            Some(v6) => {
                let (h, tail) = v6.split_once(']').ok_or(ProxyUrlError("bad IPv6 address"))?;
                h.parse::<IpAddr>().map_err(|_| ProxyUrlError("bad IPv6 address"))?;
                (h, tail.strip_prefix(':'))
            }
            None => match addr.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (addr, None),
            },
        };
        if host.is_empty() || (host.parse::<IpAddr>().is_err() && normalize_name(host).is_none()) {
            return Err(ProxyUrlError("bad host"));
        }
        let port = match port {
            Some(p) => p.parse().map_err(|_| bad_port)?,
            None if kind == ProxyKind::Http => 80,
            None => 1080,
        };
        if auth.as_ref().is_some_and(|(u, p)| u.len() > 255 || p.len() > 255) {
            return Err(ProxyUrlError("credentials too long"));
        }
        Ok(Self { kind, host: host.to_owned(), port, auth })
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next()?, bytes.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

impl ProxyUrl {
    fn scheme(&self) -> &'static str {
        match self.kind {
            ProxyKind::Http => "http",
            ProxyKind::Socks5 => "socks5h",
        }
    }

    fn host_port(&self) -> String {
        authority(&self.host, self.port)
    }

    pub(crate) fn authorization(&self) -> Option<String> {
        self.auth.as_ref().map(|(u, p)| format!("Basic {}", BASE64.encode(format!("{u}:{p}"))))
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.scheme())?;
        if let Some((user, _)) = &self.auth {
            write!(f, "{user}:***@")?;
        }
        f.write_str(&self.host_port())
    }
}

impl fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyUrl({self})")
    }
}

impl TryFrom<String> for ProxyUrl {
    type Error = ProxyUrlError;
    fn try_from(s: String) -> Result<Self, ProxyUrlError> {
        s.parse()
    }
}

impl From<ProxyUrl> for String {
    fn from(p: ProxyUrl) -> Self {
        let auth = p.auth.as_ref().map(|(u, pw)| format!("{}:{}@", percent_encode(u), percent_encode(pw)));
        format!("{}://{}{}", p.scheme(), auth.unwrap_or_default(), p.host_port())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Bypass {
    All,
    Domain(String, Option<u16>),
    Net(IpNet, Option<u16>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct NoProxy {
    text: String,
    entries: Vec<Bypass>,
}

impl From<String> for NoProxy {
    fn from(text: String) -> Self {
        let entries = text
            .split([',', ' '])
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .filter_map(|e| {
                let parsed = Self::parse_entry(e);
                if parsed.is_none() {
                    tracing::debug!(entry = e, "ignoring NO_PROXY entry");
                }
                parsed
            })
            .collect();
        Self { text, entries }
    }
}

impl From<NoProxy> for String {
    fn from(n: NoProxy) -> Self {
        n.text
    }
}

impl NoProxy {
    fn parse_entry(e: &str) -> Option<Bypass> {
        if e == "*" {
            return Some(Bypass::All);
        }
        let net = |s: &str, port| {
            let s = s.trim_start_matches('[').trim_end_matches(']');
            let (addr, prefix) = match s.split_once('/') {
                Some((a, p)) => (a, Some(p.parse().ok()?)),
                None => (s, None),
            };
            let addr: IpAddr = addr.parse().ok()?;
            let net = prefix.map_or_else(|| Some(IpNet::host(addr)), |p| IpNet::new(addr, p))?;
            Some(Bypass::Net(net, port))
        };
        if let Some(n) = net(e, None) {
            return Some(n);
        }
        let (host, port) = match e.rsplit_once(':') {
            Some((h, p)) => (h, Some(p.parse().ok()?)),
            None => (e, None),
        };
        net(host, port).or_else(|| {
            let host = host.strip_prefix("*.").or_else(|| host.strip_prefix('.')).unwrap_or(host);
            Some(Bypass::Domain(normalize_name(host)?, port))
        })
    }

    fn port_ok(want: Option<u16>, port: u16) -> bool {
        want.is_none_or(|w| w == port)
    }

    fn matches_name(&self, name: &str, port: u16) -> bool {
        self.entries.iter().any(|e| match e {
            Bypass::All => true,
            Bypass::Domain(d, p) => {
                Self::port_ok(*p, port)
                    && name
                        .strip_suffix(d.as_str())
                        .is_some_and(|head| head.is_empty() || head.ends_with('.'))
            }
            Bypass::Net(..) => false,
        })
    }

    fn matches_ip(&self, ip: IpAddr, port: u16) -> bool {
        let ip = canonical(ip);
        self.entries.iter().any(|e| match e {
            Bypass::All => true,
            Bypass::Net(n, p) => Self::port_ok(*p, port) && n.contains(ip),
            Bypass::Domain(..) => false,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    pub http: Option<ProxyUrl>,
    pub https: Option<ProxyUrl>,
    pub all: Option<ProxyUrl>,
    pub no_proxy: NoProxy,
    pub exceptions: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    Direct,
    Proxy(&'a ProxyUrl),
    Fallback(&'a ProxyUrl),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum HostRef<'a> {
    Name(&'a str),
    Ip(IpAddr),
}

impl ProxyConfig {
    /// Should be called once, by a process that is not confined: the settings may name a script on
    /// a web server, which can take some seconds.
    pub fn detect() -> Self {
        let env = Self::from_env();
        if env.http.is_some() || env.https.is_some() || env.all.is_some() {
            return env;
        }
        let system = banka_os::system_proxy();
        if let Some(p) = &system.problem {
            tracing::warn!("{p}");
        }
        let url = |u: Option<String>| {
            let u = u?;
            let parsed = u.parse();
            parsed.map_err(|e| tracing::warn!("ignoring the system's proxy {u}: {e}")).ok()
        };
        Self { http: url(system.http), https: url(system.https), exceptions: system.exceptions, ..env }
    }

    pub fn from_env() -> Self {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    fn from_vars(get: impl Fn(&str) -> Option<String>) -> Self {
        let var = |name: &str| {
            [name.to_ascii_lowercase(), name.to_owned()]
                .iter()
                .filter_map(|n| get(n))
                .find(|v| !v.trim().is_empty())
        };
        let url = |name: &str| {
            let parsed = var(name)?.parse();
            parsed.map_err(|e| tracing::warn!("ignoring ${name}: {e}")).ok()
        };
        Self {
            http: url("HTTP_PROXY"),
            https: url("HTTPS_PROXY"),
            all: url("ALL_PROXY"),
            no_proxy: var("NO_PROXY").unwrap_or_default().into(),
            exceptions: Vec::new(),
        }
    }

    fn bypass(&self, host: HostRef<'_>, port: u16) -> bool {
        let exception = |host: &str| banka_os::is_proxy_exception(&self.exceptions, host, port);
        match host {
            HostRef::Ip(ip) => {
                let ip = canonical(ip);
                ip.is_loopback() || self.no_proxy.matches_ip(ip, port) || exception(&ip.to_string())
            }
            HostRef::Name(n) => self.no_proxy.matches_name(n, port) || exception(n),
        }
    }

    pub(crate) fn route(&self, host: HostRef<'_>, port: u16) -> Route<'_> {
        if self.bypass(host, port) {
            return Route::Direct;
        }
        let specific = match port {
            443 => self.https.as_ref(),
            80 => self.http.as_ref(),
            _ => None,
        };
        match (specific.or(self.all.as_ref()), &self.https, host) {
            (Some(p), ..) => Route::Proxy(p),
            (None, Some(p), HostRef::Name(_)) => Route::Fallback(p),
            _ => Route::Direct,
        }
    }

    pub(crate) fn plain_http(&self, host: HostRef<'_>, port: u16) -> Option<&ProxyUrl> {
        let proxy = self.http.as_ref().or(self.all.as_ref());
        proxy.filter(|p| p.kind == ProxyKind::Http && !self.bypass(host, port))
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HandshakeError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("the proxy refused the connection: {0}")]
    Refused(String),
    #[error("the proxy could not reach the destination: {0}")]
    Unreachable(String),
}

pub(crate) async fn handshake(
    s: &mut TcpStream,
    proxy: &ProxyUrl,
    host: HostRef<'_>,
    port: u16,
) -> Result<(), HandshakeError> {
    match proxy.kind {
        ProxyKind::Http => connect_http(s, proxy, host, port).await,
        ProxyKind::Socks5 => connect_socks(s, proxy, host, port).await,
    }
}

async fn connect_http(
    s: &mut TcpStream,
    proxy: &ProxyUrl,
    host: HostRef<'_>,
    port: u16,
) -> Result<(), HandshakeError> {
    let target = match host {
        HostRef::Name(n) => authority(n, port),
        HostRef::Ip(ip) => authority(&ip.to_string(), port),
    };
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = proxy.authorization() {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;

    // The destination's first bytes may already follow the response, so only consume the head.
    let mut head = Vec::new();
    let mut chunk = [0; 2048];
    loop {
        let n = s.peek(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let known = head.len();
        head.extend(&chunk[..n]);
        let from = known.saturating_sub(3);
        let end = head[from..].windows(4).position(|w| w == b"\r\n\r\n").map(|i| from + i + 4);
        let take = end.unwrap_or(head.len()) - known;
        s.read_exact(&mut chunk[..take]).await?;
        if let Some(end) = end {
            head.truncate(end);
            break;
        }
        if head.len() > MAX_HEAD {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
    }
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let line = String::from_utf8_lossy(&line[..line.len().min(200)]).into_owned();
    let status =
        line.strip_prefix("HTTP/1.").and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse::<u16>().ok());
    match status {
        Some(200..=299) => Ok(()),
        Some(502..=504) => Err(HandshakeError::Unreachable(line)),
        _ => Err(HandshakeError::Refused(line)),
    }
}

async fn connect_socks(
    s: &mut TcpStream,
    proxy: &ProxyUrl,
    host: HostRef<'_>,
    port: u16,
) -> Result<(), HandshakeError> {
    const NO_AUTH: u8 = 0;
    const PASSWORD: u8 = 2;
    let bad = || HandshakeError::Io(io::ErrorKind::InvalidData.into());
    let hello: &[u8] = if proxy.auth.is_some() { &[5, 2, NO_AUTH, PASSWORD] } else { &[5, 1, NO_AUTH] };
    s.write_all(hello).await?;
    let mut choice = [0; 2];
    s.read_exact(&mut choice).await?;
    match (choice, &proxy.auth) {
        ([5, NO_AUTH], _) => {}
        ([5, PASSWORD], Some((user, pass))) => {
            let mut m = vec![1, user.len() as u8];
            m.extend(user.as_bytes());
            m.push(pass.len() as u8);
            m.extend(pass.as_bytes());
            s.write_all(&m).await?;
            let mut r = [0; 2];
            s.read_exact(&mut r).await?;
            if r[1] != 0 {
                return Err(HandshakeError::Refused("wrong credentials".into()));
            }
        }
        ([5, 0xff], _) => {
            return Err(HandshakeError::Refused("no acceptable authentication".into()));
        }
        _ => return Err(bad()),
    }
    let mut req = vec![5, 1, 0];
    match host {
        HostRef::Name(n) => {
            req.extend([3, n.len() as u8]);
            req.extend(n.as_bytes());
        }
        HostRef::Ip(IpAddr::V4(ip)) => {
            req.push(1);
            req.extend(ip.octets());
        }
        HostRef::Ip(IpAddr::V6(ip)) => {
            req.push(4);
            req.extend(ip.octets());
        }
    }
    req.extend(port.to_be_bytes());
    s.write_all(&req).await?;
    let mut r = [0; 4];
    s.read_exact(&mut r).await?;
    let addr_len = match r {
        [5, _, _, 1] => 4,
        [5, _, _, 4] => 16,
        [5, _, _, 3] => usize::from(s.read_u8().await?),
        _ => return Err(bad()),
    };
    let mut bound = [0; 257];
    s.read_exact(&mut bound[..addr_len + 2]).await?;
    match r[1] {
        0 => Ok(()),
        3 | 4 | 6 => Err(HandshakeError::Unreachable(format!("SOCKS error {}", r[1]))),
        code => Err(HandshakeError::Refused(format!("SOCKS error {code}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let p: ProxyUrl = "http://us%40er:p%3Aw@proxy.corp:3128/".parse().unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.corp", 3128));
        assert_eq!(p.authorization().unwrap(), format!("Basic {}", BASE64.encode("us@er:p:w")));
        assert!(!format!("{p} {p:?}").contains("p:w"));
        assert_eq!(String::from(p), "http://us%40er:p%3Aw@proxy.corp:3128");
        let p: ProxyUrl = "socks5h://[::1]".parse().unwrap();
        assert_eq!((p.kind, p.host.as_str(), p.port), (ProxyKind::Socks5, "::1", 1080));
        assert_eq!("127.0.0.1:8080".parse::<ProxyUrl>().unwrap().port, 8080);
        for bad in ["", "https://x", "ftp://x", "http://", "http://a:b:c", "http://[::1", "http://a b"] {
            assert!(bad.parse::<ProxyUrl>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bypass() {
        let n = NoProxy::from(
            "localhost, .corp,*.svc.local,example.com:8080,10.0.0.0/8 ::1,[fd00::]/8,1.2.3.4:80,???"
                .to_owned(),
        );
        assert!(n.matches_name("localhost", 1));
        assert!(n.matches_name("a.corp", 1) && n.matches_name("corp", 1));
        assert!(!n.matches_name("acorp", 1));
        assert!(n.matches_name("x.svc.local", 1));
        assert!(n.matches_name("www.example.com", 8080) && !n.matches_name("example.com", 443));
        assert!(n.matches_ip("10.1.1.1".parse().unwrap(), 1));
        assert!(n.matches_ip("::1".parse().unwrap(), 1));
        assert!(
            n.matches_ip("1.2.3.4".parse().unwrap(), 80) && !n.matches_ip("1.2.3.4".parse().unwrap(), 81)
        );
        assert!(NoProxy::from("*".to_owned()).matches_name("x", 1));
    }

    #[test]
    fn routes() {
        let vars = |k: &str| match k {
            "HTTPS_PROXY" => Some("http://p:1".to_owned()),
            "no_proxy" => Some("direct.com".to_owned()),
            _ => None,
        };
        let c = ProxyConfig::from_vars(vars);
        let p = c.https.as_ref().unwrap();
        assert_eq!(c.route(HostRef::Name("a.com"), 443), Route::Proxy(p));
        assert_eq!(c.route(HostRef::Name("a.com"), 22), Route::Fallback(p));
        assert_eq!(c.route(HostRef::Name("direct.com"), 443), Route::Direct);
        assert_eq!(c.route(HostRef::Ip([9, 9, 9, 9].into()), 443), Route::Proxy(p));
        assert_eq!(c.route(HostRef::Ip([9, 9, 9, 9].into()), 22), Route::Direct);
        assert_eq!(c.route(HostRef::Ip([127, 0, 0, 1].into()), 443), Route::Direct);
        assert!(c.plain_http(HostRef::Name("a.com"), 80).is_none());
        let all = ProxyConfig { all: "socks5://s:1".parse().ok(), ..Default::default() };
        assert!(matches!(all.route(HostRef::Name("a.com"), 22), Route::Proxy(_)));
        let system = ProxyConfig { exceptions: vec!["10.*".into(), "<local>".into()], ..all.clone() };
        assert_eq!(system.route(HostRef::Ip([10, 1, 1, 1].into()), 443), Route::Direct);
        assert_eq!(system.route(HostRef::Name("wiki"), 443), Route::Direct);
        assert!(matches!(system.route(HostRef::Name("a.com"), 443), Route::Proxy(_)));
        let json = serde_json::to_string(&all).unwrap();
        assert_eq!(serde_json::from_str::<ProxyConfig>(&json).unwrap(), all);
    }
}
