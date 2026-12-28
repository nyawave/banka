use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
enum NoProxy {
    All,
    Domain { suffix: String, sub_only: bool, port: Option<u16> },
    Net { addr: IpAddr, prefix: u8, port: Option<u16> },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProxyEnv {
    pub(crate) https: Option<String>,
    pub(crate) http: Option<String>,
    no_proxy: Vec<NoProxy>,
    exceptions: Vec<String>,
}

impl ProxyEnv {
    pub(crate) fn detect() -> Self {
        let env = Self::from_lookup(|name| std::env::var(name).ok());
        if env.http.is_some() || env.https.is_some() {
            return env;
        }
        let system = banka_os::system_proxy();
        if let Some(p) = &system.problem {
            tracing::warn!("{p}");
        }
        Self { http: system.http, https: system.https, exceptions: system.exceptions, ..env }
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let any = |names: [&str; 2]| names.iter().find_map(|n| get(n).filter(|v| !v.is_empty()));
        let all = any(["all_proxy", "ALL_PROXY"]);
        Self {
            https: any(["https_proxy", "HTTPS_PROXY"]).or_else(|| all.clone()),
            http: any(["http_proxy", "HTTP_PROXY"]).or(all),
            no_proxy: any(["no_proxy", "NO_PROXY"])
                .unwrap_or_default()
                .split([',', ' '])
                .filter_map(|e| parse_no_proxy(e.trim()))
                .collect(),
            exceptions: Vec::new(),
        }
    }

    pub(crate) fn bypass(&self, host: &str, port: u16) -> bool {
        let host = bare_host(host).to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();
        if is_loopback(&host) || banka_os::is_proxy_exception(&self.exceptions, &host, port) {
            return true;
        }
        self.no_proxy.iter().any(|entry| match entry {
            NoProxy::All => true,
            NoProxy::Domain { suffix, sub_only, port: p } => {
                p.is_none_or(|p| p == port)
                    && match host.strip_suffix(suffix.as_str()) {
                        Some("") => !sub_only,
                        Some(rest) => rest.ends_with('.'),
                        None => false,
                    }
            }
            NoProxy::Net { addr, prefix, port: p } => {
                p.is_none_or(|p| p == port) && ip.is_some_and(|ip| in_net(ip, *addr, *prefix))
            }
        })
    }
}

fn bare_host(host: &str) -> &str {
    host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host).trim_end_matches('.')
}

pub(crate) fn is_loopback(host: &str) -> bool {
    let host = bare_host(host);
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            Ipv4Addr::to_bits(a) & mask == Ipv4Addr::to_bits(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            Ipv6Addr::to_bits(a) & mask == Ipv6Addr::to_bits(b) & mask
        }
        _ => false,
    }
}

fn parse_no_proxy(entry: &str) -> Option<NoProxy> {
    if entry.is_empty() {
        return None;
    }
    if entry == "*" {
        return Some(NoProxy::All);
    }
    let net = |addr: IpAddr, prefix: Option<u8>, port| {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        (prefix <= max).then_some(NoProxy::Net { addr, prefix, port })
    };
    if let Some((addr, prefix)) = entry.split_once('/') {
        return net(bare_host(addr).parse().ok()?, Some(prefix.parse().ok()?), None);
    }
    if let Ok(addr) = bare_host(entry).parse() {
        return net(addr, None, None);
    }
    let (host, port) = match entry.rsplit_once(':') {
        Some((host, port)) => (host, Some(port.parse().ok()?)),
        None => (entry, None),
    };
    if let Ok(addr) = bare_host(host).parse() {
        return net(addr, None, port);
    }
    let stripped = host.strip_prefix('*').unwrap_or(host);
    let suffix = stripped.strip_prefix('.').unwrap_or(stripped);
    (!suffix.is_empty()).then(|| NoProxy::Domain {
        suffix: suffix.trim_end_matches('.').to_ascii_lowercase(),
        sub_only: host.starts_with("*.") || host.starts_with('.'),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> ProxyEnv {
        ProxyEnv::from_lookup(|name| vars.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned()))
    }

    #[test]
    fn variables() {
        let e = env(&[("HTTPS_PROXY", "http://p:1"), ("https_proxy", "")]);
        assert_eq!(e.https.as_deref(), Some("http://p:1"));
        assert_eq!(e.http, None);
        let e = env(&[("ALL_PROXY", "socks5://s:1"), ("http_proxy", "http://h:2")]);
        assert_eq!(e.https.as_deref(), Some("socks5://s:1"));
        assert_eq!(e.http.as_deref(), Some("http://h:2"));
    }

    #[test]
    fn no_proxy() {
        let e = env(&[(
            "NO_PROXY",
            "example.com, .sub.org,*.wild.net,10.0.0.0/8,fd00::/8,1.2.3.4,h.io:5000,[::2]:70,bad/x",
        )]);
        for (host, port, want) in [
            ("example.com", 443, true),
            ("EXAMPLE.com.", 443, true),
            ("a.example.com", 443, true),
            ("notexample.com", 443, false),
            ("sub.org", 443, false),
            ("x.sub.org", 443, true),
            ("wild.net", 443, false),
            ("a.b.wild.net", 443, true),
            ("10.200.0.1", 443, true),
            ("11.0.0.1", 443, false),
            ("[fd12::1]", 443, true),
            ("1.2.3.4", 1, true),
            ("1.2.3.5", 1, false),
            ("h.io", 5000, true),
            ("h.io", 443, false),
            ("[::2]", 70, true),
            ("localhost", 5000, true),
            ("127.0.0.9", 5000, true),
            ("[::1]", 5000, true),
        ] {
            assert_eq!(e.bypass(host, port), want, "{host}:{port}");
        }
        assert!(env(&[("no_proxy", "*")]).bypass("x.y", 1));
        assert!(!env(&[]).bypass("x.y", 1));
    }
}
