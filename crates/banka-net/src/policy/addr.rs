use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = match addr {
            IpAddr::V4(a) if prefix <= 32 => IpAddr::V4(Ipv4Addr::from_bits(a.to_bits() & mask4(prefix))),
            IpAddr::V6(a) if prefix <= 128 => IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() & mask6(prefix))),
            _ => return None,
        };
        Some(Self { addr, prefix })
    }

    pub fn host(addr: IpAddr) -> Self {
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Self { addr, prefix }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => a.to_bits() & mask4(self.prefix) == n.to_bits(),
            (IpAddr::V6(n), IpAddr::V6(a)) => a.to_bits() & mask6(self.prefix) == n.to_bits(),
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let full = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == full {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

const fn mask4(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p => u32::MAX << (32 - p),
    }
}

const fn mask6(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        p => u128::MAX << (128 - p),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecialRange {
    pub net: IpNet,
    pub label: &'static str,
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8, label: &'static str) -> SpecialRange {
    SpecialRange { net: IpNet { addr: IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix }, label }
}

const fn v6(hi: u32, prefix: u8, label: &'static str) -> SpecialRange {
    SpecialRange { net: IpNet { addr: IpAddr::V6(Ipv6Addr::from_bits((hi as u128) << 96)), prefix }, label }
}

// Narrow ranges come first: the first match decides which label is reported and how specific
// an allow rule has to be.
const SPECIAL_V4: &[SpecialRange] = &[
    v4(169, 254, 169, 254, 32, "cloud metadata"),
    v4(169, 254, 170, 2, 32, "cloud metadata"),
    v4(100, 100, 100, 200, 32, "cloud metadata"),
    v4(168, 63, 129, 16, 32, "cloud metadata"),
    v4(169, 254, 0, 0, 16, "link-local"),
    v4(127, 0, 0, 0, 8, "loopback"),
    v4(10, 0, 0, 0, 8, "private"),
    v4(172, 16, 0, 0, 12, "private"),
    v4(192, 168, 0, 0, 16, "private"),
    v4(100, 64, 0, 0, 10, "carrier-grade NAT"),
    v4(0, 0, 0, 0, 8, "unspecified"),
    v4(192, 0, 0, 0, 24, "reserved"),
    v4(192, 0, 2, 0, 24, "documentation"),
    v4(198, 51, 100, 0, 24, "documentation"),
    v4(203, 0, 113, 0, 24, "documentation"),
    v4(198, 18, 0, 0, 15, "benchmarking"),
    v4(224, 0, 0, 0, 4, "multicast"),
    v4(240, 0, 0, 0, 4, "reserved"),
];

const SPECIAL_V6: &[SpecialRange] = &[
    SpecialRange {
        net: IpNet { addr: IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)), prefix: 128 },
        label: "cloud metadata",
    },
    SpecialRange { net: IpNet { addr: IpAddr::V6(Ipv6Addr::LOCALHOST), prefix: 128 }, label: "loopback" },
    SpecialRange {
        net: IpNet { addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED), prefix: 128 },
        label: "unspecified",
    },
    v6(0xfe80_0000, 10, "link-local"),
    v6(0xfec0_0000, 10, "private"),
    v6(0xfc00_0000, 7, "private"),
    v6(0xff00_0000, 8, "multicast"),
    v6(0x2001_0000, 23, "reserved"),
    v6(0x2001_0db8, 32, "documentation"),
    v6(0x3fff_0000, 20, "documentation"),
];

pub fn canonical(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(a) = ip else { return ip };
    let bits = a.to_bits();
    let s = a.segments();
    if bits <= 1 {
        return ip;
    }
    let low = Ipv4Addr::from_bits(bits as u32);
    match s {
        [0, 0, 0, 0, 0, 0 | 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => IpAddr::V4(low),
        [0x2002, hi, lo, ..] => IpAddr::V4(Ipv4Addr::from_bits((u32::from(hi) << 16) | u32::from(lo))),
        _ => ip,
    }
}

pub fn classify(ip: IpAddr) -> Option<SpecialRange> {
    classify_among(ip, &own_networks())
}

fn classify_among(ip: IpAddr, own: &[(IpAddr, IpNet)]) -> Option<SpecialRange> {
    let table = if ip.is_ipv4() { SPECIAL_V4 } else { SPECIAL_V6 };
    if let Some(r) = table.iter().find(|r| r.net.contains(ip)) {
        return Some(*r);
    }
    if let IpAddr::V6(a) = ip
        && a.segments()[0] & 0xe000 != 0x2000
    {
        return Some(SpecialRange { net: IpNet::host(ip), label: "reserved" });
    }
    on_link(ip, own)
}

fn on_link(ip: IpAddr, nets: &[(IpAddr, IpNet)]) -> Option<SpecialRange> {
    if nets.iter().any(|(own, _)| *own == ip) {
        return Some(SpecialRange { net: IpNet::host(ip), label: "address of this host" });
    }
    // Neighbours are internal even if their addresses are not, which is normal with IPv6. The
    // narrowest network is what a rule has to be within.
    let nets = nets.iter().map(|(_, n)| *n).filter(|n| n.contains(ip));
    let net = nets.max_by_key(IpNet::prefix)?;
    Some(SpecialRange { net, label: "local network" })
}

/// Networks wider than this are not taken for local. VPNs use them to catch all traffic.
const MIN_LOCAL_PREFIX: (u8, u8) = (8, 32);
const OWN_REFRESH: Duration = Duration::from_secs(10);

pub(crate) type Networks = Arc<[(IpAddr, IpNet)]>;

/// Services that listen on `0.0.0.0` would be reachable through the host's own addresses even if
/// a firewall protects it from the outside.
pub(crate) fn own_networks() -> Networks {
    static CACHE: Mutex<Option<(Instant, Networks)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match &*cache {
        Some((at, nets)) if at.elapsed() < OWN_REFRESH => nets.clone(),
        _ => {
            let nets: Networks = interface_networks().into();
            *cache = Some((Instant::now(), nets.clone()));
            nets
        }
    }
}

#[cfg(windows)]
pub(crate) fn is_this_host(ip: IpAddr) -> bool {
    ip.is_loopback() || own_networks().iter().any(|(own, _)| *own == ip)
}

fn interface_networks() -> Vec<(IpAddr, IpNet)> {
    let network = |(ip, prefix): (IpAddr, Option<u8>)| {
        let min = if ip.is_ipv4() { MIN_LOCAL_PREFIX.0 } else { MIN_LOCAL_PREFIX.1 };
        let net = prefix.filter(|p| *p >= min).and_then(|p| IpNet::new(ip, p));
        (ip, net.unwrap_or(IpNet::host(ip)))
    };
    crate::sys::interface_addresses().into_iter().map(network).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(s: &str) -> Option<&'static str> {
        classify(canonical(s.parse().unwrap())).map(|r| r.label)
    }

    #[test]
    fn special_ranges() {
        for ip in [
            "10.1.2.3",
            "172.31.255.255",
            "192.168.0.1",
            "127.0.0.1",
            "127.255.0.1",
            "169.254.169.254",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "198.19.255.255",
            "168.63.129.16",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::a00:1",
            "2002:a00:1::1",
            "2002:7f00:1::",
            "2001:0:1:2::3",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "ff02::1",
            "2001:db8::1",
            "4000::1",
        ] {
            assert!(label(ip).is_some(), "{ip} must be special");
        }
        for ip in [
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "64:ff9b::101:101",
            "::ffff:1.1.1.1",
            "2002:101:101::1",
        ] {
            assert_eq!(label(ip), None, "{ip} must be public");
        }
    }

    #[test]
    fn net_contains_and_masks() {
        let n = IpNet::new("10.9.8.7".parse().unwrap(), 8).unwrap();
        assert_eq!(n.to_string(), "10.0.0.0/8");
        assert!(n.contains("10.255.0.1".parse().unwrap()));
        assert!(!n.contains("11.0.0.1".parse().unwrap()));
        assert!(!n.contains("::1".parse().unwrap()));
        let all = IpNet::new("0.0.0.0".parse().unwrap(), 0).unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        assert!(IpNet::new("1.2.3.4".parse().unwrap(), 33).is_none());
    }

    #[test]
    fn own_interfaces_are_listed() {
        let nets = interface_networks();
        let local = nets.iter().find(|(ip, _)| *ip == IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
        assert_eq!(local.1.to_string(), "127.0.0.0/8");
        assert_eq!(*own_networks(), nets[..]);
    }

    #[test]
    fn neighbours_are_internal() {
        let nets = [("2a01:db9:1:2::5", 64), ("198.99.7.5", 24), ("198.99.7.5", 28)]
            .map(|(ip, prefix)| (ip.parse().unwrap(), IpNet::new(ip.parse().unwrap(), prefix).unwrap()));
        let found =
            |ip: &str| classify_among(ip.parse().unwrap(), &nets).map(|r| (r.net.to_string(), r.label));
        let net = |n: &str| Some((n.to_owned(), "local network"));
        assert_eq!(found("2a01:db9:1:2:aaaa::1"), net("2a01:db9:1:2::/64"));
        assert_eq!(found("198.99.7.1"), net("198.99.7.0/28"));
        assert_eq!(found("198.99.7.99"), net("198.99.7.0/24"));
        assert_eq!(found("198.99.7.5").unwrap().1, "address of this host");
        assert_eq!(found("2a01:db9:1:3::1"), None);
        assert_eq!(found("198.99.8.1"), None);
    }
}
