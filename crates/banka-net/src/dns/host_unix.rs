use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::time::SystemTime;

use super::{MAX_SERVERS, Server, mtime};

const RESOLV_CONF: &str = "/etc/resolv.conf";

pub(super) type Stamp = Option<SystemTime>;

pub(super) fn stamp() -> Stamp {
    mtime(RESOLV_CONF.as_ref())
}

pub(super) fn servers() -> Vec<Server> {
    let text = std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    parse_resolv_conf(&text).into_iter().map(Server::At).collect()
}

pub(super) fn hosts_path() -> PathBuf {
    "/etc/hosts".into()
}

fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = text
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next()? == "nameserver").then(|| words.next()).flatten()
        })
        .filter_map(parse_server)
        .take(MAX_SERVERS)
        .collect();
    if out.is_empty() {
        out.push((Ipv4Addr::LOCALHOST, 53).into());
    }
    out
}

fn parse_server(s: &str) -> Option<SocketAddr> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some((ip, 53).into());
    }
    let (ip, zone) = s.split_once('%')?;
    let ip: Ipv6Addr = ip.parse().ok()?;
    let index = zone.parse().ok().or_else(|| crate::sys::interface_index(zone))?;
    Some(SocketAddrV6::new(ip, 53, 0, index).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf() {
        let s = parse_resolv_conf("# x\nsearch a b\nnameserver 1.1.1.1\nnameserver ::1\nnameserver bad\n");
        assert_eq!(s, ["1.1.1.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()]);
        assert_eq!(parse_resolv_conf(""), ["127.0.0.1:53".parse().unwrap()]);
        assert!(matches!(parse_server("fe80::1%lo"), Some(SocketAddr::V6(a)) if a.scope_id() == 1));
    }
}
