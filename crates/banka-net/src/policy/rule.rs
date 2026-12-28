use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::addr::{IpNet, canonical};

const MAX_NAME: usize = 253;

pub fn normalize_name(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !name.split('.').all(label_ok) {
        return None;
    }
    // `1.2.3.4`, but also `127.1` or `2130706433`, which some resolvers accept as addresses.
    let last = name.rsplit('.').next()?;
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    if last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid network rule {input:?}: {reason}")]
pub struct RuleError {
    input: String,
    reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NamePattern(String);

impl NamePattern {
    pub fn matches(&self, name: &str) -> bool {
        let (pattern, deep) = match self.0.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (self.0.as_str(), false),
        };
        if !pattern.contains('*') {
            return match (deep, name.strip_suffix(pattern)) {
                (false, Some(head)) => head.is_empty(),
                (true, Some(head)) => head.len() > 1 && head.ends_with('.'),
                (_, None) => false,
            };
        }
        let mut want = pattern.rsplit('.');
        let mut have = name.rsplit('.');
        loop {
            match (want.next(), have.next()) {
                (Some(w), Some(h)) if label_matches(w, h) => {}
                (None, None) => return !deep,
                (None, Some(_)) => return deep,
                _ => return false,
            }
        }
    }
}

fn label_matches(pattern: &str, label: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == label,
        Some((head, tail)) => {
            label.len() > head.len() + tail.len() && label.starts_with(head) && label.ends_with(tail)
        }
    }
}

impl FromStr for NamePattern {
    type Err = RuleError;

    fn from_str(s: &str) -> Result<Self, RuleError> {
        let err = |reason| RuleError { input: s.to_owned(), reason };
        normalize_name(&s.replace('*', "x")).ok_or_else(|| err("not a host name"))?;
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.split('.').any(|l| l.matches('*').count() > 1) {
            return Err(err("more than one * in a label"));
        }
        if s.split('.').all(|l| l == "*") {
            return Err(err("at least one label must be literal"));
        }
        Ok(Self(s.to_ascii_lowercase()))
    }
}

impl fmt::Display for NamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<NamePattern> for String {
    fn from(p: NamePattern) -> Self {
        p.0
    }
}

impl TryFrom<String> for NamePattern {
    type Error = RuleError;
    fn try_from(s: String) -> Result<Self, RuleError> {
        s.parse()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Pattern {
    Any,
    Name(NamePattern),
    Net(IpNet),
    Host,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ports {
    first: u16,
    last: u16,
}

impl Ports {
    pub const ALL: Self = Self { first: 0, last: u16::MAX };

    pub fn contains(self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Rule {
    pub pattern: Pattern,
    pub ports: Ports,
}

impl FromStr for Rule {
    type Err = RuleError;

    fn from_str(input: &str) -> Result<Self, RuleError> {
        let err = |reason| RuleError { input: input.to_owned(), reason };
        let s = input.trim();
        let (dest, ports) = split_ports(s).map_err(err)?;
        let ports = match ports {
            None => Ports::ALL,
            Some(p) => parse_ports(p).ok_or_else(|| err("bad port"))?,
        };
        let pattern = match dest {
            "" => return Err(err("empty destination")),
            "*" => Pattern::Any,
            d if d.eq_ignore_ascii_case("host") || d.eq_ignore_ascii_case("localhost") => Pattern::Host,
            d if d.eq_ignore_ascii_case(crate::HOST_NAME) => Pattern::Host,
            d => match parse_net(d) {
                Some(net) => Pattern::Net(net.ok_or_else(|| err("bad network"))?),
                None => Pattern::Name(d.parse().map_err(|e: RuleError| err(e.reason))?),
            },
        };
        Ok(Self { pattern, ports })
    }
}

fn split_ports(s: &str) -> Result<(&str, Option<&str>), &'static str> {
    if let Some(rest) = s.strip_prefix('[') {
        let (inner, tail) = rest.split_once(']').ok_or("missing ]")?;
        return match tail.strip_prefix(':') {
            Some(p) => Ok((inner, Some(p))),
            None if tail.is_empty() => Ok((inner, None)),
            None => Err("unexpected text after ]"),
        };
    }
    match s.split_once(':') {
        Some((_, tail)) if tail.contains(':') => Ok((s, None)),
        Some((dest, ports)) => Ok((dest, Some(ports))),
        None => Ok((s, None)),
    }
}

fn parse_ports(s: &str) -> Option<Ports> {
    let digits = |s: &str| {
        if s.starts_with('+') { None } else { s.parse::<u16>().ok() }
    };
    let (first, last) = match s.split_once('-') {
        Some((a, b)) => (digits(a)?, digits(b)?),
        None if s == "*" => return Some(Ports::ALL),
        None => (digits(s)?, digits(s)?),
    };
    (first <= last).then_some(Ports { first, last })
}

fn parse_net(s: &str) -> Option<Option<IpNet>> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let Ok(addr) = addr.parse::<IpAddr>() else {
        return prefix.map(|_| None);
    };
    Some(match prefix {
        None => Some(IpNet::host(canonical(addr))),
        Some(p) => p.parse().ok().and_then(|p: u8| IpNet::new(addr, p)),
    })
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bare = self.ports == Ports::ALL;
        match &self.pattern {
            Pattern::Any => f.write_str("*")?,
            Pattern::Name(n) => write!(f, "{n}")?,
            Pattern::Net(n) if n.addr().is_ipv6() && !bare => write!(f, "[{n}]")?,
            Pattern::Net(n) => write!(f, "{n}")?,
            Pattern::Host => f.write_str("host")?,
        }
        match self.ports {
            _ if bare => Ok(()),
            Ports { first, last } if first == last => write!(f, ":{first}"),
            Ports { first, last } => write!(f, ":{first}-{last}"),
        }
    }
}

impl TryFrom<String> for Rule {
    type Error = RuleError;
    fn try_from(s: String) -> Result<Self, RuleError> {
        s.parse()
    }
}

impl From<Rule> for String {
    fn from(r: Rule) -> Self {
        r.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(p: &str, n: &str) -> bool {
        p.parse::<NamePattern>().unwrap().matches(n)
    }

    #[test]
    fn name_patterns() {
        assert!(matches("example.com", "example.com"));
        assert!(!matches("example.com", "www.example.com"));
        assert!(!matches("example.com", "notexample.com"));
        assert!(matches("*.example.com", "www.example.com"));
        assert!(matches("*.example.com", "a.b.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(!matches("*.example.com", "badexample.com"));
        assert!(!matches("*.example.com", ".example.com"));
        assert!(matches("bedrock.*.amazonaws.com", "bedrock.us-east-1.amazonaws.com"));
        assert!(!matches("bedrock.*.amazonaws.com", "bedrock.a.b.amazonaws.com"));
        assert!(!matches("bedrock.*.amazonaws.com", "x.bedrock.eu.amazonaws.com"));
        assert!(matches("*.s3.*.amazonaws.com", "a.b.s3.eu.amazonaws.com"));
        assert!(matches("Example.COM.", "example.com"));
        assert!(matches("*-ai.x.com", "eu-1-ai.x.com"));
        assert!(!matches("*-ai.x.com", "-ai.x.com"));
        assert!(!matches("*-ai.x.com", "a.b-ai.x.com"));
    }

    #[test]
    fn rules_round_trip() {
        for s in [
            "*",
            "*:22",
            "example.com",
            "example.com:443",
            "*.example.com:8000-9000",
            "10.0.0.0/8:5432",
            "1.2.3.4",
            "2001:db8::/32",
            "[2001:db8::/32]:443",
            "[::1]:80",
            "host:11434",
            "host",
        ] {
            let r: Rule = s.parse().unwrap();
            assert_eq!(r.to_string(), s);
            assert_eq!(serde_json::to_string(&r).unwrap(), format!("{s:?}"));
        }
        assert_eq!("host.banka.internal:80".parse::<Rule>().unwrap().to_string(), "host:80");
        assert_eq!("localhost:80".parse::<Rule>().unwrap().to_string(), "host:80");
        assert_eq!("10.1.2.3/8".parse::<Rule>().unwrap().to_string(), "10.0.0.0/8");
    }

    #[test]
    fn bad_rules() {
        for s in [
            "",
            ":80",
            "a..b",
            "example.com:",
            "example.com:99999",
            "example.com:5-1",
            "10.0.0.0/33",
            "foo/8",
            "*.*",
            "e*m*e.com",
            "[::1",
            "[::1]x",
            "a b",
            "300.1.1.1",
            "http://example.com",
        ] {
            assert!(s.parse::<Rule>().is_err(), "{s:?} must be rejected");
        }
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(normalize_name("GitHub.com.").as_deref(), Some("github.com"));
        assert_eq!(normalize_name("_dmarc.x.org").as_deref(), Some("_dmarc.x.org"));
        for bad in ["", ".", "..", "a..b", "1.2.3.4", "127.1", "0x7f000001", "a\0b", "ex ample", "é.com"] {
            assert_eq!(normalize_name(bad), None, "{bad:?}");
        }
        assert_eq!(normalize_name(&"a".repeat(64)), None);
        assert_eq!(normalize_name(&"a.".repeat(127)), Some("a.".repeat(126) + "a"));
        assert_eq!(normalize_name(&"a.".repeat(128)), None);
    }

    #[test]
    fn name_patterns_are_strings_in_serde() {
        let p: NamePattern = serde_json::from_str(r#""*.Example.com""#).unwrap();
        assert_eq!(serde_json::to_string(&p).unwrap(), r#""*.example.com""#);
        assert!(serde_json::from_str::<NamePattern>(r#""a b""#).is_err());
    }
}
