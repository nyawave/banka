use crate::policy::normalize_name;

pub(crate) const MAX_SNIFF: usize = 64 * 1024 - 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Sniffed {
    Partial,
    Tls(Option<String>),
    Http(Option<String>),
    Malformed(&'static str),
    Other,
}

const RECORD_HANDSHAKE: u8 = 22;

pub(crate) fn sniff(data: &[u8]) -> Sniffed {
    match data.first() {
        None => Sniffed::Partial,
        Some(&RECORD_HANDSHAKE) => sniff_tls(data),
        Some(_) => sniff_http(data),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn uint(&mut self, bytes: usize) -> Option<usize> {
        Some(self.take(bytes)?.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
    }

    fn field(&mut self, len_bytes: usize) -> Option<Reader<'a>> {
        let n = self.uint(len_bytes)?;
        self.take(n).map(Reader)
    }
}

fn sniff_tls(data: &[u8]) -> Sniffed {
    let mut hello = Vec::new();
    let mut records = Reader(data);
    loop {
        let header = records.take(5);
        let Some(&[kind, major, _, hi, lo]) = header else {
            let bad = records.0.first().is_some_and(|k| *k != RECORD_HANDSHAKE)
                || records.0.get(1).is_some_and(|v| *v != 3);
            return if bad { Sniffed::Malformed("bad TLS record") } else { Sniffed::Partial };
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if kind != RECORD_HANDSHAKE || major != 3 || len == 0 || len > 1 << 14 {
            return Sniffed::Malformed("bad TLS record");
        }
        let body = &records.0[..len.min(records.0.len())];
        hello.extend(body);
        if hello.first().is_some_and(|t| *t != 1) {
            return Sniffed::Malformed("not a ClientHello");
        }
        if hello.len() >= 4 {
            let want = 4 + (usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]));
            if want > MAX_SNIFF {
                return Sniffed::Malformed("ClientHello too large");
            }
            if hello.len() >= want {
                return match server_name(&hello[4..want]) {
                    Ok(name) => Sniffed::Tls(name),
                    Err(e) => Sniffed::Malformed(e),
                };
            }
        }
        if records.take(len).is_none() {
            return Sniffed::Partial;
        }
    }
}

fn server_name(hello: &[u8]) -> Result<Option<String>, &'static str> {
    const BAD: &str = "bad ClientHello";
    let mut r = Reader(hello);
    r.take(2 + 32).ok_or(BAD)?; // version, random
    r.field(1).ok_or(BAD)?; // session id
    r.field(2).ok_or(BAD)?; // cipher suites
    r.field(1).ok_or(BAD)?; // compression methods
    if r.0.is_empty() {
        return Ok(None);
    }
    let mut extensions = r.field(2).ok_or(BAD)?;
    let mut name = None;
    while !extensions.0.is_empty() {
        let kind = extensions.uint(2).ok_or(BAD)?;
        let mut body = extensions.field(2).ok_or(BAD)?;
        if kind != 0 {
            continue;
        }
        if name.is_some() {
            return Err("duplicate server name");
        }
        let mut list = body.field(2).ok_or(BAD)?;
        let kind = list.uint(1).ok_or(BAD)?;
        let host = list.field(2).ok_or(BAD)?;
        // Exactly one host_name entry; anything else could be read differently by the server.
        if kind != 0 || !list.0.is_empty() || !body.0.is_empty() {
            return Err("ambiguous server name");
        }
        let host = std::str::from_utf8(host.0).map_err(|_| "bad server name")?;
        if host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        name = Some(normalize_name(host).ok_or("bad server name")?);
    }
    Ok(name)
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn sniff_http(data: &[u8]) -> Sniffed {
    const MAX_METHOD: usize = 20;
    let method = data.iter().position(|b| !is_token(*b)).unwrap_or(data.len());
    if method > MAX_METHOD || (method < data.len() && (method == 0 || data[method] != b' ')) {
        return Sniffed::Other;
    }
    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        let first_line = data.windows(2).position(|w| w == b"\r\n");
        return match first_line {
            Some(n) if request_target(&data[..n]).is_none() => Sniffed::Other,
            _ => Sniffed::Partial,
        };
    };
    let mut lines = data[..end].split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let Some(target) = lines.next().and_then(request_target) else {
        return Sniffed::Other;
    };
    let mut host = None;
    for line in lines {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return Sniffed::Malformed("bad header line");
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().all(|b| is_token(*b)) {
            return Sniffed::Malformed("bad header name");
        }
        if name.eq_ignore_ascii_case(b"host") && host.replace(value.trim_ascii()).is_some() {
            return Sniffed::Malformed("duplicate Host header");
        }
    }
    let absolute = target
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case(b"http://"))
        .map(|_| target[7..].split(|b| b"/?#".contains(b)).next().unwrap_or_default());
    let Some(authority) = absolute.or(host).filter(|a| !a.is_empty()) else {
        return Sniffed::Http(None);
    };
    match std::str::from_utf8(authority).ok().and_then(host_of_authority) {
        Some(h) => Sniffed::Http(h),
        None => Sniffed::Malformed("bad host"),
    }
}

fn request_target(line: &[u8]) -> Option<&[u8]> {
    let mut parts = line.split(|b| *b == b' ');
    let (_, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    (parts.next().is_none() && version.starts_with(b"HTTP/1.")).then_some(target)
}

pub(crate) fn host_of_authority(a: &str) -> Option<Option<String>> {
    if let Some(rest) = a.strip_prefix('[') {
        let (ip, port) = rest.split_once(']')?;
        let port_ok = port.is_empty() || port.strip_prefix(':')?.bytes().all(|b| b.is_ascii_digit());
        return (port_ok && ip.parse::<std::net::Ipv6Addr>().is_ok()).then_some(None);
    }
    let host = match a.split_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => a,
    };
    if host.parse::<std::net::Ipv4Addr>().is_ok() { Some(None) } else { normalize_name(host).map(Some) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(name: &str) -> Vec<u8> {
        let config = rustls::ClientConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
        let mut c = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
        let mut out = Vec::new();
        c.write_tls(&mut out).unwrap();
        out
    }

    #[test]
    fn tls_sni() {
        let hello = client_hello("Api.GitHub.com");
        assert_eq!(sniff(&hello), Sniffed::Tls(Some("api.github.com".into())));
        for n in 0..hello.len() {
            assert_eq!(sniff(&hello[..n]), Sniffed::Partial, "prefix {n}");
        }
        assert_eq!(sniff(&client_hello("1.2.3.4")), Sniffed::Tls(None));
    }

    #[test]
    fn tls_fragmented_records() {
        let hello = client_hello("example.com");
        let body = &hello[5..];
        for size in [1, 3, 7, 100] {
            let mut split = Vec::new();
            for c in body.chunks(size) {
                split.extend([22, 3, 1]);
                split.extend((c.len() as u16).to_be_bytes());
                split.extend(c);
            }
            assert_eq!(sniff(&split), Sniffed::Tls(Some("example.com".into())), "size {size}");
        }
    }

    #[test]
    fn hostile_tls() {
        assert!(matches!(sniff(&[22, 9]), Sniffed::Malformed(_)));
        assert!(matches!(sniff(&[22, 3, 1, 0, 0]), Sniffed::Malformed(_)));
        assert!(matches!(sniff(&[22, 3, 1, 0, 4, 1, 0xff, 0, 0]), Sniffed::Malformed(_)));
        assert!(matches!(sniff(&[22, 3, 1, 0, 4, 2]), Sniffed::Malformed(_)));
        let hello = client_hello("example.com");
        let mut seed = 7u32;
        for _ in 0..100_000 {
            let mut h = hello.clone();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed >> 8) as usize % h.len();
                h[at] = (seed >> 24) as u8;
            }
            sniff(&h);
        }
    }

    #[test]
    fn http_host() {
        let http = |s: &str| sniff(s.as_bytes());
        let host = |s: &str| Sniffed::Http(Some(s.to_owned()));
        assert_eq!(http("GET / HTTP/1.1\r\nhOst:  Example.com:80 \r\n\r\n"), host("example.com"));
        assert_eq!(http("GET http://a.com/x HTTP/1.1\r\nHost: b.com\r\n\r\n"), host("a.com"));
        assert_eq!(http("GET / HTTP/1.0\r\n\r\n"), Sniffed::Http(None));
        assert_eq!(http("GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n"), Sniffed::Http(None));
        assert_eq!(http("GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), Sniffed::Http(None));
        for partial in ["G", "GET", "GET /", "GET / HTTP/1.1\r\n", "GET / HTTP/1.1\r\nHost: a.com\r\n"] {
            assert_eq!(http(partial), Sniffed::Partial, "{partial:?}");
        }
        for bad in [
            "GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : a.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a.com\r\n b.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a_@com\r\n\r\n",
            "GET http://user@a.com/ HTTP/1.1\r\n\r\n",
        ] {
            assert!(matches!(http(bad), Sniffed::Malformed(_)), "{bad:?}");
        }
        for other in ["SSH-2.0-OpenSSH_9.6\r\n", "\0\0", "EHLO example.com\r\n", "HELLO x y z\r\n"] {
            assert_eq!(http(other), Sniffed::Other, "{other:?}");
        }
    }
}
