#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemProxy {
    pub http: Option<String>,
    pub https: Option<String>,
    pub exceptions: Vec<String>,
    pub script: Option<String>,
    pub problem: Option<String>,
}

pub fn is_proxy_exception(patterns: &[String], host: &str, port: u16) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|p| {
        if p == "<local>" {
            return !host.contains(['.', ':']);
        }
        let p = p.split_once("://").map_or(p.as_str(), |(_, rest)| rest);
        let (name, want) = match p.rsplit_once(':') {
            Some((name, n)) if !name.contains(':') || name.ends_with(']') => (name, n.parse::<u16>().ok()),
            _ => (p, None),
        };
        let name = name.trim_start_matches('[').trim_end_matches(']');
        want.is_none_or(|w| w == port) && matches(name.as_bytes(), host.as_bytes())
    })
}

fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star = None;
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            star = Some((p, t));
            p += 1;
        } else if pattern.get(p).is_some_and(|c| c.eq_ignore_ascii_case(&text[t])) {
            (p, t) = (p + 1, t + 1);
        } else if let Some((at, from)) = &mut star {
            *from += 1;
            (p, t) = (*at + 1, *from);
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

#[cfg(any(windows, test))]
impl SystemProxy {
    pub(crate) fn parse(proxies: &str, exceptions: &str) -> Self {
        let split = |s: &str| -> Vec<String> {
            let parts = s.split(|c: char| c == ';' || c == ',' || c.is_whitespace());
            parts.filter(|e| !e.is_empty()).map(str::to_owned).collect()
        };
        let (mut http, mut https, mut any, mut socks) = (None, None, None, None);
        for e in split(proxies) {
            let (kind, addr) = e.split_once('=').unwrap_or(("", &e));
            let url = |scheme| match addr.contains("://") {
                true => addr.to_owned(),
                false => format!("{scheme}://{addr}"),
            };
            match kind.to_ascii_lowercase().as_str() {
                "" => any.get_or_insert(url("http")),
                "http" => http.get_or_insert(url("http")),
                "https" => https.get_or_insert(url("http")),
                "socks" => socks.get_or_insert(url("socks5h")),
                _ => continue,
            };
        }
        let rest = any.or(socks);
        Self {
            http: http.or(rest.clone()),
            https: https.or(rest),
            exceptions: split(exceptions),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notation_of_windows() {
        let p = |s: &str| {
            let p = SystemProxy::parse(s, "");
            (p.http.unwrap_or_default(), p.https.unwrap_or_default())
        };
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(p("proxy:8080"), pair("http://proxy:8080", "http://proxy:8080"));
        assert_eq!(p("a:1;b:2"), pair("http://a:1", "http://a:1"));
        assert_eq!(p("http=a:1;https=http://b:2;ftp=c:3"), pair("http://a:1", "http://b:2"));
        assert_eq!(p("http=a:1;socks=s:2"), pair("http://a:1", "socks5h://s:2"));
        assert_eq!(p("socks=s:2"), pair("socks5h://s:2", "socks5h://s:2"));
        assert_eq!(p("ftp=c:3"), pair("", ""));
        assert_eq!(p(""), pair("", ""));
    }

    #[test]
    fn exceptions() {
        let e = SystemProxy::parse(
            "",
            "localhost;10.*;*.corp.com; <local>;192.168.*.1;h.io:5000;http://x.y;[::2];fd*:70;<-loopback>",
        )
        .exceptions;
        for (host, port, want) in [
            ("LocalHost", 1, true),
            ("10.1.2.3", 1, true),
            ("110.1.2.3", 1, false),
            ("a.corp.com", 1, true),
            ("a.b.corp.com.", 1, true),
            ("corp.com", 1, false),
            ("jira", 1, true),
            ("fe80::1", 1, false),
            ("192.168.7.1", 1, true),
            ("192.168.7.2", 1, false),
            ("h.io", 5000, true),
            ("h.io", 443, false),
            ("x.y", 443, true),
            ("::2", 443, true),
            ("fdx.example", 70, true),
            ("fdx.example", 71, false),
            ("example.org", 443, false),
        ] {
            assert_eq!(is_proxy_exception(&e, host, port), want, "{host}:{port}");
        }
        assert!(is_proxy_exception(&["*".to_owned()], "example.org", 443));
        assert!(!is_proxy_exception(&[], "jira", 443));
    }
}
