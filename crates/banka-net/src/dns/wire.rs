use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const HEADER: usize = 12;
const EDNS_SIZE: u16 = 1232;

pub(crate) mod qtype {
    pub const A: u16 = 1;
    pub const SOA: u16 = 6;
    pub const CNAME: u16 = 5;
    pub const PTR: u16 = 12;
    pub const AAAA: u16 = 28;
    pub const OPT: u16 = 41;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const FIRST_META: u16 = 249;
    pub const ANY: u16 = 255;
}

pub(crate) mod rcode {
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;
}

const CLASS_IN: u16 = 1;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = usize::from(*msg.get(at)?);
        match len {
            0 => {
                return Some((out, end.unwrap_or(at + 1)));
            }
            1..=63 => {
                let label = msg.get(at + 1..at + 1 + len)?;
                if !out.is_empty() {
                    out.push('.');
                }
                out.extend(label.iter().map(|b| match b {
                    b'-' | b'_' => char::from(*b),
                    b if b.is_ascii_alphanumeric() => char::from(b.to_ascii_lowercase()),
                    _ => '?',
                }));
                if out.len() > 254 {
                    return None;
                }
                at += 1 + len;
            }
            0xc0.. => {
                let target = usize::from(u16_at(msg, at)? & 0x3fff);
                end.get_or_insert(at + 2);
                jumps += 1;
                if jumps > 32 {
                    return None;
                }
                at = target;
            }
            _ => return None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Query {
    pub id: u16,
    pub recursion_desired: bool,
    pub name: String,
    pub qtype: u16,
    pub class_in: bool,
    question: Vec<u8>,
    edns: Option<u16>,
}

impl Query {
    pub fn parse(msg: &[u8]) -> Result<Self, Option<Vec<u8>>> {
        let header = msg.get(..HEADER).ok_or(None)?;
        if header[2] & 0x80 != 0 {
            return Err(None);
        }
        let fail = |code: u8| {
            let mut r = header.to_vec();
            r[2] = 0x80 | (header[2] & 0x79);
            r[3] = 0x80 | code;
            r[4..].fill(0);
            Some(r)
        };
        if header[2] & 0x78 != 0 {
            return Err(fail(rcode::NOTIMP));
        }
        let count = |at| u16_at(header, at).unwrap_or(0);
        if count(4) != 1 {
            return Err(fail(rcode::FORMERR));
        }
        let (name, at) = read_name(msg, HEADER).ok_or_else(|| fail(rcode::FORMERR))?;
        let qtype = u16_at(msg, at).ok_or_else(|| fail(rcode::FORMERR))?;
        let class = u16_at(msg, at + 2).ok_or_else(|| fail(rcode::FORMERR))?;
        let end = at + 4;
        let mut edns = None;
        if count(10) > 0 && msg.get(end) == Some(&0) && u16_at(msg, end + 1) == Some(qtype::OPT) {
            edns = u16_at(msg, end + 3);
        }
        Ok(Self {
            id: count(0),
            recursion_desired: header[2] & 1 != 0,
            name,
            qtype,
            class_in: class == CLASS_IN,
            question: msg[HEADER..end].to_vec(),
            edns,
        })
    }

    pub fn max_udp(&self) -> usize {
        usize::from(self.edns.unwrap_or(512).max(512))
    }

    fn header(&self, code: u8, answers: u16, additional: u16, truncated: bool) -> Vec<u8> {
        let mut r = Vec::with_capacity(HEADER + self.question.len() + 16 * usize::from(answers) + 64);
        r.extend(self.id.to_be_bytes());
        r.push(0x80 | u8::from(truncated) << 1 | u8::from(self.recursion_desired));
        r.push(0x80 | code);
        for n in [1, answers, 0, additional] {
            r.extend(n.to_be_bytes());
        }
        r.extend(&self.question);
        r
    }

    pub fn respond(&self, code: u8) -> Vec<u8> {
        self.respond_a(code, &[], 0, None)
    }

    pub fn respond_a(&self, code: u8, addrs: &[Ipv4Addr], ttl: u32, blocked: Option<&str>) -> Vec<u8> {
        let addrs = &addrs[..addrs.len().min(14)];
        let mut r = self.header(code, addrs.len() as u16, u16::from(self.edns.is_some()), false);
        for a in addrs {
            r.extend([0xc0, HEADER as u8, 0, qtype::A as u8, 0, CLASS_IN as u8]);
            r.extend(ttl.to_be_bytes());
            r.extend([0, 4]);
            r.extend(a.octets());
        }
        self.push_opt(&mut r, blocked);
        r
    }

    pub fn respond_ptr(&self, target: &str, ttl: u32) -> Vec<u8> {
        let mut r = self.header(rcode::NOERROR, 1, u16::from(self.edns.is_some()), false);
        r.extend([0xc0, HEADER as u8, 0, qtype::PTR as u8, 0, CLASS_IN as u8]);
        r.extend(ttl.to_be_bytes());
        let mut name = Vec::new();
        push_name(&mut name, target);
        r.extend((name.len() as u16).to_be_bytes());
        r.extend(name);
        self.push_opt(&mut r, None);
        r
    }

    pub fn truncated(&self) -> Vec<u8> {
        self.header(rcode::NOERROR, 0, 0, true)
    }

    fn push_opt(&self, r: &mut Vec<u8>, blocked: Option<&str>) {
        if self.edns.is_none() {
            return;
        }
        r.extend([0, 0, qtype::OPT as u8]);
        r.extend(EDNS_SIZE.to_be_bytes());
        r.extend([0; 4]);
        match blocked {
            None => r.extend([0, 0]),
            Some(text) => {
                const EXTENDED_ERROR: u16 = 15;
                const INFO_BLOCKED: u16 = 15;
                let text = &text.as_bytes()[..text.len().min(120)];
                let len = 2 + text.len() as u16;
                r.extend((len + 4).to_be_bytes());
                r.extend(EXTENDED_ERROR.to_be_bytes());
                r.extend(len.to_be_bytes());
                r.extend(INFO_BLOCKED.to_be_bytes());
                r.extend(text);
            }
        }
    }

    pub fn adopt(&self, mut response: Vec<u8>) -> Vec<u8> {
        if let Some(id) = response.get_mut(..2) {
            id.copy_from_slice(&self.id.to_be_bytes());
        }
        response
    }
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Answer,
    Authority,
}

#[cfg(any(windows, test))]
pub(crate) struct Message {
    bytes: Vec<u8>,
    question: String,
}

#[cfg(any(windows, test))]
impl Message {
    pub fn new(question: &str, qtype: u16, code: u8) -> Self {
        let mut bytes = vec![0, 0, 0x81, 0x80 | code, 0, 1, 0, 0, 0, 0, 0, 0];
        push_name(&mut bytes, question);
        bytes.extend(qtype.to_be_bytes());
        bytes.extend(CLASS_IN.to_be_bytes());
        Self { bytes, question: question.to_owned() }
    }

    /// Those of the authority section have to come last.
    pub fn record(&mut self, section: Section, owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Option<()> {
        let owner = owner.trim_end_matches('.');
        if owner.eq_ignore_ascii_case(&self.question) {
            self.bytes.extend([0xc0, HEADER as u8]);
        } else {
            push_text_name(&mut self.bytes, owner)?;
        }
        self.bytes.extend(rtype.to_be_bytes());
        self.bytes.extend(CLASS_IN.to_be_bytes());
        self.bytes.extend(ttl.to_be_bytes());
        self.bytes.extend(u16::try_from(data.len()).ok()?.to_be_bytes());
        self.bytes.extend(data);
        let at = if section == Section::Answer { 6 } else { 8 };
        let count = u16_at(&self.bytes, at)?.checked_add(1)?;
        self.bytes[at..at + 2].copy_from_slice(&count.to_be_bytes());
        Some(())
    }

    pub fn finish(self) -> Option<Vec<u8>> {
        (self.bytes.len() <= usize::from(u16::MAX)).then_some(self.bytes)
    }
}

#[cfg(any(windows, test))]
pub(crate) fn push_text_name(out: &mut Vec<u8>, name: &str) -> Option<()> {
    let start = out.len();
    let mut label = Vec::new();
    let mut push = |label: &mut Vec<u8>| {
        if label.len() > 63 {
            return None;
        }
        if !label.is_empty() {
            out.push(label.len() as u8);
            out.append(label);
        }
        Some(())
    };
    let mut bytes = name.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'.' => push(&mut label)?,
            b'\\' => {
                let c = bytes.next()?;
                if c.is_ascii_digit() {
                    let digits = [c, bytes.next()?, bytes.next()?];
                    label.push(std::str::from_utf8(&digits).ok()?.parse().ok()?);
                } else {
                    label.push(c);
                }
            }
            b => label.push(b),
        }
    }
    push(&mut label)?;
    out.push(0);
    (out.len() - start <= 255).then_some(())
}

pub(crate) fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(HEADER + name.len() + 2 + 4 + 11);
    q.extend(id.to_be_bytes());
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    push_name(&mut q, name);
    q.extend(qtype.to_be_bytes());
    q.extend(CLASS_IN.to_be_bytes());
    q.extend([0, 0, qtype::OPT as u8]);
    q.extend(EDNS_SIZE.to_be_bytes());
    q.extend([0; 6]);
    q
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Response {
    pub rcode: u8,
    pub truncated: bool,
    pub addrs: Vec<IpAddr>,
    pub ttl: Option<u32>,
}

pub(crate) fn is_response_to(msg: &[u8], id: u16, name: &str, want: u16) -> bool {
    let matches = || {
        let header = msg.get(..HEADER)?;
        let (qname, at) = read_name(msg, HEADER)?;
        Some(
            u16_at(header, 0)? == id
                && header[2] & 0x80 != 0
                && u16_at(header, 4)? == 1
                && qname == name
                && u16_at(msg, at)? == want,
        )
    };
    matches().unwrap_or(false)
}

pub(crate) fn parse_response(msg: &[u8], name: &str) -> Option<Response> {
    let header = msg.get(..HEADER)?;
    let (_, at) = read_name(msg, HEADER)?;
    let mut at = at + 4;
    let mut out =
        Response { rcode: header[3] & 0xf, truncated: header[2] & 2 != 0, addrs: Vec::new(), ttl: None };
    if out.truncated {
        return Some(out);
    }
    let answers = usize::from(u16_at(header, 6)?);
    let authority = usize::from(u16_at(header, 8)?);
    let mut owner = name.to_owned();
    for i in 0..answers + authority {
        let (rr_name, next) = read_name(msg, at)?;
        let rtype = u16_at(msg, next)?;
        let ttl = u32_at(msg, next + 4)?;
        let len = usize::from(u16_at(msg, next + 8)?);
        let start = next + 10;
        let data = msg.get(start..start + len)?;
        at = start + len;
        if i >= answers {
            // RFC 2308: the negative TTL is the lower one of the record and its MINIMUM field.
            if rtype == qtype::SOA && len >= 4 && out.addrs.is_empty() {
                let min = u32_at(data, len - 4)?;
                out.ttl = Some(ttl.min(min));
            }
            continue;
        }
        if rr_name != owner {
            continue;
        }
        let addr = match rtype {
            qtype::CNAME => {
                owner = read_name(msg, start)?.0;
                out.ttl = Some(out.ttl.map_or(ttl, |t| t.min(ttl)));
                continue;
            }
            qtype::A => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
            qtype::AAAA => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => continue,
        };
        out.ttl = Some(out.ttl.map_or(ttl, |t| t.min(ttl)));
        out.addrs.push(addr);
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(windows)]
    pub(crate) fn records(msg: &[u8]) -> std::collections::BTreeSet<(String, u16, Vec<u8>)> {
        let (_, at) = read_name(msg, HEADER).unwrap();
        let mut at = at + 4;
        let mut answer = || {
            let (owner, next) = read_name(msg, at)?;
            let rtype = u16_at(msg, next)?;
            let start = next + 10;
            let len = usize::from(u16_at(msg, next + 8)?);
            at = start + len;
            let skip = match rtype {
                qtype::CNAME | qtype::PTR | qtype::SOA | 2 => 0,
                15 => 2,
                33 => 6,
                _ => return Some((owner, rtype, msg[start..at].to_vec())),
            };
            let mut data = msg[start..start + skip].to_vec();
            let (name, mut end) = read_name(msg, start + skip)?;
            data.extend(name.bytes());
            if rtype == qtype::SOA {
                let (name, next) = read_name(msg, end)?;
                data.extend(name.bytes());
                end = next;
            }
            data.extend(&msg[end..at]);
            Some((owner, rtype, data))
        };
        (0..u16_at(msg, 6).unwrap()).map(|_| answer().unwrap()).collect()
    }

    fn rr(owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        push_name(&mut r, owner);
        r.extend(rtype.to_be_bytes());
        r.extend([0, 1]);
        r.extend(ttl.to_be_bytes());
        r.extend((data.len() as u16).to_be_bytes());
        r.extend(data);
        r
    }

    fn encoded(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        push_name(&mut v, name);
        v
    }

    #[test]
    fn query_round_trip() {
        let msg = build_query(7, "example.com", qtype::A);
        let q = Query::parse(&msg).unwrap();
        assert_eq!((q.id, q.name.as_str(), q.qtype, q.class_in), (7, "example.com", 1, true));
        assert_eq!(q.max_udp(), 1232);
        let r = q.respond_a(0, &[Ipv4Addr::new(1, 2, 3, 4)], 60, None);
        assert!(is_response_to(&r, 7, "example.com", qtype::A));
        assert!(!is_response_to(&r, 8, "example.com", qtype::A));
        assert!(!is_response_to(&r, 7, "example.org", qtype::A));
        let p = parse_response(&r, "example.com").unwrap();
        assert_eq!(p.addrs, [IpAddr::from([1, 2, 3, 4])]);
        assert_eq!(p.ttl, Some(60));
        let blocked = q.respond_a(3, &[], 0, Some("blocked by policy"));
        assert_eq!(parse_response(&blocked, "example.com").unwrap().rcode, 3);
    }

    #[test]
    fn messages_from_records() {
        let mut m = Message::new("a.com", qtype::A, rcode::NOERROR);
        let mut target = Vec::new();
        push_text_name(&mut target, "B.com").unwrap();
        m.record(Section::Answer, "A.com", qtype::CNAME, 300, &target).unwrap();
        m.record(Section::Answer, "b.com.", qtype::A, 20, &[1, 2, 3, 4]).unwrap();
        let m = m.finish().unwrap();
        assert!(is_response_to(&m, 0, "a.com", qtype::A));
        let r = parse_response(&m, "a.com").unwrap();
        assert_eq!((r.addrs, r.ttl), (vec![IpAddr::from([1, 2, 3, 4])], Some(20)));

        let mut m = Message::new("a.com", qtype::A, rcode::NXDOMAIN);
        m.record(Section::Authority, "com", qtype::SOA, 900, &[0, 0, 0, 0, 0, 30]).unwrap();
        let r = parse_response(&m.finish().unwrap(), "a.com").unwrap();
        assert_eq!((r.rcode, r.ttl), (rcode::NXDOMAIN, Some(30)));
    }

    #[test]
    fn names_in_presentation_form() {
        let wire = |name: &str| {
            let mut out = Vec::new();
            push_text_name(&mut out, name).map(|()| out)
        };
        assert_eq!(wire("ab.c."), Some(b"\x02ab\x01c\0".to_vec()));
        assert_eq!(wire(r"a\.b\009.c"), Some(b"\x04a.b\x09\x01c\0".to_vec()));
        assert_eq!(wire("."), Some(vec![0]));
        assert_eq!(wire(""), Some(vec![0]));
        for bad in [r"a\", r"a\25", r"a\999", &"x".repeat(64), &"x.".repeat(128)] {
            assert_eq!(wire(bad), None, "{bad}");
        }
    }

    #[test]
    fn follows_cname_chain_only() {
        let q = Query::parse(&build_query(1, "a.com", qtype::A)).unwrap();
        let mut r = q.header(0, 4, 0, false);
        r.extend(rr("a.com", qtype::CNAME, 300, &encoded("b.net")));
        r.extend(rr("evil.org", qtype::A, 5, &[6, 6, 6, 6]));
        r.extend(rr("B.net", qtype::A, 30, &[1, 1, 1, 1]));
        r.extend(rr("b.net", qtype::A, 60, &[1, 1, 1, 2]));
        let p = parse_response(&r, "a.com").unwrap();
        assert_eq!(p.addrs, [IpAddr::from([1, 1, 1, 1]), IpAddr::from([1, 1, 1, 2])]);
        assert_eq!(p.ttl, Some(30));
    }

    #[test]
    fn hostile_messages_do_not_panic() {
        let valid = build_query(1, "www.example.com", qtype::AAAA);
        for n in 0..valid.len() {
            let _ = Query::parse(&valid[..n]);
            let _ = parse_response(&valid[..n], "x");
        }
        let mut m = build_query(1, "a", qtype::A);
        m[HEADER] = 0xc0;
        m[HEADER + 1] = HEADER as u8;
        assert!(matches!(Query::parse(&m), Err(Some(_))));
        let mut seed = 1u32;
        let mut buf = valid.clone();
        for _ in 0..200_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = (seed >> 8) as usize % buf.len();
            buf[at] = (seed >> 24) as u8;
            if let Ok(q) = Query::parse(&buf) {
                let _ = q.respond(0);
            }
            let _ = parse_response(&buf, "www.example.com");
            let _ = is_response_to(&buf, 1, "www.example.com", 28);
            if seed.is_multiple_of(64) {
                buf.clone_from(&valid);
            }
        }
    }
}
