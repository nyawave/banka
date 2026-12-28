use std::io;
use std::path::PathBuf;
use std::ptr::null_mut;

use tokio::sync::oneshot;
use windows_sys::Win32::Foundation::{DNS_INFO_NO_RECORDS, DNS_REQUEST_PENDING};
use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_QUERY_BYPASS_CACHE, DNS_QUERY_REQUEST, DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT,
    DNS_QUERY_RESULTS_VERSION1, DNS_QUERY_STANDARD, DNS_QUERY_TREAT_AS_FQDN, DNS_RECORDW, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_AFSDB, DNS_TYPE_CNAME, DNS_TYPE_DNAME, DNS_TYPE_DNSKEY, DNS_TYPE_DS,
    DNS_TYPE_HINFO, DNS_TYPE_MX, DNS_TYPE_NAPTR, DNS_TYPE_NS, DNS_TYPE_PTR, DNS_TYPE_SOA, DNS_TYPE_SRV,
    DNS_TYPE_TEXT, DNS_TYPE_TLSA, DnsFree, DnsFreeRecordList, DnsQueryEx,
};
use windows_sys::core::PWSTR;

use super::Server;
use crate::dns::wire::{self, Message, Section, rcode};
use crate::policy::{Networks, own_networks};

const SSHFP: u16 = 44;
const SMIMEA: u16 = 53;
const CDS: u16 = 59;
const CDNSKEY: u16 = 60;
const OPENPGPKEY: u16 = 61;
const URI: u16 = 256;
const CAA: u16 = 257;

pub(super) type Stamp = Networks;

pub(super) fn stamp() -> Stamp {
    own_networks()
}

pub(super) fn servers() -> Vec<Server> {
    vec![Server::System]
}

pub(super) fn hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

struct Job {
    name: Vec<u16>,
    request: DNS_QUERY_REQUEST,
    result: DNS_QUERY_RESULT,
    question: (String, u16),
    done: oneshot::Sender<io::Result<Vec<u8>>>,
}

pub(super) async fn ask(name: &str, qtype: u16, fresh: bool) -> io::Result<Vec<u8>> {
    let (done, answer) = oneshot::channel();
    start(name, qtype, fresh, done);
    answer.await.unwrap_or_else(|_| Err(io::ErrorKind::Other.into()))
}

fn start(name: &str, qtype: u16, fresh: bool, done: oneshot::Sender<io::Result<Vec<u8>>>) {
    // For names of machines without a dot, the system tries the domains of this machine.
    let short = !name.contains('.') && matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA);
    let options = if short { DNS_QUERY_STANDARD } else { DNS_QUERY_TREAT_AS_FQDN };
    let options = options | if fresh { DNS_QUERY_BYPASS_CACHE } else { 0 };
    let job = Box::into_raw(Box::new(Job {
        name: name.encode_utf16().chain([0]).collect(),
        request: DNS_QUERY_REQUEST::default(),
        result: DNS_QUERY_RESULT { Version: DNS_QUERY_RESULTS_VERSION1, ..Default::default() },
        question: (name.to_owned(), qtype),
        done,
    }));
    // SAFETY: everything stays where it is until the job is done. That is when `finished` is
    // called, or right away if the request is not pending.
    unsafe {
        (*job).request = DNS_QUERY_REQUEST {
            Version: DNS_QUERY_REQUEST_VERSION1,
            QueryName: (*job).name.as_ptr(),
            QueryType: qtype,
            QueryOptions: options.into(),
            pQueryCompletionCallback: Some(finished),
            pQueryContext: job.cast(),
            ..Default::default()
        };
        let status = DnsQueryEx(&raw const (*job).request, &raw mut (*job).result, null_mut());
        if status != DNS_REQUEST_PENDING {
            (*job).result.QueryStatus = status;
            finish(job);
        }
    }
}

unsafe extern "system" fn finished(job: *const core::ffi::c_void, _: *mut DNS_QUERY_RESULT) {
    // SAFETY: the context that `start` has given away, once.
    unsafe { finish(job.cast_mut().cast()) };
}

/// # Safety
/// `job` must come from `start`, and the system must be done with it.
unsafe fn finish(job: *mut Job) {
    // SAFETY: created by `start` as a box; the records belong to us and are valid until freed.
    unsafe {
        let job = Box::from_raw(job);
        let records = job.result.pQueryRecords.cast::<DNS_RECORDW>();
        let (name, qtype) = &job.question;
        let code = match job.result.QueryStatus {
            // Windows 10 drops records of types that are new to it. That must not look as if
            // there were none, which is `DNS_INFO_NO_RECORDS`.
            0 if records.is_null() && !matches!(*qtype, DNS_TYPE_A | DNS_TYPE_AAAA) => {
                Err(io::ErrorKind::Unsupported.into())
            }
            0 | DNS_INFO_NO_RECORDS => Ok(rcode::NOERROR),
            s @ 9001..=9010 => Ok((s - 9000) as u8),
            s => Err(io::Error::from_raw_os_error(s)),
        };
        let message = code.and_then(|code| {
            message(name, *qtype, code, records).ok_or_else(|| io::ErrorKind::Unsupported.into())
        });
        if !records.is_null() {
            DnsFree(records.cast(), DnsFreeRecordList);
        }
        let _ = job.done.send(message);
    }
}

/// # Safety
/// `records` must be a list from the system, with texts in UTF-16.
unsafe fn message(name: &str, qtype: u16, code: u8, records: *const DNS_RECORDW) -> Option<Vec<u8>> {
    // SAFETY: a list that ends with null.
    let list = std::iter::successors(unsafe { records.as_ref() }, |r| unsafe { r.pNext.as_ref() });
    let mut m = Message::new(name, qtype, code);
    let mut first = true;
    for r in list {
        // SAFETY: the flags are always set.
        let section = match unsafe { r.Flags.DW } & 3 {
            1 => Section::Answer,
            2 => Section::Authority,
            _ => continue,
        };
        // SAFETY: names are null or strings that end with a zero, the data is valid for its type.
        let (owner, data) = unsafe { (text(r.pName), data(r)) };
        let data = match data {
            Some(d) => d,
            None if r.wType == qtype => return None,
            None => continue,
        };
        if std::mem::take(&mut first) && !name.contains('.') && owner.contains('.') {
            let mut target = Vec::new();
            wire::push_text_name(&mut target, &owner)?;
            m.record(Section::Answer, name, DNS_TYPE_CNAME, r.dwTtl, &target)?;
        }
        m.record(section, &owner, r.wType, r.dwTtl, &data)?;
    }
    m.finish()
}

/// # Safety
/// `s` must be null or point to a string that ends with a zero.
unsafe fn text(s: PWSTR) -> String {
    // SAFETY: guaranteed by the caller.
    if s.is_null() { String::new() } else { unsafe { banka_os::from_wide(s) } }
}

/// The data of a record as it is sent over the network, if we know how Windows represents it.
/// With a wrong guess, the guest would get to see pointers of ours.
///
/// # Safety
/// `r` must be from the system.
unsafe fn data(r: &DNS_RECORDW) -> Option<Vec<u8>> {
    // SAFETY: the type says which part of the union is valid.
    unsafe {
        let d = &r.Data;
        let name = |s| {
            let mut out = Vec::new();
            wire::push_text_name(&mut out, &text(s)).map(|()| out)
        };
        let bytes = |start: *const u8, len: u16| std::slice::from_raw_parts(start, len.into());
        let string = |s| {
            let t = text(s).into_bytes();
            let parts = if t.is_empty() { vec![&t[..]] } else { t.chunks(255).collect() };
            parts.iter().flat_map(|p| [&[p.len() as u8][..], p].concat()).collect::<Vec<u8>>()
        };
        Some(match r.wType {
            DNS_TYPE_A => d.A.IpAddress.to_ne_bytes().to_vec(),
            DNS_TYPE_NS | DNS_TYPE_CNAME | DNS_TYPE_PTR | DNS_TYPE_DNAME => name(d.PTR.pNameHost)?,
            DNS_TYPE_SOA => {
                let s = d.SOA;
                let numbers = [s.dwSerialNo, s.dwRefresh, s.dwRetry, s.dwExpire, s.dwDefaultTtl];
                let numbers = numbers.map(u32::to_be_bytes).concat();
                [name(s.pNamePrimaryServer)?, name(s.pNameAdministrator)?, numbers].concat()
            }
            DNS_TYPE_MX | DNS_TYPE_AFSDB => {
                [d.MX.wPreference.to_be_bytes().to_vec(), name(d.MX.pNameExchange)?].concat()
            }
            DNS_TYPE_SRV => {
                let s = d.SRV;
                let numbers = [s.wPriority, s.wWeight, s.wPort].map(u16::to_be_bytes).concat();
                [numbers, name(s.pNameTarget)?].concat()
            }
            DNS_TYPE_TEXT | DNS_TYPE_HINFO => {
                let list = (&raw const d.TXT.pStringArray).cast::<PWSTR>();
                (0..d.TXT.dwStringCount as usize).flat_map(|i| string(*list.add(i))).collect()
            }
            DNS_TYPE_NAPTR => {
                let n = d.NAPTR;
                let numbers = [n.wOrder, n.wPreference].map(u16::to_be_bytes).concat();
                let strings = [n.pFlags, n.pService, n.pRegularExpression].map(string).concat();
                [numbers, strings, name(n.pReplacement)?].concat()
            }
            DNS_TYPE_TLSA => {
                let t = &raw const d.TLSA;
                let len = (*t).bCertificateAssociationDataLength;
                let head = [(*t).bCertUsage, (*t).bSelector, (*t).bMatchingType];
                [&head, bytes((&raw const (*t).bCertificateAssociationData).cast(), len)].concat()
            }
            DNS_TYPE_DS => {
                let s = &raw const d.DS;
                let [a, b] = (*s).wKeyTag.to_be_bytes();
                let head = [a, b, (*s).chAlgorithm, (*s).chDigestType];
                [&head, bytes((&raw const (*s).Digest).cast(), (*s).wDigestLength)].concat()
            }
            DNS_TYPE_DNSKEY => {
                let k = &raw const d.DNSKEY;
                let [a, b] = (*k).wFlags.to_be_bytes();
                let head = [a, b, (*k).chProtocol, (*k).chAlgorithm];
                [&head, bytes((&raw const (*k).Key).cast(), (*k).wKeyLength)].concat()
            }
            DNS_TYPE_AAAA | SSHFP | SMIMEA | CDS | CDNSKEY | OPENPGPKEY | URI | CAA => {
                bytes((&raw const r.Data).cast(), r.wDataLength).to_vec()
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::process::Command;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::time::{Duration, Instant};

    use futures_util::future::join_all;

    use super::super::{DnsConfig, ResolveError, Resolver, ask as ask_server};
    use super::*;
    use crate::dns::wire::{Query, qtype};

    fn records(message: &[u8]) -> BTreeSet<(String, u16, Vec<u8>)> {
        wire::tests::records(message)
    }

    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn same_answers_as_from_a_server() {
        let server: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let mut failed = Vec::new();
        for (name, kind) in [
            ("one.one.one.one", qtype::A),
            ("one.one.one.one", qtype::AAAA),
            ("www.microsoft.com", qtype::CNAME),
            ("gmail.com", 15),
            ("google.com", 16),
            ("google.com", 257),
            ("google.com", 2),
            ("google.com", qtype::SOA),
            ("_xmpp-client._tcp.jabber.org", 33),
            ("_sip._udp.sip2sip.info", 33),
            ("sip2sip.info", 35),
            ("1.1.1.1.in-addr.arpa", qtype::PTR),
            ("_25._tcp.mail.ietf.org", 52),
            ("cloudflare.com", 48),
            ("cloudflare.com", 43),
            ("cloudflare.com", 99),
            ("ietf.org", 44),
            ("com", 43),
            ("cloudflare.com", 59),
            ("cloudflare.com", 60),
            ("this-does-not-exist.example.com", qtype::A),
            ("example.com", 33),
        ] {
            let want = ask_server(server, name, kind).await;
            let got = ask(name, kind, false).await;
            let show = |m: &io::Result<Vec<u8>>| match m {
                Ok(m) => format!("{} {:?}", m[3] & 0xf, records(m)),
                Err(e) => e.to_string(),
            };
            let (want, got) = (show(&want), show(&got));
            println!("{name} {kind}\n  {want}\n  {got}");
            if want != got && got != io::Error::from(io::ErrorKind::Unsupported).to_string() {
                failed.push((name, kind));
            }
        }
        assert!(failed.len() <= 2, "different: {failed:?}");
    }

    fn name_server(ip: &str) -> Arc<AtomicUsize> {
        let socket = UdpSocket::bind((ip, 53)).unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            let mut buf = [0; 1500];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
                let Ok(q) = Query::parse(&buf[..n]) else { continue };
                seen.fetch_add(1, Relaxed);
                let r = match q.name.as_str() {
                    n if n.starts_with("slow") => continue,
                    n if n.starts_with("missing") => q.respond(rcode::NXDOMAIN),
                    n if n.starts_with("broken") => q.respond(rcode::SERVFAIL),
                    _ if q.qtype != qtype::A => q.respond(rcode::NOERROR),
                    _ => q.respond_a(rcode::NOERROR, &[Ipv4Addr::new(10, 9, 8, 7)], 77, None),
                };
                socket.send_to(&r, from).unwrap();
            }
        });
        count
    }

    #[tokio::test]
    #[ignore = "changes settings of this machine, needs an administrator and the internet"]
    async fn rules_for_domains_apply() {
        let queries = name_server("127.0.0.53");
        let powershell = |script: &str| {
            let done = Command::new("powershell").args(["-NoProfile", "-Command", script]).status().unwrap();
            assert!(done.success());
        };
        powershell(
            "Add-DnsClientNrptRule -Namespace '.banka.test' -NameServers 127.0.0.53; Clear-DnsClientCache",
        );
        let test = async {
            let r = Resolver::new(DnsConfig::default());
            let look = async |name: &str| {
                let start = Instant::now();
                let (result, ttl) = r.lookup_v4(&Rc::from(name)).await;
                println!("{name}: {result:?} for {ttl:?} after {:?}", start.elapsed());
                (result.map(|a| a.to_vec()), ttl)
            };
            let (found, ttl) = look("a.banka.test").await;
            assert_eq!(found, Ok(vec![IpAddr::from([10, 9, 8, 7])]));
            assert!(ttl > Duration::from_secs(60) && ttl <= Duration::from_secs(77));
            assert_eq!(look("missing.banka.test").await.0, Err(ResolveError::NoSuchName));
            assert_eq!(look("broken.banka.test").await.0, Err(ResolveError::ServerFailure));
            assert_eq!(r.lookup_v6(&"a.banka.test".into()).await.0.unwrap().len(), 0);
            assert!(!look("example.com").await.0.unwrap().is_empty());
            assert_eq!(look("slow.banka.test").await.0, Err(ResolveError::Unreachable));
            assert!(!r.is_down());

            let slow = (0..200).map(|i| {
                let r = r.clone();
                async move { r.lookup_v4(&format!("slow{i}.banka.test").into()).await }
            });
            let slow = tokio::task::spawn_local(join_all(slow));
            tokio::time::sleep(Duration::from_millis(500)).await;
            for i in 0..10 {
                let start = Instant::now();
                assert!(look(&format!("quick{i}.banka.test")).await.0.is_ok());
                assert!(start.elapsed() < Duration::from_secs(2));
            }
            println!("{} questions", queries.load(Relaxed));
            slow.await.unwrap();
        };
        let local = tokio::task::LocalSet::new();
        local.run_until(test).await;
        powershell(
            "Get-DnsClientNrptRule | Where-Object Namespace -eq '.banka.test' | \
             Remove-DnsClientNrptRule -Force",
        );
    }

    #[tokio::test]
    async fn this_machine_has_names() {
        let start = Instant::now();
        for name in ["localhost", "wpad", "nothing.invalid"] {
            let answer = ask(name, qtype::A, false).await;
            println!("{name}: {answer:?} after {:?}", start.elapsed());
        }
    }
}
