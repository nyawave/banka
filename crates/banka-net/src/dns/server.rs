use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::ResolveError;
use super::wire::{Query, qtype, rcode};
use crate::events::Protocol;
use crate::gateway::Gateway;
use crate::policy::normalize_name;
use crate::proxy::{HostRef, Route};
use crate::stack::GuestStream;
use crate::stats::Stats;

const LOCAL_TTL: u32 = 60;
const PROXIED_LOOKUP: Duration = Duration::from_millis(1500);
const TCP_IDLE: Duration = Duration::from_secs(30);

enum Lookup {
    Found(Vec<Ipv4Addr>, u32),
    Failed(u8),
    Blocked(String),
}

pub(crate) async fn answer(gw: &Rc<Gateway>, msg: &[u8]) -> Option<(Query, Vec<u8>)> {
    let query = match Query::parse(msg) {
        Ok(q) => q,
        Err(response) => {
            Stats::inc(&gw.cfg.stats.dropped);
            let fallback = Query::parse(&super::wire::build_query(0, "invalid", qtype::A)).ok()?;
            return response.map(|r| (fallback, r));
        }
    };
    Stats::inc(&gw.cfg.stats.dns_queries);
    let response = respond(gw, &query).await;
    Some((query, response))
}

async fn respond(gw: &Rc<Gateway>, q: &Query) -> Vec<u8> {
    if !q.class_in || q.qtype == qtype::OPT || (q.qtype >= qtype::FIRST_META && q.qtype != qtype::ANY) {
        return q.respond(rcode::REFUSED);
    }
    let Some(name) = normalize_name(&q.name) else {
        return q.respond(if q.name.is_empty() { rcode::REFUSED } else { rcode::NXDOMAIN });
    };
    if let Some(local) = local_name(gw, q, &name) {
        return local;
    }
    let policy = gw.cfg.policy.load();
    let decision = policy.check_lookup(&name);
    if !decision.allow {
        if !name.ends_with(".arpa") {
            gw.events.record(&decision, Protocol::Dns, &name, 0, None);
        }
        let why = format!("blocked by banka network policy: {}", decision.reason);
        return q.respond_a(rcode::NXDOMAIN, &[], 0, Some(&why));
    }
    match q.qtype {
        qtype::A => match lookup(gw, &name.into()).await {
            Lookup::Found(addrs, ttl) => q.respond_a(rcode::NOERROR, &addrs, ttl, None),
            Lookup::Failed(code) => q.respond(code),
            Lookup::Blocked(why) => q.respond_a(rcode::NXDOMAIN, &[], 0, Some(&why)),
        },
        // No IPv6 towards the guest. The status has to agree with the one for A, though.
        qtype::AAAA => match lookup(gw, &name.into()).await {
            Lookup::Found(..) => q.respond(rcode::NOERROR),
            Lookup::Failed(code) => q.respond(code),
            Lookup::Blocked(why) => q.respond_a(rcode::NXDOMAIN, &[], 0, Some(&why)),
        },
        // Service bindings carry address hints that would bypass the attribution of addresses,
        // and keys for encrypted server names, which could not be checked.
        qtype::SVCB | qtype::HTTPS | qtype::ANY => q.respond(rcode::NOERROR),
        _ => match gw.dialer.resolver.forward(&name, q.qtype).await {
            Ok(r) => q.adopt(r),
            Err(_) => q.respond(rcode::SERVFAIL),
        },
    }
}

fn local_name(gw: &Gateway, q: &Query, name: &str) -> Option<Vec<u8>> {
    let addr = if name == gw.cfg.host_name {
        gw.cfg.gateway_ip
    } else if name == "localhost" || name.ends_with(".localhost") {
        Ipv4Addr::LOCALHOST
    } else {
        let [a, b, c, d] = gw.cfg.gateway_ip.octets();
        if name != format!("{d}.{c}.{b}.{a}.in-addr.arpa") {
            return None;
        }
        return Some(match q.qtype {
            qtype::PTR => q.respond_ptr(&gw.cfg.host_name, LOCAL_TTL),
            _ => q.respond(rcode::NOERROR),
        });
    };
    Some(match q.qtype {
        qtype::A => q.respond_a(rcode::NOERROR, &[addr], LOCAL_TTL, None),
        _ => q.respond(rcode::NOERROR),
    })
}

async fn lookup(gw: &Rc<Gateway>, name: &Rc<str>) -> Lookup {
    let resolver = &gw.dialer.resolver;
    let (proxy, host) = (&gw.dialer.proxy, HostRef::Name(name));
    let proxied = !matches!(proxy.route(host, 443), Route::Direct) || proxy.plain_http(host, 80).is_some();
    let stand_in = || Lookup::Found(vec![gw.names.borrow_mut().synthetic(name)], LOCAL_TTL);
    if proxied && resolver.is_down() {
        return stand_in();
    }
    let v4 = resolver.lookup_v4(name);
    let (result, ttl) = if proxied {
        match timeout(PROXIED_LOOKUP, v4).await {
            Ok(r) => r,
            Err(_) => return stand_in(),
        }
    } else {
        v4.await
    };
    let addrs = match result {
        Ok(a) => a,
        Err(_) if proxied => return stand_in(),
        Err(ResolveError::NoSuchName) => return Lookup::Failed(rcode::NXDOMAIN),
        Err(_) => return Lookup::Failed(rcode::SERVFAIL),
    };
    let (addrs, v6) = if addrs.is_empty() {
        match resolver.lookup_v6(name).await.0 {
            Ok(v6) => (v6, true),
            Err(_) => (addrs, false),
        }
    } else {
        let (resolver, name) = (resolver.clone(), name.clone());
        tokio::task::spawn_local(async move { resolver.lookup_v6(&name).await });
        (addrs, false)
    };
    if addrs.is_empty() {
        return Lookup::Found(Vec::new(), 0);
    }

    let policy = gw.cfg.policy.load();
    let mut denied = None;
    let ok: Vec<IpAddr> = addrs
        .iter()
        .copied()
        .filter(|ip| {
            let d = policy.check_resolved_any_port(*ip);
            let allow = d.allow;
            denied = (!allow).then_some((d, *ip)).or(denied.take());
            allow
        })
        .collect();
    if ok.is_empty()
        && let Some((d, ip)) = denied
    {
        gw.events.record(&d, Protocol::Dns, name, 0, Some(ip));
        return Lookup::Blocked(format!("blocked by banka network policy: {}", d.reason));
    }
    if v6 {
        return stand_in();
    }
    let v4: Vec<Ipv4Addr> = ok
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(a) => Some(*a),
            IpAddr::V6(_) => None,
        })
        .take(14)
        .collect();
    gw.names.borrow_mut().insert(name, &v4);
    Lookup::Found(v4, ttl.as_secs().clamp(1, 3600) as u32)
}

pub(crate) async fn serve_tcp(gw: Rc<Gateway>, mut s: GuestStream) {
    let mut run = async || -> io::Result<()> {
        loop {
            let mut len = [0; 2];
            match timeout(TCP_IDLE, s.read(&mut len[..1])).await?? {
                0 => return Ok(()),
                _ => s.read_exact(&mut len[1..]).await?,
            };
            let mut msg = vec![0; usize::from(u16::from_be_bytes(len))];
            timeout(TCP_IDLE, s.read_exact(&mut msg)).await??;
            let Some((_, mut response)) = answer(&gw, &msg).await else {
                return Ok(());
            };
            response.truncate(usize::from(u16::MAX));
            let mut out = (response.len() as u16).to_be_bytes().to_vec();
            out.append(&mut response);
            s.write_all(&out).await?;
        }
    };
    if run().await.is_ok() {
        let _ = s.shutdown().await;
    }
}

pub(crate) async fn answer_udp(gw: &Rc<Gateway>, msg: &[u8], max_payload: usize) -> Option<Vec<u8>> {
    let (query, response) = answer(gw, msg).await?;
    let max = query.max_udp().min(max_payload);
    Some(if response.len() > max { query.truncated() } else { response })
}
