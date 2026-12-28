use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::policy::Decision;
use crate::stats::Stats;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
    Icmp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvent {
    pub time_ms: u64,
    pub allow: bool,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub addr: Option<IpAddr>,
    pub reason: String,
    pub count: u64,
}

pub trait EventSink {
    fn on_event(&self, event: &PolicyEvent);
}

impl<F: Fn(&PolicyEvent)> EventSink for F {
    fn on_event(&self, event: &PolicyEvent) {
        self(event);
    }
}

pub(crate) const FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const FORGET_AFTER: Duration = Duration::from_secs(300);
const BURST: Duration = Duration::from_secs(1);
const MAX_KEYS: usize = 2048;

type Key = (bool, Protocol, String, u16);

struct Pending {
    event: PolicyEvent,
    last: Instant,
}

pub(crate) struct Events {
    sink: Option<Rc<dyn EventSink>>,
    stats: Arc<Stats>,
    seen: RefCell<HashMap<Key, Pending>>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl Events {
    pub fn new(sink: Option<Rc<dyn EventSink>>, stats: Arc<Stats>) -> Self {
        Self { sink, stats, seen: RefCell::default() }
    }

    pub fn record(
        &self,
        decision: &Decision,
        protocol: Protocol,
        host: &str,
        port: u16,
        addr: Option<IpAddr>,
    ) {
        if !decision.allow {
            Stats::inc(&self.stats.denied);
            tracing::debug!(?protocol, host, port, reason = %decision.reason, "denied");
        }
        let Some(sink) = &self.sink else { return };
        let mut seen = self.seen.borrow_mut();
        if seen.len() >= MAX_KEYS {
            Self::report(&**sink, seen.values_mut());
            seen.clear();
        }
        match seen.entry((decision.allow, protocol, host.to_owned(), port)) {
            Entry::Occupied(mut e) => {
                let p = e.get_mut();
                p.event.count += 1;
                p.event.time_ms = now_ms();
                if p.last.elapsed() >= BURST {
                    Self::report(&**sink, std::iter::once(&mut *p));
                }
                p.last = Instant::now();
            }
            Entry::Vacant(e) => {
                let event = PolicyEvent {
                    time_ms: now_ms(),
                    allow: decision.allow,
                    protocol,
                    host: host.to_owned(),
                    port,
                    addr,
                    reason: decision.reason.to_string(),
                    count: 1,
                };
                sink.on_event(&event);
                e.insert(Pending { event: PolicyEvent { count: 0, ..event }, last: Instant::now() });
            }
        }
    }

    fn report<'a>(sink: &dyn EventSink, pending: impl Iterator<Item = &'a mut Pending>) {
        for p in pending.filter(|p| p.event.count > 0) {
            sink.on_event(&p.event);
            p.event.count = 0;
        }
    }

    pub fn flush(&self) {
        if let Some(sink) = &self.sink {
            let mut seen = self.seen.borrow_mut();
            Self::report(&**sink, seen.values_mut());
            seen.retain(|_, p| p.last.elapsed() < FORGET_AFTER);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Reason;

    #[tokio::test(start_paused = true)]
    async fn repeated_decisions_are_aggregated() {
        let got: Rc<RefCell<Vec<PolicyEvent>>> = Rc::default();
        let sink = got.clone();
        let events = Events::new(
            Some(Rc::new(move |e: &PolicyEvent| sink.borrow_mut().push(e.clone()))),
            Arc::default(),
        );
        let deny = Decision::deny(Reason::Unsupported("x"));
        for _ in 0..5 {
            events.record(&deny, Protocol::Tcp, "a.com", 443, None);
        }
        events.record(&deny, Protocol::Tcp, "b.com", 443, None);
        assert_eq!(got.borrow().len(), 2);
        events.flush();
        assert_eq!(got.borrow().len(), 3);
        assert_eq!(got.borrow()[2].count, 4);
        events.flush();
        assert_eq!(got.borrow().len(), 3);
        tokio::time::advance(BURST).await;
        events.record(&deny, Protocol::Tcp, "a.com", 443, None);
        assert_eq!((got.borrow().len(), got.borrow()[3].count), (4, 1));
        for i in 0..3 * MAX_KEYS {
            events.record(&deny, Protocol::Dns, &format!("{i}.com"), 0, None);
        }
        assert!(events.seen.borrow().len() <= MAX_KEYS);
        tokio::time::advance(FORGET_AFTER * 2).await;
        events.flush();
        assert!(events.seen.borrow().is_empty());
    }
}
