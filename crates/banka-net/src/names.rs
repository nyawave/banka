use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::rc::Rc;

use lru::LruCache;

const MAX_ADDRS: usize = 16 * 1024;
const MAX_NAMES_PER_ADDR: usize = 8;
const MAX_SYNTHETIC: usize = 8 * 1024;
/// 198.18.0.0/15, reserved for benchmarks and therefore never a real destination.
const SYNTHETIC_BASE: u32 = Ipv4Addr::new(198, 18, 0, 0).to_bits();
const SYNTHETIC_LEN: u32 = 1 << 17;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    Unknown,
    Names(Vec<Rc<str>>),
    Synthetic(Rc<str>),
    Stale,
}

pub(crate) struct NameTable {
    addrs: LruCache<Ipv4Addr, Vec<Rc<str>>>,
    synthetic: LruCache<Ipv4Addr, Rc<str>>,
    synthetic_by_name: HashMap<Rc<str>, Ipv4Addr>,
    next: u32,
}

impl NameTable {
    pub fn new() -> Self {
        Self {
            addrs: LruCache::unbounded(),
            synthetic: LruCache::unbounded(),
            synthetic_by_name: HashMap::new(),
            next: 1,
        }
    }

    pub fn insert(&mut self, name: &Rc<str>, addrs: &[Ipv4Addr]) {
        for ip in addrs {
            let names = self.addrs.get_or_insert_mut(*ip, Vec::new);
            names.retain(|n| n != name);
            names.insert(0, name.clone());
            names.truncate(MAX_NAMES_PER_ADDR);
            if self.addrs.len() > MAX_ADDRS {
                self.addrs.pop_lru();
            }
        }
    }

    pub fn synthetic(&mut self, name: &Rc<str>) -> Ipv4Addr {
        if let Some(ip) = self.synthetic_by_name.get(name) {
            self.synthetic.promote(ip);
            return *ip;
        }
        if self.synthetic.len() >= MAX_SYNTHETIC
            && let Some((_, old)) = self.synthetic.pop_lru()
        {
            self.synthetic_by_name.remove(&old);
        }
        let ip = loop {
            let ip = Ipv4Addr::from_bits(SYNTHETIC_BASE + self.next);
            self.next = (self.next + 1) % SYNTHETIC_LEN;
            if ip.octets()[3] != 0 && !self.synthetic.contains(&ip) {
                break ip;
            }
        };
        self.synthetic.put(ip, name.clone());
        self.synthetic_by_name.insert(name.clone(), ip);
        ip
    }

    pub fn origin(&mut self, ip: Ipv4Addr) -> Origin {
        if ip.to_bits() & !(SYNTHETIC_LEN - 1) == SYNTHETIC_BASE {
            return match self.synthetic.get(&ip) {
                Some(n) => Origin::Synthetic(n.clone()),
                None => self.names(ip).unwrap_or(Origin::Stale),
            };
        }
        self.names(ip).unwrap_or(Origin::Unknown)
    }

    fn names(&mut self, ip: Ipv4Addr) -> Option<Origin> {
        self.addrs.get(&ip).map(|n| Origin::Names(n.clone()))
    }
}

impl Origin {
    pub fn is(&self, name: &str) -> bool {
        match self {
            Self::Names(l) => l.iter().any(|n| &**n == name),
            _ => false,
        }
    }

    pub fn names(&self) -> &[Rc<str>] {
        match self {
            Self::Names(l) => l,
            Self::Synthetic(n) => std::slice::from_ref(n),
            Self::Unknown | Self::Stale => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribution() {
        let mut t = NameTable::new();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        assert_eq!(t.origin(ip), Origin::Unknown);
        for i in 0..20 {
            t.insert(&format!("{i}.com").into(), &[ip]);
        }
        t.insert(&"19.com".into(), &[ip]);
        let o = t.origin(ip);
        assert_eq!(o.names().len(), MAX_NAMES_PER_ADDR);
        assert_eq!(&*o.names()[0], "19.com");
        assert!(o.is("13.com") && !o.is("1.com"));
    }

    #[test]
    fn synthetic_addresses_are_stable_and_bounded() {
        let mut t = NameTable::new();
        let a = t.synthetic(&"a.com".into());
        assert_eq!(a, t.synthetic(&"a.com".into()));
        assert_eq!(t.origin(a), Origin::Synthetic("a.com".into()));
        for i in 0..MAX_SYNTHETIC * 20 {
            t.synthetic(&format!("{i}.com").into());
            t.origin(a);
        }
        assert_eq!(t.synthetic.len(), MAX_SYNTHETIC);
        assert_eq!(t.synthetic_by_name.len(), MAX_SYNTHETIC);
        assert_eq!(t.origin(a), Origin::Synthetic("a.com".into()));
        assert_eq!(t.origin(Ipv4Addr::new(198, 19, 255, 255)).names().len(), 0);
    }
}
