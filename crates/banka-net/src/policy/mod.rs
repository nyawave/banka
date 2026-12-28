mod addr;
mod preset;
mod rule;

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

pub use addr::{IpNet, SpecialRange, canonical, classify};
#[cfg(windows)]
pub(crate) use addr::{Networks, is_this_host, own_networks};
pub use preset::balanced_rules;
pub use rule::{NamePattern, Pattern, Ports, Rule, RuleError, normalize_name};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Open,
    #[default]
    Balanced,
    Locked,
}

impl std::str::FromStr for Preset {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "open" => Ok(Self::Open),
            "balanced" => Ok(Self::Balanced),
            "locked" => Ok(Self::Locked),
            _ => Err(format!("unknown network preset {s:?} (expected open, balanced or locked)")),
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Balanced => "balanced",
            Self::Locked => "locked",
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub preset: Preset,
    pub allow: Vec<Rule>,
    pub deny: Vec<Rule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Rule(Rule),
    Preset(Preset),
    Special { addr: IpAddr, label: &'static str },
    HostService { port: u16 },
    Unsupported(&'static str),
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(r) => write!(f, "rule {r}"),
            Self::Preset(p) => write!(f, "{p} preset"),
            Self::Special { addr, label } => {
                write!(f, "{addr} is a blocked address ({label}); allow it explicitly with {addr}")
            }
            Self::HostService { port } => {
                write!(f, "host services need an explicit rule: host:{port}")
            }
            Self::Unsupported(what) => f.write_str(what),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    pub reason: Reason,
}

impl Decision {
    fn allow(reason: Reason) -> Self {
        Self { allow: true, reason }
    }

    pub(crate) fn deny(reason: Reason) -> Self {
        Self { allow: false, reason }
    }

    pub fn explicit(&self) -> bool {
        matches!(self.reason, Reason::Rule(_))
    }
}

/// Deny rules win over allow rules, and both over the preset. Special ranges (private, loopback,
/// metadata, ...) open up only to an allow rule for a network inside of the range, never to `*`.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    cfg: PolicyConfig,
}

impl From<PolicyConfig> for Policy {
    fn from(cfg: PolicyConfig) -> Self {
        Self { cfg }
    }
}

impl Policy {
    pub fn new(cfg: PolicyConfig) -> Self {
        cfg.into()
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.cfg
    }

    /// Checks a connection to a (normalized) host name. The address it resolves to must be
    /// checked separately with [`check_resolved`](Self::check_resolved).
    pub fn check_name(&self, name: &str, port: u16) -> Decision {
        let hit = |r: &&Rule| {
            r.ports.contains(port)
                && match &r.pattern {
                    Pattern::Any => true,
                    Pattern::Name(n) => n.matches(name),
                    Pattern::Net(_) | Pattern::Host => false,
                }
        };
        if let Some(r) = self.cfg.deny.iter().find(hit) {
            return Decision::deny(Reason::Rule(r.clone()));
        }
        if let Some(r) = self.cfg.allow.iter().find(hit) {
            return Decision::allow(Reason::Rule(r.clone()));
        }
        self.preset(name, Some(port))
    }

    pub fn check_lookup(&self, name: &str) -> Decision {
        let hit = |r: &&Rule| match &r.pattern {
            Pattern::Any => true,
            Pattern::Name(n) => n.matches(name),
            Pattern::Net(_) | Pattern::Host => false,
        };
        if let Some(r) = self.cfg.deny.iter().filter(|r| r.ports == Ports::ALL).find(hit) {
            return Decision::deny(Reason::Rule(r.clone()));
        }
        if let Some(r) = self.cfg.allow.iter().find(hit) {
            return Decision::allow(Reason::Rule(r.clone()));
        }
        self.preset(name, None)
    }

    fn preset(&self, name: &str, port: Option<u16>) -> Decision {
        let allow = match self.cfg.preset {
            Preset::Open => true,
            Preset::Balanced => preset::balanced_allows(name, port),
            Preset::Locked => false,
        };
        Decision { allow, reason: Reason::Preset(self.cfg.preset) }
    }

    pub fn check_addr(&self, ip: IpAddr, port: u16) -> Decision {
        match self.address_rules(ip, Some(port)) {
            Some(d) => d,
            None => {
                Decision { allow: self.cfg.preset == Preset::Open, reason: Reason::Preset(self.cfg.preset) }
            }
        }
    }

    pub fn check_resolved(&self, ip: IpAddr, port: u16) -> Decision {
        self.address_rules(ip, Some(port)).unwrap_or_else(|| Decision::allow(Reason::Preset(self.cfg.preset)))
    }

    pub fn check_resolved_any_port(&self, ip: IpAddr) -> Decision {
        self.address_rules(ip, None).unwrap_or_else(|| Decision::allow(Reason::Preset(self.cfg.preset)))
    }

    fn address_rules(&self, ip: IpAddr, port: Option<u16>) -> Option<Decision> {
        let ip = canonical(ip);
        let port_hit = |r: &Rule, deny: bool| match port {
            Some(p) => r.ports.contains(p),
            None => !deny || r.ports == Ports::ALL,
        };
        let deny = self.cfg.deny.iter().find(|r| {
            port_hit(r, true)
                && match &r.pattern {
                    Pattern::Any => true,
                    Pattern::Net(n) => n.contains(ip),
                    Pattern::Name(_) | Pattern::Host => false,
                }
        });
        if let Some(r) = deny {
            return Some(Decision::deny(Reason::Rule(r.clone())));
        }
        let special = classify(ip);
        let allow = self.cfg.allow.iter().find(|r| {
            port_hit(r, false)
                && match (&r.pattern, special) {
                    (Pattern::Any, None) => true,
                    (Pattern::Net(n), None) => n.contains(ip),
                    (Pattern::Net(n), Some(s)) => n.contains(ip) && n.prefix() >= s.net.prefix(),
                    _ => false,
                }
        });
        match (allow, special) {
            (Some(r), _) => Some(Decision::allow(Reason::Rule(r.clone()))),
            (None, Some(s)) => Some(Decision::deny(Reason::Special { addr: ip, label: s.label })),
            (None, None) => None,
        }
    }

    pub fn check_host(&self, port: u16) -> Decision {
        let hit = |deny: bool| {
            move |r: &&Rule| {
                r.ports.contains(port) && (r.pattern == Pattern::Host || (deny && r.pattern == Pattern::Any))
            }
        };
        if let Some(r) = self.cfg.deny.iter().find(hit(true)) {
            return Decision::deny(Reason::Rule(r.clone()));
        }
        match self.cfg.allow.iter().find(hit(false)) {
            Some(r) => Decision::allow(Reason::Rule(r.clone())),
            None => Decision::deny(Reason::HostService { port }),
        }
    }

    pub(crate) fn denies_names(&self) -> bool {
        self.cfg.deny.iter().any(|r| matches!(r.pattern, Pattern::Name(_)))
    }
}

#[derive(Clone, Debug, Default)]
pub struct PolicyHandle(Arc<RwLock<Arc<Policy>>>);

impl PolicyHandle {
    pub fn new(policy: impl Into<Policy>) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(policy.into()))))
    }

    pub fn load(&self) -> Arc<Policy> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn store(&self, policy: impl Into<Policy>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(preset: Preset, allow: &[&str], deny: &[&str]) -> Policy {
        let parse = |l: &[&str]| l.iter().map(|r| r.parse().unwrap()).collect();
        Policy::new(PolicyConfig { preset, allow: parse(allow), deny: parse(deny) })
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn presets() {
        let open = policy(Preset::Open, &[], &[]);
        assert!(open.check_name("anything.net", 1234).allow);
        assert!(open.check_addr(ip("8.8.8.8"), 53).allow);
        let balanced = policy(Preset::Balanced, &[], &[]);
        assert!(balanced.check_name("registry.npmjs.org", 443).allow);
        assert!(!balanced.check_name("registry.npmjs.org", 8080).allow);
        assert!(balanced.check_lookup("registry.npmjs.org").allow);
        assert!(!balanced.check_name("anything.net", 443).allow);
        assert!(!balanced.check_addr(ip("8.8.8.8"), 443).allow);
        let locked = policy(Preset::Locked, &["a.com:443"], &[]);
        assert!(!locked.check_name("registry.npmjs.org", 443).allow);
        assert!(locked.check_name("a.com", 443).allow);
        assert!(!locked.check_name("a.com", 80).allow);
        assert!(locked.check_lookup("a.com").allow);
        assert!(!locked.check_lookup("b.com").allow);
    }

    #[test]
    fn presets_have_names() {
        for (preset, name) in
            [(Preset::Open, "open"), (Preset::Balanced, "balanced"), (Preset::Locked, "locked")]
        {
            assert_eq!((name.parse(), preset.to_string()), (Ok(preset), name.to_owned()));
        }
        assert!("strict".parse::<Preset>().is_err());
    }

    #[test]
    fn rules_for_ports() {
        let p = policy(Preset::Locked, &["*:443", "1.2.3.4"], &["*:25"]);
        assert!(p.check_addr(ip("9.9.9.9"), 443).allow && p.check_name("a.com", 443).allow);
        assert!(!p.check_addr(ip("9.9.9.9"), 80).allow && !p.check_name("a.com", 80).allow);
        assert!(!p.check_addr(ip("10.0.0.1"), 443).allow);
        assert!(p.check_addr(ip("1.2.3.4"), 80).allow && !p.check_addr(ip("1.2.3.4"), 25).allow);
        assert!(p.check_resolved_any_port(ip("1.2.3.4")).allow);
        let none = policy(Preset::Open, &[], &["1.2.3.4"]);
        assert!(!none.check_resolved_any_port(ip("1.2.3.4")).allow);
    }

    #[test]
    fn deny_beats_allow_beats_preset() {
        let p = policy(Preset::Open, &["*.x.com", "1.2.3.0/24"], &["bad.x.com", "y.com:25", "1.2.3.4"]);
        assert!(p.check_name("good.x.com", 1).allow);
        assert!(!p.check_name("bad.x.com", 1).allow);
        assert!(!p.check_lookup("bad.x.com").allow);
        assert!(!p.check_name("y.com", 25).allow);
        assert!(p.check_name("y.com", 443).allow);
        assert!(p.check_lookup("y.com").allow);
        assert!(p.check_addr(ip("1.2.3.5"), 1).explicit());
        assert!(!p.check_addr(ip("1.2.3.4"), 1).allow);
        assert!(!p.check_resolved(ip("::ffff:1.2.3.4"), 1).allow);
    }

    #[test]
    fn special_ranges_need_a_contained_rule() {
        for preset in [Preset::Open, Preset::Balanced, Preset::Locked] {
            let p = policy(preset, &["*", "0.0.0.0/0", "::/0", "*.corp"], &[]);
            for a in ["10.0.0.1", "127.0.0.1", "169.254.169.254", "::1", "64:ff9b::a00:1", "100.64.0.1"] {
                assert!(!p.check_addr(ip(a), 443).allow, "{preset} {a}");
                assert!(!p.check_resolved(ip(a), 443).allow, "{preset} {a}");
                assert!(!p.check_resolved_any_port(ip(a)).allow, "{preset} {a}");
            }
            assert!(p.check_addr(ip("9.9.9.9"), 443).allow);
        }
        let p = policy(Preset::Locked, &["10.0.0.0/8:5432", "169.254.0.0/16", "127.0.0.1"], &["10.6.6.6"]);
        assert!(p.check_resolved(ip("10.1.1.1"), 5432).allow);
        assert!(p.check_resolved(ip("::ffff:10.1.1.1"), 5432).allow);
        assert!(p.check_resolved_any_port(ip("10.1.1.1")).allow);
        assert!(!p.check_resolved(ip("10.1.1.1"), 443).allow);
        assert!(!p.check_resolved(ip("10.6.6.6"), 5432).allow);
        assert!(p.check_addr(ip("169.254.1.1"), 1).allow);
        assert!(!p.check_addr(ip("169.254.169.254"), 80).allow);
        assert!(p.check_addr(ip("127.0.0.1"), 1).allow);
        assert!(!p.check_addr(ip("127.0.0.2"), 1).allow);
    }

    #[test]
    fn host_services_are_opt_in() {
        for preset in [Preset::Open, Preset::Balanced, Preset::Locked] {
            assert!(!policy(preset, &["*"], &[]).check_host(80).allow);
        }
        let p = policy(Preset::Open, &["host:11434", "host:8000-8010"], &["host:8005"]);
        assert!(p.check_host(11434).allow);
        assert!(p.check_host(8001).allow);
        assert!(!p.check_host(8005).allow);
        assert!(!p.check_host(22).allow);
        assert!(!policy(Preset::Open, &["host"], &["*"]).check_host(80).allow);
        assert!(policy(Preset::Open, &["host"], &["*:22"]).check_host(80).allow);
    }

    #[test]
    fn config_serde() {
        let json = r#"{"preset":"open","allow":["host:1"],"deny":["*.evil.com"]}"#;
        let cfg: PolicyConfig = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&cfg).unwrap(), json);
        assert!(serde_json::from_str::<PolicyConfig>(r#"{"alow":[]}"#).is_err());
        assert_eq!(serde_json::from_str::<PolicyConfig>("{}").unwrap(), PolicyConfig::default());
    }

    #[test]
    fn handle_swaps() {
        let h = PolicyHandle::new(PolicyConfig { preset: Preset::Open, ..Default::default() });
        let other = h.clone();
        assert!(h.load().check_name("a.b", 1).allow);
        other.store(PolicyConfig { preset: Preset::Locked, ..Default::default() });
        assert!(!h.load().check_name("a.b", 1).allow);
    }
}
