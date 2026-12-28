use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;

use crate::HOST_NAME;
use crate::ca::Ca;
use crate::dns::DnsConfig;
use crate::events::EventSink;
use crate::http::Interceptor;
use crate::policy::PolicyHandle;
use crate::proxy::ProxyConfig;
use crate::stats::Stats;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub tcp_connections: usize,
    pub udp_flows: usize,
    pub dns_queries: usize,
    pub tcp_idle: Duration,
    pub udp_idle: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tcp_connections: 1024,
            udp_flows: 512,
            dns_queries: 256,
            tcp_idle: Duration::from_secs(4 * 3600),
            udp_idle: Duration::from_secs(120),
        }
    }
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub guest_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub gateway_mac: [u8; 6],
    pub guest_mac: Option<[u8; 6]>,
    pub mtu: u16,
    pub host_name: String,
    pub policy: PolicyHandle,
    pub events: Option<Rc<dyn EventSink>>,
    pub proxy: ProxyConfig,
    pub dns: DnsConfig,
    pub interceptor: Option<Rc<dyn Interceptor>>,
    pub ca: Option<Arc<Ca>>,
    pub extra_roots: Vec<CertificateDer<'static>>,
    pub sniff_ports: Vec<u16>,
    pub limits: Limits,
    pub stats: Arc<Stats>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            guest_ip: Ipv4Addr::new(100, 96, 0, 2),
            gateway_ip: Ipv4Addr::new(100, 96, 0, 1),
            gateway_mac: [0x02, 0xba, 0x6b, 0xa0, 0, 1],
            guest_mac: None,
            mtu: 65520,
            host_name: HOST_NAME.to_owned(),
            policy: PolicyHandle::default(),
            events: None,
            proxy: ProxyConfig::default(),
            dns: DnsConfig::default(),
            interceptor: None,
            ca: None,
            extra_roots: Vec::new(),
            sniff_ports: vec![80, 443],
            limits: Limits::default(),
            stats: Arc::default(),
        }
    }
}
