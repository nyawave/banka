mod ca;
mod config;
mod dial;
mod dns;
mod events;
mod gateway;
pub mod http;
mod link;
mod names;
pub mod policy;
mod proxy;
mod relay;
mod sniff;
mod stack;
mod stats;
#[cfg_attr(unix, path = "sys/unix.rs")]
#[cfg_attr(windows, path = "sys/windows.rs")]
mod sys;
mod throttle;
mod udp;

use std::future::Future;
use std::rc::Rc;

pub use ca::{CERT_FILE, Ca, CaError, KEY_FILE};
pub use config::{GatewayConfig, Limits};
pub use dns::{DnsConfig, ResolveError};
pub use events::{EventSink, PolicyEvent, Protocol};
pub use link::Link;
pub use policy::{PolicyConfig, PolicyHandle, Preset, Rule};
pub use proxy::{NoProxy, ProxyConfig, ProxyKind, ProxyUrl, ProxyUrlError};
pub use stats::{Stats, StatsSnapshot};
pub use sys::listen;
pub use throttle::Throttle;

use gateway::{Dispatcher, Gateway};
use stack::Driver;

pub const HOST_NAME: &str = "host.banka.internal";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid network configuration: {0}")]
    Config(&'static str),
}

/// Must be called on a tokio `current_thread` runtime with I/O and time enabled.
pub async fn run(
    link: impl Link + 'static,
    cfg: GatewayConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let unicast = |ip: std::net::Ipv4Addr| {
        !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
    };
    if !unicast(cfg.guest_ip) || !unicast(cfg.gateway_ip) || cfg.guest_ip == cfg.gateway_ip {
        return Err(Error::Config("guest and gateway need two different unicast addresses"));
    }
    if cfg.mtu < 1280 {
        return Err(Error::Config("the MTU must be at least 1280"));
    }
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let gateway = Gateway::new(cfg);
            let driver = Driver::new(link, gateway.shared.clone(), Rc::new(Dispatcher(gateway.clone())));
            let housekeeping = async {
                let mut tick = tokio::time::interval(events::FLUSH_INTERVAL);
                loop {
                    tick.tick().await;
                    gateway.housekeeping();
                }
            };
            tokio::select! {
                () = shutdown => {}
                () = driver.run() => {}
                () = housekeeping => {}
            }
            gateway.events.flush();
        })
        .await;
    Ok(())
}

fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    // Deprecated for its lack of post-quantum key exchange. The alternative needs a C toolchain
    // with cmake, which would complicate static builds.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    provider.into()
}
