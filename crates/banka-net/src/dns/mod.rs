mod resolver;
pub(crate) mod server;
pub(crate) mod wire;

pub use resolver::{DnsConfig, ResolveError};
pub(crate) use resolver::{PATIENCE, Resolver, both};
