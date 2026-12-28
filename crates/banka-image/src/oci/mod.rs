mod client;
mod proxy;
mod reference;
mod types;

pub use client::{BlobReader, Client, Credentials, ResolvedImage};
pub use reference::{ParseReferenceError, Reference};
pub use types::{Descriptor, Manifest, Platform};

use crate::Digest;

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("access denied by {host}: {message}")]
    Denied { host: String, message: String },
    #[error("{what} not found in the registry")]
    NotFound { what: String },
    #[error("no image for {wanted} (available: {available})")]
    NoMatchingPlatform { wanted: String, available: String },
    #[error("{what} is corrupt: expected digest {expected}, got {actual}")]
    DigestMismatch { what: String, expected: Digest, actual: Digest },
    #[error("{0}")]
    Unsupported(String),
    #[error("the registry violates the protocol: {0}")]
    Protocol(String),
    #[error("{host} answered with HTTP status {status}{message}")]
    Status { host: String, status: u16, message: String, retry_after: Option<std::time::Duration> },
    #[error("cannot reach {host}: {source}")]
    Network {
        host: String,
        #[source]
        source: Box<ureq::Error>,
    },
    #[error("the TLS or proxy configuration is unusable: {0}")]
    Config(String),
    #[error("the pull was cancelled")]
    Cancelled,
}

impl RegistryError {
    fn is_transient(&self) -> bool {
        match self {
            Self::Status { status, .. } => matches!(status, 408 | 425 | 429 | 500 | 502..=504),
            Self::Network { source, .. } => match source.as_ref() {
                ureq::Error::Io(e) => {
                    // rustls reports certificate problems as InvalidData.
                    e.kind() != std::io::ErrorKind::InvalidData
                }
                ureq::Error::ConnectProxyFailed(reason) => {
                    !["401", "403", "405", "407"].iter().any(|s| reason.contains(s))
                }
                ureq::Error::Timeout(_)
                | ureq::Error::HostNotFound
                | ureq::Error::ConnectionFailed
                | ureq::Error::BodyStalled
                | ureq::Error::Protocol(_) => true,
                _ => false,
            },
            _ => false,
        }
    }
}
