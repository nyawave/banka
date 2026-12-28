use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::{Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;

use super::io::LocalIo;
use super::{Body, BoxError, MAX_HEADERS};
use crate::dial::{DialError, Dialer, Guard, Target};
use crate::dns::{DnsConfig, Resolver};
use crate::policy::{Decision, Reason, normalize_name};
use crate::proxy::{ProxyConfig, ProxyUrl};

const TLS_TIMEOUT: Duration = Duration::from_secs(20);
const IDLE_TIMEOUT: Duration = Duration::from_secs(50);
const MAX_IDLE_PER_HOST: usize = 8;
const MAX_IDLE: usize = 64;
const SETTLE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct HttpError(pub(crate) Failure);

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error("{0}")]
    Dial(#[from] DialError),
    #[error("TLS handshake failed: {0}")]
    Tls(io::Error),
    #[error("request failed: {}", describe(.0))]
    Http(#[from] hyper::Error),
    #[error("bad request: {0}")]
    Request(&'static str),
}

fn describe(e: &hyper::Error) -> String {
    match std::error::Error::source(e) {
        Some(s) => format!("{e}: {s}"),
        None => e.to_string(),
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpClientConfig {
    pub proxy: ProxyConfig,
    pub dns: DnsConfig,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Peer {
    Origin { tls: bool, host: Rc<str>, port: u16 },
    Proxy(String, u16),
}

struct Idle {
    sender: SendRequest<Body>,
    since: Instant,
}

struct Inner {
    dialer: Rc<Dialer>,
    extra_roots: Vec<CertificateDer<'static>>,
    tls: OnceCell<TlsConnector>,
    pool: RefCell<HashMap<Peer, Vec<Idle>>>,
}

#[derive(Clone)]
pub struct HttpClient(Rc<Inner>);

impl HttpClient {
    pub fn new(cfg: HttpClientConfig) -> Self {
        let dialer = Dialer { proxy: cfg.proxy, resolver: Resolver::new(cfg.dns) };
        Self::with_dialer(Rc::new(dialer), cfg.extra_roots)
    }

    pub(crate) fn with_dialer(dialer: Rc<Dialer>, extra_roots: Vec<CertificateDer<'static>>) -> Self {
        Self(Rc::new(Inner { dialer, extra_roots, tls: OnceCell::new(), pool: RefCell::default() }))
    }

    /// Only for requests of the host's own code: the guest's network policy does not apply.
    pub async fn request(&self, mut req: Request<Body>) -> Result<Response<Body>, HttpError> {
        let bad = |what| HttpError(Failure::Request(what));
        let uri = req.uri().clone();
        let tls = match uri.scheme() {
            Some(s) if *s == Scheme::HTTPS => true,
            Some(s) if *s == Scheme::HTTP => false,
            _ => return Err(bad("the URI needs an http or https scheme")),
        };
        let authority = uri.authority().ok_or_else(|| bad("the URI has no host"))?;
        let host = authority.host().trim_start_matches('[').trim_end_matches(']');
        let host: Rc<str> = match host.parse::<IpAddr>() {
            Ok(ip) => ip.to_string().into(),
            Err(_) => normalize_name(host).ok_or_else(|| bad("invalid host name"))?.into(),
        };
        let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
        if !req.headers().contains_key(HOST) {
            let host = authority.as_str().rsplit('@').next().unwrap_or_default();
            let value = HeaderValue::from_str(host).map_err(|_| bad("invalid host"))?;
            req.headers_mut().insert(HOST, value);
        }
        let allow = |_| Decision { allow: true, reason: Reason::Unsupported("host request") };
        let proxy =
            if tls { None } else { self.0.dialer.proxy.plain_http(crate::proxy::HostRef::Name(&host), port) };
        match proxy {
            Some(p) => {
                let p = p.clone();
                self.send_via(&p, req).await
            }
            None => {
                *req.uri_mut() = origin_form(&uri);
                self.send(tls, &host, port, &[], &allow, req).await
            }
        }
        .map_err(HttpError)
    }

    pub(super) fn dialer(&self) -> &Dialer {
        &self.0.dialer
    }

    pub(super) async fn send(
        &self,
        tls: bool,
        host: &Rc<str>,
        port: u16,
        addrs: &[IpAddr],
        guard: Guard<'_>,
        req: Request<Body>,
    ) -> Result<Response<Body>, Failure> {
        let peer = Peer::Origin { tls, host: host.clone(), port };
        let (name, addrs) = match host.parse::<IpAddr>() {
            Ok(ip) => (None, vec![ip]),
            Err(_) => (Some(host.clone()), addrs.to_vec()),
        };
        let target = Target { name, addrs, port };
        self.exchange(peer, req, async || {
            let tcp = self.0.dialer.connect(&target, guard).await?;
            if !tls {
                return self.handshake(tcp).await;
            }
            let name =
                ServerName::try_from(host.to_string()).map_err(|_| Failure::Request("invalid host name"))?;
            let connector = self.0.tls.get_or_init(|| tls_connector(&self.0.extra_roots));
            match timeout(TLS_TIMEOUT, connector.connect(name, tcp)).await {
                Ok(Ok(s)) => self.handshake(LocalIo::lenient(s)).await,
                Ok(Err(e)) => Err(Failure::Tls(e)),
                Err(_) => Err(Failure::Dial(DialError::Timeout)),
            }
        })
        .await
    }

    pub(super) async fn send_via(
        &self,
        proxy: &ProxyUrl,
        mut req: Request<Body>,
    ) -> Result<Response<Body>, Failure> {
        if let Some(auth) = proxy.authorization() {
            let mut value =
                HeaderValue::from_str(&auth).map_err(|_| Failure::Request("invalid proxy credentials"))?;
            value.set_sensitive(true);
            req.headers_mut().insert(http::header::PROXY_AUTHORIZATION, value);
        }
        let peer = Peer::Proxy(proxy.host.clone(), proxy.port);
        self.exchange(peer, req, async || {
            let tcp = self.0.dialer.connect_proxy(proxy).await?;
            self.handshake(tcp).await
        })
        .await
    }

    async fn handshake<S>(&self, stream: S) -> Result<SendRequest<Body>, Failure>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, conn) = http1::Builder::new()
            .preserve_header_case(true)
            .max_headers(MAX_HEADERS)
            .handshake(TokioIo::new(stream))
            .await?;
        tokio::task::spawn_local(async move {
            if let Err(e) = conn.with_upgrades().await {
                tracing::debug!("upstream connection: {}", describe(&e));
            }
        });
        Ok(sender)
    }

    async fn exchange(
        &self,
        peer: Peer,
        mut req: Request<Body>,
        connect: impl AsyncFn() -> Result<SendRequest<Body>, Failure>,
    ) -> Result<Response<Body>, Failure> {
        fix_length(&mut req)?;
        // A pooled connection may turn out to be dead. If the request was not sent, or sending
        // it twice does no harm, start over.
        while let Some(mut sender) = self.take_idle(&peer) {
            let copy = replayable(&req);
            match sender.try_send_request(req).await {
                Ok(resp) => return Ok(self.finish(peer, sender, resp)),
                Err(mut e) => match e.take_message().or(copy) {
                    Some(r) => req = r,
                    None => return Err(e.into_error().into()),
                },
            }
        }
        let mut sender = connect().await?;
        let resp = sender.send_request(req).await?;
        Ok(self.finish(peer, sender, resp))
    }

    fn finish(&self, peer: Peer, sender: SendRequest<Body>, resp: Response<Incoming>) -> Response<Body> {
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            return resp.map(Body::from);
        }
        let release = Release { client: self.clone(), peer, sender };
        if http_body::Body::is_end_stream(resp.body()) {
            release.settle();
            return resp.map(|_| Body::empty());
        }
        resp.map(|body| Body::wrap(PooledBody { body, release: Some(release) }))
    }

    fn take_idle(&self, peer: &Peer) -> Option<SendRequest<Body>> {
        let mut pool = self.0.pool.borrow_mut();
        let list = pool.get_mut(peer)?;
        let found = loop {
            match list.pop() {
                Some(i) if i.sender.is_ready() && i.since.elapsed() < IDLE_TIMEOUT => {
                    break Some(i.sender);
                }
                Some(_) => {}
                None => break None,
            }
        };
        if list.is_empty() {
            pool.remove(peer);
        }
        found
    }

    fn put_idle(&self, peer: Peer, sender: SendRequest<Body>) {
        self.close_expired();
        let mut pool = self.0.pool.borrow_mut();
        if pool.values().map(Vec::len).sum::<usize>() >= MAX_IDLE {
            return;
        }
        let list = pool.entry(peer).or_default();
        if list.len() < MAX_IDLE_PER_HOST {
            list.push(Idle { sender, since: Instant::now() });
        }
    }

    pub(crate) fn close_expired(&self) {
        self.0.pool.borrow_mut().retain(|_, list| {
            list.retain(|i| !i.sender.is_closed() && i.since.elapsed() < IDLE_TIMEOUT);
            !list.is_empty()
        });
    }
}

fn origin_form(uri: &Uri) -> Uri {
    let path = uri.path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
    Uri::from(path)
}

fn fix_length(req: &mut Request<Body>) -> Result<(), Failure> {
    let Some(len) = req.body().known_len() else {
        return Ok(());
    };
    let headers = req.headers_mut();
    let framed = headers.remove(TRANSFER_ENCODING).is_some() | headers.contains_key(CONTENT_LENGTH);
    if framed || len > 0 {
        headers.insert(CONTENT_LENGTH, len.into());
    }
    Ok(())
}

fn replayable(req: &Request<Body>) -> Option<Request<Body>> {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe || req.body().known_len() != Some(0) {
        return None;
    }
    let mut copy = Request::new(Body::empty());
    *copy.method_mut() = req.method().clone();
    *copy.uri_mut() = req.uri().clone();
    *copy.version_mut() = req.version();
    *copy.headers_mut() = req.headers().clone();
    *copy.extensions_mut() = req.extensions().clone();
    Some(copy)
}

fn native_roots() -> &'static [CertificateDer<'static>] {
    static ROOTS: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            tracing::debug!("loading root certificates: {e}");
        }
        let certs = native.certs;
        // The store of Windows has only a few of the public ones, it gets the others when they
        // are needed. Its own functions do that, but they block.
        #[cfg(windows)]
        let certs = [&certs, webpki_root_certs::TLS_SERVER_ROOT_CERTS].concat();
        certs
    })
}

pub fn load_native_roots() {
    native_roots();
}

fn tls_connector(extra: &[CertificateDer<'static>]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(native_roots().iter().cloned());
    if added == 0 {
        tracing::warn!("no system root certificates found, using the built-in Mozilla list");
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots.add_parsable_certificates(extra.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(crate::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

struct Release {
    client: HttpClient,
    peer: Peer,
    sender: SendRequest<Body>,
}

impl Release {
    fn settle(mut self) {
        tokio::task::spawn_local(async move {
            if let Ok(Ok(())) = timeout(SETTLE_TIMEOUT, self.sender.ready()).await {
                self.client.put_idle(self.peer, self.sender);
            }
        });
    }
}

struct PooledBody {
    body: Incoming,
    release: Option<Release>,
}

impl http_body::Body for PooledBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        match &frame {
            Some(Err(_)) => self.release = None,
            Some(Ok(_)) if !self.body.is_end_stream() => {}
            _ => {
                if let Some(r) = self.release.take() {
                    r.settle();
                }
            }
        }
        Poll::Ready(frame.map(|f| f.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    #[ignore = "changes settings of this machine, needs an administrator"]
    fn roots_of_the_machine() {
        let ca = crate::Ca::ephemeral().unwrap();
        let file = std::env::temp_dir().join(format!("banka-root-{}.pem", std::process::id()));
        std::fs::write(&file, ca.cert_pem()).unwrap();
        let certutil =
            |args: &[&str]| assert!(Command::new("certutil").args(args).status().unwrap().success());
        certutil(&["-addstore", "Root", file.to_str().unwrap()]);
        let start = std::time::Instant::now();
        println!("{} roots", rustls_native_certs::load_native_certs().certs.len());
        let roots = native_roots();
        println!("{} with the public ones after {:?}", roots.len(), start.elapsed());
        assert!(roots.contains(ca.cert_der()));
        let start = std::time::Instant::now();
        tls_connector(&[]);
        println!("connector after {:?}", start.elapsed());
        certutil(&["-delstore", "Root", "banka"]);
        std::fs::remove_file(file).unwrap();
    }
}
