use std::convert::Infallible;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;

use http::header::{
    CONNECTION, EXPECT, HOST, HeaderName, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRANSFER_ENCODING,
    UPGRADE,
};
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional_with_sizes};

use super::client::{Failure, HttpClient};
use super::interceptor::{Interceptor, Outcome, Scope};
use super::io::LocalIo;
use super::{Body, BoxError, MAX_HEADERS, text_response};
use crate::dial::{DialError, Target};
use crate::events::{Events, Protocol};
use crate::policy::PolicyHandle;
use crate::proxy::ProxyUrl;
use crate::sniff::host_of_authority;
use crate::stats::Stats;
use crate::throttle::Throttle;

const TUNNEL_BUFFER: usize = 64 * 1024;

pub(crate) enum Mode {
    Intercept { host: Rc<str>, addrs: Vec<IpAddr>, interceptor: Rc<dyn Interceptor> },
    PlainProxy(ProxyUrl),
}

pub(crate) struct Session {
    pub mode: Mode,
    pub port: u16,
    pub client: HttpClient,
    pub policy: PolicyHandle,
    pub events: Rc<Events>,
    pub stats: Arc<Stats>,
    pub warnings: Rc<Throttle>,
}

pub(crate) async fn serve(session: Session, io: impl AsyncRead + AsyncWrite + Unpin + 'static) {
    let session = Rc::new(session);
    let service = service_fn(|req| {
        let session = session.clone();
        async move { Ok::<_, Infallible>(session.handle(req).await) }
    });
    let result = http1::Builder::new()
        .preserve_header_case(true)
        .auto_date_header(false)
        .max_headers(MAX_HEADERS)
        .serve_connection(TokioIo::new(LocalIo::new(io)), service)
        .with_upgrades()
        .await;
    if let Err(e) = result {
        tracing::debug!("guest HTTP connection: {e}");
    }
}

impl Session {
    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        match self.forward(req).await {
            Ok(resp) => resp,
            Err(resp) => *resp,
        }
    }

    async fn forward(&self, mut req: Request<Incoming>) -> Result<Response<Body>, Box<Response<Body>>> {
        let reject = |status, text: &str| Err(Box::new(text_response(status, text)));
        if req.method() == Method::CONNECT {
            return reject(StatusCode::METHOD_NOT_ALLOWED, "CONNECT is not supported here");
        }
        let Ok(authority) = request_authority(&req) else {
            return reject(StatusCode::BAD_REQUEST, "missing or ambiguous Host header");
        };
        let name = host_of_authority(&authority);

        // A connection that was opened for one host must not carry requests for another one:
        // behind a shared front end they would end up there, and with them any secret.
        let host: Rc<str> = match (&self.mode, name) {
            (_, None) => return reject(StatusCode::BAD_REQUEST, "invalid host"),
            (Mode::Intercept { host, .. }, Some(n)) if n.as_deref() == Some(&**host) => host.clone(),
            (Mode::Intercept { .. }, _) => {
                return reject(StatusCode::MISDIRECTED_REQUEST, "the request is for a different host");
            }
            (Mode::PlainProxy(_), Some(Some(n))) => n.into(),
            (Mode::PlainProxy(_), Some(None)) => bare_host(&authority).into(),
        };
        // The proxy goes where the request says, not where the guest has connected to.
        let port = port_of(&authority);
        if matches!(self.mode, Mode::PlainProxy(_))
            && port.is_none_or(|p| p.unwrap_or(self.port) != self.port)
        {
            return reject(StatusCode::MISDIRECTED_REQUEST, "the request is for a different port");
        }
        let policy = self.policy.load();
        let decision = match host.parse::<IpAddr>() {
            Ok(ip) => policy.check_addr(ip, self.port),
            Err(_) => policy.check_name(&host, self.port),
        };
        self.events.record(&decision, Protocol::Tcp, &host, self.port, None);
        if !decision.allow {
            return Err(Box::new(blocked_response(&host, self.port, &decision.reason.to_string())));
        }

        let upgrade = upgrade_token(req.headers());
        let guest_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
        strip_hop_by_hop(req.headers_mut());
        req.headers_mut().remove(EXPECT);
        if let Some(u) = &upgrade {
            req.headers_mut().insert(CONNECTION, HeaderValue::from_static("upgrade"));
            req.headers_mut().insert(UPGRADE, u.clone());
        }
        *req.version_mut() = Version::HTTP_11;
        let path = req.uri().path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
        let req = req.map(Body::from);

        let mut resp = match &self.mode {
            Mode::Intercept { addrs, interceptor, .. } => {
                let mut req = req;
                *req.uri_mut() = Uri::from(path);
                Stats::inc(&self.stats.intercepted_requests);
                self.intercept(&host, addrs, &**interceptor, req).await
            }
            Mode::PlainProxy(proxy) => {
                let mut req = req;
                let ip = host.parse().ok();
                let target = Target {
                    name: ip.is_none().then(|| host.clone()),
                    addrs: ip.into_iter().collect(),
                    port: self.port,
                };
                let guard = |ip| policy.check_resolved(ip, self.port);
                if let Err(e) = self.client.dialer().vet(&target, &guard).await {
                    return Err(failure_response(&host, self.port, &Failure::Dial(e)));
                }
                let mut authority = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
                if self.port != 80 {
                    authority = format!("{authority}:{}", self.port);
                }
                let header = HeaderValue::from_str(&authority);
                let uri = Uri::builder().scheme(Scheme::HTTP).authority(authority).path_and_query(path);
                match (uri.build(), header) {
                    (Ok(u), Ok(h)) => {
                        *req.uri_mut() = u;
                        req.headers_mut().insert(HOST, h);
                    }
                    _ => return reject(StatusCode::BAD_REQUEST, "invalid host"),
                }
                self.client.send_via(proxy, req).await.map_err(|e| failure_response(&host, self.port, &e))
            }
        }?;

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let (Some(guest), Some(token)) = (guest_upgrade, resp.headers().get(UPGRADE).cloned()) else {
                return reject(StatusCode::BAD_GATEWAY, "unexpected protocol switch");
            };
            let upstream = hyper::upgrade::on(&mut resp);
            tokio::task::spawn_local(async move {
                let (Ok(guest), Ok(upstream)) = futures_util::join!(guest, upstream) else {
                    return;
                };
                let (mut a, mut b) = (TokioIo::new(guest), TokioIo::new(upstream));
                let _ = copy_bidirectional_with_sizes(&mut a, &mut b, TUNNEL_BUFFER, TUNNEL_BUFFER).await;
            });
            strip_hop_by_hop(resp.headers_mut());
            resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("upgrade"));
            resp.headers_mut().insert(UPGRADE, token);
            return Ok(resp.map(|_| Body::empty()));
        }
        strip_hop_by_hop(resp.headers_mut());
        Ok(resp)
    }

    async fn intercept(
        &self,
        host: &Rc<str>,
        addrs: &[IpAddr],
        interceptor: &dyn Interceptor,
        req: Request<Body>,
    ) -> Result<Response<Body>, Box<Response<Body>>> {
        let failed = |e: BoxError| {
            if self.warnings.permit() {
                tracing::warn!(host = &**host, "interceptor failed: {e}");
            }
            Box::new(text_response(StatusCode::BAD_GATEWAY, "the sandbox could not process this request"))
        };
        let scope = Scope { host, port: self.port, client: &self.client };
        let (req, ctx) = match interceptor.on_request(scope, req).await.map_err(failed)? {
            Outcome::Respond(resp) => return Ok(resp),
            Outcome::Forward { req, ctx } => (req, ctx),
        };
        let policy = self.policy.load();
        let guard = |ip| policy.check_resolved(ip, self.port);
        let resp = self
            .client
            .send(true, host, self.port, addrs, &guard, req)
            .await
            .map_err(|e| failure_response(host, self.port, &e))?;
        interceptor.on_response(scope, ctx, resp).await.map_err(failed)
    }
}

fn blocked_response(host: &str, port: u16, reason: &str) -> Response<Body> {
    text_response(
        StatusCode::FORBIDDEN,
        &format!("Blocked by the banka network policy: {host}:{port} ({reason})."),
    )
}

pub(crate) fn raw_response(status: StatusCode, text: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{text}\n",
        text.len() + 1
    )
    .into_bytes()
}

fn failure_response(host: &str, port: u16, e: &Failure) -> Box<Response<Body>> {
    tracing::debug!(host, port, "upstream request failed: {e}");
    Box::new(match e {
        Failure::Dial(DialError::Denied(d)) => blocked_response(host, port, &d.reason.to_string()),
        Failure::Dial(DialError::Timeout) => {
            text_response(StatusCode::GATEWAY_TIMEOUT, &format!("banka: {host}:{port}: {e}"))
        }
        _ => text_response(StatusCode::BAD_GATEWAY, &format!("banka: {host}:{port}: {e}")),
    })
}

fn request_authority<B>(req: &Request<B>) -> Result<String, ()> {
    let mut hosts = req.headers().get_all(HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(());
    }
    let header = match host {
        Some(h) => h.to_str().map_err(|_| ())?.trim(),
        None => "",
    };
    match req.uri().authority() {
        // Servers may look at either, so they have to agree.
        Some(a) if !header.is_empty() && !a.as_str().eq_ignore_ascii_case(header) => Err(()),
        Some(a) => Ok(a.as_str().to_owned()),
        None if header.is_empty() => Err(()),
        None => Ok(header.to_owned()),
    }
}

fn bare_host(authority: &str) -> String {
    match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default().to_owned(),
        None => authority.split(':').next().unwrap_or_default().to_owned(),
    }
}

fn port_of(authority: &str) -> Option<Option<u16>> {
    let rest = authority.rsplit_once(']').map_or(authority, |(_, rest)| rest);
    match rest.split_once(':') {
        Some((_, port)) => port.parse().ok().map(Some),
        None => Some(None),
    }
}

fn connection_tokens(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn upgrade_token(headers: &HeaderMap) -> Option<HeaderValue> {
    if !connection_tokens(headers).any(|t| t.eq_ignore_ascii_case("upgrade")) {
        return None;
    }
    // HTTP/2 would continue where nobody looks at the requests any more.
    headers.get(UPGRADE).filter(|v| !v.as_bytes().to_ascii_lowercase().starts_with(b"h2c")).cloned()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = connection_tokens(headers).filter_map(|t| t.parse().ok()).collect();
    for name in listed {
        // Framing stays in the hands of hyper, and TE: trailers makes it forward trailers.
        if name != TE && name != TRANSFER_ENCODING && name != http::header::CONTENT_LENGTH && name != HOST {
            headers.remove(name);
        }
    }
    let trailers = headers
        .get_all(TE)
        .iter()
        .any(|v| v.to_str().is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("trailers"))));
    for name in [CONNECTION, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, UPGRADE] {
        headers.remove(name);
    }
    for name in ["keep-alive", "proxy-connection"] {
        headers.remove(name);
    }
    if trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(uri: &str, hosts: &[&str]) -> Request<()> {
        let mut b = Request::builder().uri(uri);
        for h in hosts {
            b = b.header(HOST, *h);
        }
        b.body(()).unwrap()
    }

    #[test]
    fn authority() {
        assert_eq!(request_authority(&request("/x", &["a.com:1"])).unwrap(), "a.com:1");
        assert_eq!(request_authority(&request("http://a.com/x", &["a.com"])).unwrap(), "a.com");
        assert!(request_authority(&request("http://a.com/x", &["b.com"])).is_err());
        assert!(request_authority(&request("/", &["a.com", "a.com"])).is_err());
        assert!(request_authority(&request("/", &[])).is_err());
        assert_eq!(bare_host("[::1]:80"), "::1");
        assert_eq!(bare_host("1.2.3.4:80"), "1.2.3.4");
        for (authority, port) in [("a.com", Some(None)), ("[::1]", Some(None)), ("[::1]:8", Some(Some(8)))] {
            assert_eq!(port_of(authority), port, "{authority}");
        }
        assert_eq!(port_of("a.com:81"), Some(Some(81)));
        for bad in ["a.com:", "a.com:x", "a.com:80:81", "a.com:65536"] {
            assert_eq!(port_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn hop_by_hop() {
        let mut h = HeaderMap::new();
        h.append(CONNECTION, HeaderValue::from_static("keep-alive, X-Internal"));
        h.append(CONNECTION, HeaderValue::from_static("Upgrade, content-length"));
        h.append(UPGRADE, HeaderValue::from_static("websocket"));
        h.append("x-internal", HeaderValue::from_static("1"));
        h.append("x-keep", HeaderValue::from_static("1"));
        h.append("content-length", HeaderValue::from_static("1"));
        h.append(TE, HeaderValue::from_static("gzip, trailers"));
        assert_eq!(upgrade_token(&h).unwrap(), "websocket");
        strip_hop_by_hop(&mut h);
        let mut names: Vec<_> = h.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["content-length", "te", "x-keep"]);
        h.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        h.insert(UPGRADE, HeaderValue::from_static("h2c"));
        assert_eq!(upgrade_token(&h), None);
    }
}
