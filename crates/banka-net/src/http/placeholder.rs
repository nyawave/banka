use std::fmt;
use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::future::LocalBoxFuture;
use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use zeroize::Zeroizing;

use super::interceptor::{Ctx, Interceptor, Outcome, Scope};
use super::{Body, BoxError, text_response};
use crate::policy::NamePattern;

const MIN_PLACEHOLDER: usize = 8;
const HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "private-token",
    "job-token",
    "x-auth-token",
];
const MAX_HEADER: usize = 256 * 1024;

#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(s: impl Into<String>) -> Self {
        Self(Zeroizing::new(s.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

type Provider = Rc<dyn Fn() -> LocalBoxFuture<'static, Result<SecretString, BoxError>>>;

#[derive(Clone)]
pub struct Secret {
    name: String,
    placeholder: String,
    hosts: Vec<NamePattern>,
    headers: Vec<HeaderName>,
    provider: Provider,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("name", &self.name)
            .field("placeholder", &self.placeholder)
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a placeholder needs at least {MIN_PLACEHOLDER} visible ASCII characters")]
pub struct BadPlaceholder;

impl Secret {
    pub fn fixed(
        name: impl Into<String>,
        placeholder: impl Into<String>,
        hosts: Vec<NamePattern>,
        value: SecretString,
    ) -> Result<Self, BadPlaceholder> {
        Self::with_provider(name, placeholder, hosts, move || {
            let value = value.clone();
            Box::pin(async move { Ok(value) })
        })
    }

    pub fn with_provider(
        name: impl Into<String>,
        placeholder: impl Into<String>,
        hosts: Vec<NamePattern>,
        provider: impl Fn() -> LocalBoxFuture<'static, Result<SecretString, BoxError>> + 'static,
    ) -> Result<Self, BadPlaceholder> {
        let placeholder = placeholder.into();
        if placeholder.len() < MIN_PLACEHOLDER || !placeholder.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(BadPlaceholder);
        }
        Ok(Self { name: name.into(), placeholder, hosts, headers: Vec::new(), provider: Rc::new(provider) })
    }

    pub fn with_headers(mut self, headers: Vec<HeaderName>) -> Self {
        self.headers.extend(headers);
        self
    }

    fn may_be_in(&self, header: &HeaderName) -> bool {
        HEADERS.contains(&header.as_str()) || self.headers.contains(header)
    }

    fn is_for(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.matches(host))
    }
}

#[derive(Default)]
pub struct Inserted(Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>);

impl Inserted {
    pub fn add(&mut self, secret: &[u8], placeholder: &[u8]) {
        if !secret.is_empty() {
            self.0.push((Zeroizing::new(secret.to_vec()), placeholder.to_vec()));
        }
    }

    pub fn remove_from(&self, headers: &mut HeaderMap) {
        for (secret, placeholder) in &self.0 {
            for value in headers.values_mut() {
                if find(value.as_bytes(), secret).is_none() {
                    continue;
                }
                let clean = replace(value.as_bytes(), secret, placeholder).ok();
                let clean = clean.and_then(|c| HeaderValue::from_bytes(&c).ok());
                *value = clean.unwrap_or(HeaderValue::from_static(""));
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct PlaceholderInterceptor {
    secrets: Vec<Secret>,
    ports: Vec<u16>,
}

impl PlaceholderInterceptor {
    pub fn new(secrets: Vec<Secret>) -> Self {
        Self { secrets, ports: vec![443] }
    }

    pub fn with_ports(mut self, ports: Vec<u16>) -> Self {
        self.ports = ports;
        self
    }

    async fn rewrite(
        &self,
        host: &str,
        req: &mut Request<Body>,
    ) -> Result<Result<Inserted, Response<Body>>, BoxError> {
        let mut inserted = Inserted::default();
        for secret in self.secrets.iter().filter(|s| s.is_for(host)) {
            let marker = secret.placeholder.as_bytes();
            let used = req.headers().iter().any(|(name, value)| {
                secret.may_be_in(name)
                    && (find(value.as_bytes(), marker).is_some()
                        || (name == AUTHORIZATION
                            && basic(value).is_some_and(|c| find(&c, marker).is_some())))
            });
            if !used {
                continue;
            }
            if req.method() == Method::TRACE {
                // The server would echo the secret back.
                return Ok(Err(text_response(StatusCode::METHOD_NOT_ALLOWED, "TRACE is not allowed")));
            }
            let value = (secret.provider)()
                .await
                .map_err(|e| format!("no value for the secret {}: {e}", secret.name))?;
            inserted.add(value.expose().as_bytes(), marker);
            for (name, header) in req.headers_mut() {
                if !secret.may_be_in(name) {
                    continue;
                }
                let new = if find(header.as_bytes(), marker).is_some() {
                    replace(header.as_bytes(), marker, value.expose().as_bytes())?
                } else if name == AUTHORIZATION
                    && let Some(credentials) = basic(header)
                    && find(&credentials, marker).is_some()
                {
                    let plain = replace(&credentials, marker, value.expose().as_bytes())?;
                    let encoded = Zeroizing::new(BASE64.encode(&*plain));
                    inserted.add(encoded.as_bytes(), BASE64.encode(&*credentials).as_bytes());
                    Zeroizing::new(format!("Basic {}", *encoded).into_bytes())
                } else {
                    continue;
                };
                *header = HeaderValue::from_bytes(&new)
                    .map_err(|_| format!("the secret {} is not a valid header value", secret.name))?;
                header.set_sensitive(true);
            }
            tracing::debug!(host, secret = secret.name, "inserted secret");
        }
        Ok(Ok(inserted))
    }
}

fn basic(value: &HeaderValue) -> Option<Zeroizing<Vec<u8>>> {
    let v = value.as_bytes();
    let (scheme, rest) = v.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    BASE64.decode(rest.trim_ascii()).ok().map(Zeroizing::new)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn replace(mut text: &[u8], from: &[u8], to: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError> {
    // Reserving everything up front leaves no copies behind and bounds what the guest can cause.
    let len = text.len() + text.windows(from.len()).filter(|w| *w == from).count() * to.len();
    if len > MAX_HEADER {
        return Err("header too large after inserting a secret".into());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    while let Some(i) = find(text, from) {
        out.extend(&text[..i]);
        out.extend(to);
        text = &text[i + from.len()..];
    }
    out.extend(text);
    Ok(out)
}

impl Interceptor for PlaceholderInterceptor {
    fn intercepts(&self, host: &str, port: u16) -> bool {
        self.ports.contains(&port) && self.secrets.iter().any(|s| s.is_for(host))
    }

    fn on_request<'a>(
        &'a self,
        scope: Scope<'a>,
        mut req: Request<Body>,
    ) -> LocalBoxFuture<'a, Result<Outcome, BoxError>> {
        Box::pin(async move {
            Ok(match self.rewrite(scope.host, &mut req).await? {
                Err(resp) => Outcome::Respond(resp),
                Ok(inserted) => Outcome::Forward { req, ctx: Ctx::new(inserted) },
            })
        })
    }

    fn on_response<'a>(
        &'a self,
        _scope: Scope<'a>,
        mut ctx: Ctx,
        mut resp: Response<Body>,
    ) -> LocalBoxFuture<'a, Result<Response<Body>, BoxError>> {
        if let Some(inserted) = ctx.take::<Inserted>() {
            inserted.remove_from(resp.headers_mut());
        }
        Box::pin(async { Ok(resp) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARK: &str = "banka-placeholder-1";

    fn interceptor() -> PlaceholderInterceptor {
        let hosts = vec!["api.x.com".parse().unwrap(), "*.y.com".parse().unwrap()];
        PlaceholderInterceptor::new(vec![Secret::fixed("tok", MARK, hosts, "s3cret".into()).unwrap()])
    }

    async fn run(host: &str, method: Method, headers: &[(&str, &str)]) -> Result<Request<Body>, StatusCode> {
        let mut b = Request::builder().method(method);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(Body::empty()).unwrap();
        match interceptor().rewrite(host, &mut req).await.unwrap() {
            Ok(_) => Ok(req),
            Err(r) => Err(r.status()),
        }
    }

    #[tokio::test]
    async fn replaces_in_headers_for_credentials() {
        let basic = format!("Basic {}", BASE64.encode(format!("user:{MARK}")));
        let bearer = format!("Bearer {MARK}");
        let twice = format!("{MARK},{MARK}");
        let headers = [
            ("authorization", basic.as_str()),
            ("x-api-key", MARK),
            ("x-auth-token", bearer.as_str()),
            ("private-token", twice.as_str()),
            ("x-other", bearer.as_str()),
            ("access-control-request-headers", MARK),
            ("proxy-authorization", basic.as_str()),
        ];
        let r = run("api.x.com", Method::GET, &headers).await.unwrap();
        let h = r.headers();
        assert_eq!(h["authorization"], format!("Basic {}", BASE64.encode("user:s3cret")));
        assert!(h["authorization"].is_sensitive());
        assert_eq!(h["x-api-key"], "s3cret");
        assert_eq!(h["x-auth-token"], "Bearer s3cret");
        assert_eq!(h["private-token"], "s3cret,s3cret");
        assert_eq!(h["x-other"], bearer);
        assert_eq!(h["access-control-request-headers"], MARK);
        assert_eq!(h["proxy-authorization"], basic);
        assert!(!format!("{r:?}").contains("s3cret"));
    }

    #[tokio::test]
    async fn additional_headers() {
        let secret = Secret::fixed("tok", MARK, vec!["api.x.com".parse().unwrap()], "s3cret".into()).unwrap();
        let i = PlaceholderInterceptor::new(vec![secret.with_headers(vec!["x-key".parse().unwrap()])]);
        let mut req = Request::builder().header("X-Key", MARK).body(Body::empty()).unwrap();
        assert!(i.rewrite("api.x.com", &mut req).await.unwrap().is_ok());
        assert_eq!(req.headers()["x-key"], "s3cret");
    }

    #[tokio::test]
    async fn responses_are_cleaned() {
        let basic = format!("Basic {}", BASE64.encode(format!("user:{MARK}")));
        let mut req = Request::builder().header("authorization", &basic).body(Body::empty()).unwrap();
        let inserted = interceptor().rewrite("api.x.com", &mut req).await.unwrap().ok().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-echo", req.headers()["authorization"].clone());
        h.append("x-list", HeaderValue::from_static("a"));
        h.append("x-list", HeaderValue::from_static("b s3cret c"));
        inserted.remove_from(&mut h);
        assert_eq!(h["x-echo"], basic);
        assert_eq!(h.get_all("x-list").iter().nth(1).unwrap(), &format!("b {MARK} c"));
    }

    #[tokio::test]
    async fn only_for_matching_hosts() {
        let r = run("evil.com", Method::GET, &[("x-api-key", MARK)]).await.unwrap();
        assert_eq!(r.headers()["x-api-key"], MARK);
        let i = interceptor();
        assert!(i.intercepts("a.y.com", 443));
        assert!(!i.intercepts("a.y.com", 80));
        assert!(!i.intercepts("evil.com", 443));
        assert!(!format!("{i:?}").contains("s3cret"));
    }

    #[tokio::test]
    async fn trace_is_refused() {
        let e = run("api.x.com", Method::TRACE, &[("x-api-key", MARK)]).await.unwrap_err();
        assert_eq!(e, StatusCode::METHOD_NOT_ALLOWED);
        assert!(run("api.x.com", Method::TRACE, &[]).await.is_ok());
        assert!(run("api.x.com", Method::TRACE, &[("x-other", MARK)]).await.is_ok());
    }

    #[test]
    fn placeholder_quality() {
        assert!(Secret::fixed("x", "short", vec![], "v".into()).is_err());
        assert!(Secret::fixed("x", "with space in it", vec![], "v".into()).is_err());
    }
}
