use std::{
    fmt,
    io::{self, Read},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use ureq::{
    Agent, Body, BodyReader,
    http::{Response, StatusCode, Uri, header},
    tls::{Certificate, RootCerts, TlsConfig},
};

use super::{
    Descriptor, Manifest, Platform, Reference, RegistryError,
    proxy::{ProxyEnv, is_loopback},
    types::{AnyManifest, MANIFEST_TYPES, select},
};
use crate::{Digest, Progress};

const MAX_JSON: u64 = 8 << 20;
const MAX_REDIRECTS: usize = 10;
const MAX_ATTEMPTS: u32 = 6;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
const REAL_PROGRESS: u64 = 1 << 20;
const USER_AGENT: &str = concat!("banka/", env!("CARGO_PKG_VERSION"));

type Result<T> = std::result::Result<T, RegistryError>;

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<hidden>")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedImage {
    pub digest: Digest,
    pub manifest: Manifest,
}

pub struct Client<'a> {
    repo: Repo,
    http: Http,
    credentials: Option<Credentials>,
    authorization: Mutex<Option<Arc<str>>>,
    cancelled: &'a AtomicBool,
    progress: &'a dyn Progress,
}

struct Repo {
    scheme: &'static str,
    host: String,
    name: String,
}

impl<'a> Client<'a> {
    pub fn new(
        reference: &Reference,
        credentials: Option<Credentials>,
        progress: &'a dyn Progress,
        cancelled: &'a AtomicBool,
    ) -> Result<Self> {
        let host = reference.api_host().to_owned();
        let name = host_of(&host).to_owned();
        Ok(Self {
            repo: Repo {
                scheme: if is_loopback(&name) { "http" } else { "https" },
                host,
                name: reference.repository().to_owned(),
            },
            http: Http::new()?,
            credentials,
            authorization: Mutex::new(None),
            cancelled,
            progress,
        })
    }

    pub fn resolve(&self, reference: &Reference, platform: &Platform) -> Result<ResolvedImage> {
        let mut target = match (reference.digest(), reference.tag()) {
            (Some(d), _) => ManifestId::Digest(*d),
            (None, tag) => ManifestId::Tag(tag.unwrap_or("latest").to_owned()),
        };
        for _ in 0..3 {
            let (body, digest) = self.manifest(&target)?;
            match AnyManifest::parse(&body)? {
                AnyManifest::Image(manifest) => return Ok(ResolvedImage { digest, manifest }),
                AnyManifest::Index(entries) => {
                    target = ManifestId::Digest(select(&entries, platform)?.digest);
                }
            }
        }
        Err(RegistryError::Protocol("image indexes are nested too deeply".into()))
    }

    fn manifest(&self, id: &ManifestId) -> Result<(Vec<u8>, Digest)> {
        let what = format!("manifest {id} of {}", self.repo.name);
        let url = self.url("manifests", id);
        let body = self.retry(|| {
            let response = self.get(&url, Some(MANIFEST_TYPES), None)?;
            let response = self.check(response, &what)?;
            self.read_small(response, MAX_JSON)
        })?;
        let actual = Digest::of(&body);
        if let ManifestId::Digest(expected) = id
            && *expected != actual
        {
            return Err(RegistryError::DigestMismatch { what, expected: *expected, actual });
        }
        Ok((body, actual))
    }

    pub fn small_blob(&self, blob: &Descriptor) -> Result<Vec<u8>> {
        if blob.size > MAX_JSON {
            return Err(RegistryError::Unsupported(format!(
                "blob {} is {} bytes, the limit is {MAX_JSON}",
                blob.digest, blob.size
            )));
        }
        let mut body = Vec::with_capacity(blob.size as usize);
        self.blob(blob).read_to_end(&mut body).map_err(|e| self.unwrap_io(e))?;
        let actual = Digest::of(&body);
        if actual != blob.digest {
            return Err(RegistryError::DigestMismatch { what: "blob".into(), expected: blob.digest, actual });
        }
        Ok(body)
    }

    /// Does **not** verify the digest.
    pub fn blob(&self, blob: &Descriptor) -> BlobReader<'_, 'a> {
        BlobReader {
            client: self,
            digest: blob.digest,
            url: self.url("blobs", &blob.digest),
            size: blob.size,
            offset: 0,
            body: None,
            attempts: 0,
            last_success: 0,
        }
    }

    fn unwrap_io(&self, e: io::Error) -> RegistryError {
        e.downcast().unwrap_or_else(|e| self.broken(e))
    }

    fn broken(&self, e: io::Error) -> RegistryError {
        RegistryError::Network { host: self.repo.host.clone(), source: Box::new(ureq::Error::from(e)) }
    }

    fn url(&self, kind: &str, id: &dyn fmt::Display) -> String {
        let Repo { scheme, host, name } = &self.repo;
        format!("{scheme}://{host}/v2/{name}/{kind}/{id}")
    }

    fn check_cancelled(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(RegistryError::Cancelled);
        }
        Ok(())
    }

    fn retry<T>(&self, mut f: impl FnMut() -> Result<T>) -> Result<T> {
        let mut attempt = 1;
        loop {
            self.check_cancelled()?;
            match f() {
                Err(e) => self.back_off(e, &mut attempt)?,
                ok => return ok,
            }
        }
    }

    fn back_off(&self, error: RegistryError, attempt: &mut u32) -> Result<()> {
        let mut limit = MAX_ATTEMPTS;
        let mut base = Duration::from_millis(400);
        let mut wanted = Duration::ZERO;
        match &error {
            RegistryError::Network { source, .. } if matches!(**source, ureq::Error::HostNotFound) => {
                limit = 2;
            }
            RegistryError::Status { status, retry_after, .. } => {
                if *status == 429 {
                    limit = 4;
                    base = Duration::from_secs(2);
                }
                wanted = retry_after.unwrap_or_default();
            }
            _ => {}
        }
        if !error.is_transient() || *attempt >= limit || wanted > MAX_RETRY_AFTER {
            return Err(error);
        }
        let jitter =
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() % 250);
        let delay = wanted.max(base * (1 << (*attempt - 1))) + Duration::from_millis(jitter.into());
        self.progress.message(&format!("{error}; retrying in {:.1} s", delay.as_secs_f32()));
        *attempt += 1;
        let end = Instant::now() + delay;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            self.check_cancelled()?;
            thread::sleep(left.min(Duration::from_millis(100)));
        }
        Ok(())
    }

    fn get(&self, url: &str, accept: Option<&str>, range: Option<u64>) -> Result<Response<Body>> {
        let used = self.authorization().clone();
        let response = self.get_redirected(url, accept, range, used.as_deref())?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let challenges: Vec<String> = response
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let fresh = {
            let mut current = self.authorization();
            if *current == used {
                *current = Some(self.authenticate(&challenges, used.is_some())?.into());
            }
            current.clone()
        };
        self.get_redirected(url, accept, range, fresh.as_deref())
    }

    fn authorization(&self) -> std::sync::MutexGuard<'_, Option<Arc<str>>> {
        self.authorization.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Follows redirects by hand: credentials must not leave the registry, and every hop needs its
    /// own proxy decision.
    fn get_redirected(
        &self,
        url: &str,
        accept: Option<&str>,
        range: Option<u64>,
        authorization: Option<&str>,
    ) -> Result<Response<Body>> {
        let mut uri = parse_uri(url)?;
        for _ in 0..=MAX_REDIRECTS {
            let at_registry = uri.scheme_str() == Some(self.repo.scheme)
                && uri.authority().map(|a| a.as_str()) == Some(self.repo.host.as_str());
            let mut request = self.http.agent(&uri).get(uri.clone());
            if let Some(accept) = accept {
                request = request.header(header::ACCEPT, accept);
            }
            if let Some(from) = range.filter(|from| *from > 0) {
                request = request.header(header::RANGE, format!("bytes={from}-"));
            }
            if let (true, Some(value)) = (at_registry, authorization) {
                request = request.header(header::AUTHORIZATION, value);
            }
            let response = request.call().map_err(|e| network(&uri, e))?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| RegistryError::Protocol("redirect without a location".into()))?;
            let next = resolve_location(&uri, location)?;
            if uri.scheme_str() == Some("https") && next.scheme_str() != Some("https") {
                return Err(RegistryError::Protocol(format!(
                    "{} redirects from HTTPS to an insecure address",
                    self.repo.host
                )));
            }
            uri = next;
        }
        Err(RegistryError::Protocol("too many redirects".into()))
    }

    fn authenticate(&self, challenges: &[String], had_authorization: bool) -> Result<String> {
        let parsed: Vec<Challenge> = challenges.iter().filter_map(|c| Challenge::parse(c)).collect();
        let basic = self.credentials.as_ref().map(|c| {
            let pair = format!("{}:{}", c.username, c.password);
            format!("Basic {}", STANDARD.encode(pair))
        });
        let find = |scheme: &str| parsed.iter().find(|c| c.scheme == scheme);
        if let Some(bearer) = find("bearer") {
            return self.fetch_token(bearer, basic.as_deref()).map(|token| format!("Bearer {token}"));
        }
        let message = match (find("basic"), basic) {
            (Some(_), Some(_)) if had_authorization => "the login was rejected",
            (Some(_), Some(basic)) => return Ok(basic),
            (Some(_), None) => "the registry requires a login",
            (None, _) => "the registry asks for an unknown authentication scheme",
        };
        Err(RegistryError::Denied { host: self.repo.host.clone(), message: message.into() })
    }

    fn fetch_token(&self, challenge: &Challenge, basic: Option<&str>) -> Result<String> {
        #[derive(Deserialize)]
        struct Token {
            token: Option<String>,
            access_token: Option<String>,
        }
        let realm = challenge
            .get("realm")
            .ok_or_else(|| RegistryError::Protocol("token challenge without a realm".into()))?;
        let realm_uri = parse_uri(realm)?;
        let host = realm_uri.host().unwrap_or_default().to_owned();
        if realm_uri.scheme_str() != Some("https") && !(self.repo.scheme == "http" && is_loopback(&host)) {
            return Err(RegistryError::Protocol(format!(
                "refusing to fetch a token from the insecure address {realm}"
            )));
        }
        let default_scope = format!("repository:{}:pull", self.repo.name);
        let scope = challenge.get("scope").unwrap_or(&default_scope);
        let mut url =
            format!("{realm}{}scope={}", if realm.contains('?') { '&' } else { '?' }, encode_query(scope));
        if let Some(service) = challenge.get("service") {
            url.push_str("&service=");
            url.push_str(&encode_query(service));
        }
        let uri = parse_uri(&url)?;
        let body = self.retry(|| {
            let mut request = self.http.agent(&uri).get(uri.clone());
            if let Some(basic) = basic {
                request = request.header(header::AUTHORIZATION, basic);
            }
            let response = request.call().map_err(|e| network(&uri, e))?;
            if matches!(response.status().as_u16(), 400 | 401 | 403) {
                return Err(RegistryError::Denied {
                    host: host.clone(),
                    message: match (basic, error_text(response)) {
                        (Some(_), m) if m.is_empty() => "the login was rejected".into(),
                        (None, m) if m.is_empty() => "the image does not exist or requires a login".into(),
                        (_, m) => m,
                    },
                });
            }
            let response = self.check(response, "token")?;
            self.read_small(response, 1 << 20)
        })?;
        let token: Token = serde_json::from_slice(&body)
            .map_err(|e| RegistryError::Protocol(format!("malformed token response: {e}")))?;
        token
            .token
            .or(token.access_token)
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| RegistryError::Protocol("the token response has no token".into()))
    }

    fn check(&self, response: Response<Body>, what: &str) -> Result<Response<Body>> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let host = self.repo.host.clone();
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.trim().parse().ok())
            .map(Duration::from_secs);
        let message = error_text(response);
        Err(match status.as_u16() {
            404 => RegistryError::NotFound { what: what.into() },
            401 | 403 => RegistryError::Denied {
                host,
                message: if !message.is_empty() {
                    message
                } else if status == StatusCode::UNAUTHORIZED && self.credentials.is_some() {
                    "the login was rejected".into()
                } else {
                    format!("no permission to read {what}")
                },
            },
            status => RegistryError::Status {
                host,
                status,
                retry_after,
                message: if message.is_empty() { message } else { format!(": {message}") },
            },
        })
    }

    fn read_small(&self, response: Response<Body>, limit: u64) -> Result<Vec<u8>> {
        response.into_body().into_with_config().limit(limit).read_to_vec().map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => {
                RegistryError::Protocol(format!("a response of {} exceeds {limit} bytes", self.repo.host))
            }
            e => RegistryError::Network { host: self.repo.host.clone(), source: Box::new(e) },
        })
    }
}

enum ManifestId {
    Tag(String),
    Digest(Digest),
}

impl fmt::Display for ManifestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag(t) => f.write_str(t),
            Self::Digest(d) => d.fmt(f),
        }
    }
}

pub struct BlobReader<'c, 'a> {
    client: &'c Client<'a>,
    digest: Digest,
    url: String,
    size: u64,
    offset: u64,
    body: Option<BodyReader<'static>>,
    attempts: u32,
    last_success: u64,
}

impl BlobReader<'_, '_> {
    fn open(&self) -> Result<BodyReader<'static>> {
        let what = format!("blob {}", self.digest);
        let response =
            self.client.get(&self.url, None, Some(self.offset)).and_then(|r| self.client.check(r, &what))?;
        let skip = if response.status() == StatusCode::PARTIAL_CONTENT {
            let start = response
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("bytes "))
                .and_then(|v| v.split('-').next())
                .and_then(|v| v.trim().parse::<u64>().ok());
            if start != Some(self.offset) {
                return Err(RegistryError::Protocol(format!(
                    "asked for {what} from byte {}, got {start:?}",
                    self.offset
                )));
            }
            0
        } else {
            self.offset
        };
        let mut body = response.into_body().into_with_config().limit(u64::MAX).reader();
        let mut left = skip;
        let mut scratch = vec![0; if skip > 0 { 64 << 10 } else { 0 }];
        while left > 0 {
            self.client.check_cancelled()?;
            let want = scratch.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            match body.read(&mut scratch[..want]) {
                Ok(0) => return Err(self.client.broken(io::ErrorKind::UnexpectedEof.into())),
                Ok(n) => left -= n as u64,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(self.client.broken(e)),
            }
        }
        Ok(body)
    }

    fn try_read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.client.check_cancelled()?;
        let mut body = match self.body.take() {
            Some(body) => body,
            None => self.open()?,
        };
        let n = body.read(buf).map_err(|e| self.client.broken(e))?;
        if n == 0 {
            return Err(self.client.broken(io::ErrorKind::UnexpectedEof.into()));
        }
        self.body = Some(body);
        Ok(n)
    }
}

impl Read for BlobReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.offset == self.size {
            // Reading the end of the response lets the connection be reused. The content is
            // complete, so nothing that happens here matters.
            if let Some(mut body) = self.body.take() {
                let _ = body.read(&mut [0]);
            }
            return Ok(0);
        }
        loop {
            let left = usize::try_from(self.size - self.offset).unwrap_or(usize::MAX);
            let want = buf.len().min(left);
            let error = match self.try_read(&mut buf[..want]) {
                Ok(n) => {
                    self.offset += n as u64;
                    if self.offset - self.last_success >= REAL_PROGRESS {
                        self.last_success = self.offset;
                        self.attempts = 0;
                    }
                    self.client.progress.advance(n as u64);
                    return Ok(n);
                }
                Err(e) => e,
            };
            self.attempts = self.attempts.max(1);
            self.client.back_off(error, &mut self.attempts).map_err(io::Error::other)?;
        }
    }
}

struct Http {
    env: ProxyEnv,
    direct: Agent,
    https_proxy: Option<Agent>,
    http_proxy: Option<Agent>,
}

impl Http {
    fn new() -> Result<Self> {
        let env = ProxyEnv::detect();
        let tls = TlsConfig::builder()
            .root_certs(root_certs())
            .unversioned_rustls_crypto_provider(crypto_provider())
            .build();
        let agent = |proxy: Option<&String>| -> Result<Agent> {
            let proxy = proxy
                .map(|url| {
                    ureq::Proxy::new(url)
                        .map_err(|e| RegistryError::Config(format!("invalid proxy address: {e}")))
                })
                .transpose()?;
            Ok(Agent::config_builder()
                .tls_config(tls.clone())
                .proxy(proxy)
                .http_status_as_error(false)
                .max_redirects(0)
                .max_redirects_will_error(false)
                .user_agent(USER_AGENT)
                .timeout_resolve(Some(Duration::from_secs(20)))
                .timeout_connect(Some(Duration::from_secs(30)))
                .timeout_recv_response(Some(Duration::from_secs(60)))
                .timeout_per_read(Some(Duration::from_secs(30)))
                .timeout_per_write(Some(Duration::from_secs(30)))
                .input_buffer_size(128 << 10)
                .build()
                .new_agent())
        };
        Ok(Self {
            direct: agent(None)?,
            https_proxy: env.https.as_ref().map(|p| agent(Some(p))).transpose()?,
            http_proxy: env.http.as_ref().map(|p| agent(Some(p))).transpose()?,
            env,
        })
    }

    fn agent(&self, uri: &Uri) -> &Agent {
        let https = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let proxied = if https { &self.https_proxy } else { &self.http_proxy };
        match proxied {
            Some(agent) if !self.env.bypass(uri.host().unwrap_or_default(), port) => agent,
            _ => &self.direct,
        }
    }
}

#[allow(
    deprecated,
    reason = "deprecated for its lack of post-quantum key exchange, which does not matter for \
              public images; the workspace builds rustls with ring only"
)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn root_certs() -> RootCerts {
    let native = rustls_native_certs::load_native_certs();
    for e in &native.errors {
        tracing::warn!("cannot load a system root certificate: {e}");
    }
    if native.certs.is_empty() {
        tracing::info!("no system root certificates found, using the built-in ones");
        return RootCerts::WebPki;
    }
    // The store of Windows has only a few of the public ones, it gets the others when they are
    // needed. Its own functions do that; we do not use them.
    #[cfg(windows)]
    let public = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    #[cfg(not(windows))]
    let public: &[_] = &[];
    let certs = native.certs.iter().chain(public).map(|c| Certificate::from_der(c).to_owned());
    RootCerts::from(certs)
}

fn network(uri: &Uri, e: ureq::Error) -> RegistryError {
    RegistryError::Network { host: uri.host().unwrap_or("the registry").to_owned(), source: Box::new(e) }
}

fn host_of(authority: &str) -> &str {
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn parse_uri(url: &str) -> Result<Uri> {
    url.parse::<Uri>()
        .ok()
        .filter(|u| matches!(u.scheme_str(), Some("http" | "https")) && u.host().is_some())
        .ok_or_else(|| {
            RegistryError::Protocol(format!(
                "invalid address {:?}",
                url.chars().take(200).collect::<String>()
            ))
        })
}

fn resolve_location(base: &Uri, location: &str) -> Result<Uri> {
    let location = location.split('#').next().unwrap_or_default();
    let scheme = base.scheme_str().unwrap_or("https");
    let authority = base.authority().map_or("", |a| a.as_str());
    if location.contains("://") {
        parse_uri(location)
    } else if location.starts_with("//") {
        parse_uri(&format!("{scheme}:{location}"))
    } else if location.starts_with('/') {
        parse_uri(&format!("{scheme}://{authority}{location}"))
    } else {
        let dir = base.path().rsplit_once('/').map_or("", |(dir, _)| dir);
        parse_uri(&format!("{scheme}://{authority}{dir}/{location}"))
    }
}

fn encode_query(s: &str) -> String {
    use fmt::Write;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:/,".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn error_text(response: Response<Body>) -> String {
    #[derive(Deserialize)]
    struct Item {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
    }
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        errors: Vec<Item>,
        #[serde(default)]
        details: String,
    }
    let body = response.into_body().into_with_config().limit(64 << 10).read_to_vec().unwrap_or_default();
    let Ok(doc) = serde_json::from_slice::<Doc>(&body) else {
        return String::new();
    };
    let text = match doc.errors.into_iter().next() {
        Some(e) if e.message.is_empty() => e.code,
        Some(e) => e.message,
        None => doc.details,
    };
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Challenge {
    scheme: String,
    params: Vec<(String, String)>,
}

impl Challenge {
    fn parse(header: &str) -> Option<Self> {
        let header = header.trim();
        let (scheme, mut rest) = header.split_once(' ').unwrap_or((header, ""));
        let mut params = Vec::new();
        loop {
            rest = rest.trim_start_matches([' ', ',', '\t']);
            if rest.is_empty() {
                break;
            }
            let (key, after) = rest.split_once('=')?;
            let mut value = String::new();
            let after = after.trim_start();
            if let Some(quoted) = after.strip_prefix('"') {
                let mut chars = quoted.char_indices();
                loop {
                    match chars.next()? {
                        (_, '\\') => value.push(chars.next()?.1),
                        (end, '"') => {
                            rest = &quoted[end + 1..];
                            break;
                        }
                        (_, c) => value.push(c),
                    }
                }
            } else {
                let end = after.find(',').unwrap_or(after.len());
                value.push_str(after[..end].trim_end());
                rest = &after[end..];
            }
            params.push((key.trim().to_ascii_lowercase(), value));
        }
        Some(Self { scheme: scheme.to_ascii_lowercase(), params })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.params.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges() {
        let c = Challenge::parse(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull,push""#,
        )
        .unwrap();
        assert_eq!(c.scheme, "bearer");
        assert_eq!(c.get("realm"), Some("https://auth.docker.io/token"));
        assert_eq!(c.get("scope"), Some("repository:a/b:pull,push"));
        let c = Challenge::parse(r#"BASIC Realm=plain , x="a\"b""#).unwrap();
        assert_eq!(c.scheme, "basic");
        assert_eq!(c.get("realm"), Some("plain"));
        assert_eq!(c.get("x"), Some("a\"b"));
        assert!(Challenge::parse(r#"Bearer realm="unterminated"#).is_none());
        assert_eq!(Challenge::parse("Negotiate").unwrap().scheme, "negotiate");
    }

    #[test]
    fn locations() {
        let base = parse_uri("https://r.io:444/v2/a/blobs/x?y=1").unwrap();
        for (location, want) in [
            ("https://cdn.io/z?sig=1#frag", "https://cdn.io/z?sig=1"),
            ("//cdn.io/z", "https://cdn.io/z"),
            ("/z", "https://r.io:444/z"),
            ("z", "https://r.io:444/v2/a/blobs/z"),
        ] {
            assert_eq!(resolve_location(&base, location).unwrap().to_string(), want);
        }
        assert!(resolve_location(&base, "ftp://x/y").is_err());
    }

    #[test]
    fn query_encoding() {
        assert_eq!(encode_query("repository:a/b:pull"), "repository:a/b:pull");
        assert_eq!(encode_query("a b&c=d"), "a%20b%26c%3Dd");
    }
}
