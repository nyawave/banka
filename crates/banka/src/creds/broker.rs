use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use anyhow::{Context, Result, anyhow};
use banka_net::Throttle;
use banka_net::http::{
    Body, BoxError, Buffered, Ctx, Inserted, Interceptor, Outcome, PlaceholderInterceptor, Scope, Secret,
    SecretString,
};
use futures_util::future::LocalBoxFuture;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use serde_json::{Value, json};

use super::Provider;
use super::helper::{self, Failure, Helper, Reply};
use super::secrets;
use super::store::{Login, Placeholders};
use crate::util::now;

const MAX_BODY: usize = 256 << 10;

pub struct Broker {
    helper: Helper,
    providers: Vec<Provider>,
    tokens: Placeholders,
    logins: RefCell<HashMap<Provider, Login>>,
    rejected: RefCell<HashMap<Provider, String>>,
    secrets: PlaceholderInterceptor,
    pub logged_in: Cell<bool>,
    warnings: Throttle,
}

struct Used {
    provider: Provider,
    token: String,
    inserted: Inserted,
}

#[derive(Debug, PartialEq)]
enum Endpoint {
    Token,
    Revoke,
    OtherTokens,
    Keys,
    Other,
}

fn plain_path(raw: &str) -> String {
    let mut path = raw.as_bytes().to_vec();
    // Proxies on the way may decode it more than once.
    for _ in 0..4 {
        let mut out = Vec::with_capacity(path.len());
        let mut rest = &path[..];
        while let Some((&b, tail)) = rest.split_first() {
            let digits = tail.get(..2).filter(|d| b == b'%' && d.iter().all(u8::is_ascii_hexdigit));
            let byte = digits.and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 16).ok());
            out.push(byte.unwrap_or(b));
            rest = if byte.is_some() { &tail[2..] } else { tail };
        }
        if out == path {
            break;
        }
        path = out;
    }
    let path = String::from_utf8_lossy(&path).to_ascii_lowercase();
    let mut segments = Vec::new();
    for s in path.split(['/', '\\']) {
        match s.split([';', '?', '#']).next().unwrap_or_default().trim() {
            "" | "." => {}
            ".." => drop(segments.pop()),
            s => segments.push(s),
        }
    }
    segments.iter().map(|s| format!("/{s}")).collect()
}

fn endpoint(p: Provider, method: &Method, raw_path: &str) -> Endpoint {
    let path = plain_path(raw_path);
    let reads = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if path == p.token_path() {
        return if method == Method::POST { Endpoint::Token } else { Endpoint::OtherTokens };
    }
    if path == p.revoke_path() {
        return Endpoint::Revoke;
    }
    let mut segments = path.split('/').rev();
    let last = segments.next().unwrap_or_default();
    if !reads && last.contains("token") && segments.any(|s| s == "oauth") {
        return Endpoint::OtherTokens;
    }
    if path.contains("create_api_key") || (!reads && path.contains("api_key")) {
        return Endpoint::Keys;
    }
    Endpoint::Other
}

fn refusal(message: &str) -> Response<Body> {
    let body = json!({"type": "error", "error": {"type": "permission_error", "message": message}});
    json_response(StatusCode::FORBIDDEN, &body)
}

fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
    let mut r = Response::new(Body::full(body.to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn oauth_error(code: &str, description: &str) -> Response<Body> {
    json_response(StatusCode::BAD_REQUEST, &json!({"error": code, "error_description": description}))
}

fn field(body: &str, content_type: &str, name: &str) -> Option<String> {
    if content_type.starts_with("application/json") {
        return Some(serde_json::from_str::<Value>(body).ok()?.get(name)?.as_str()?.to_owned());
    }
    let raw = body.split('&').find_map(|p| p.strip_prefix(name)?.strip_prefix('='))?;
    Some(raw.replace("%3A", ":"))
}

impl Broker {
    pub fn new(
        helper: Helper,
        providers: Vec<Provider>,
        tokens: Placeholders,
        secrets: &[(String, secrets::Info)],
    ) -> Result<Self> {
        let mut list = Vec::new();
        for (name, s) in secrets {
            let (helper, name2) = (helper.clone(), name.clone());
            let provider = move || -> LocalBoxFuture<'static, Result<SecretString, BoxError>> {
                let (helper, name) = (helper.clone(), name2.clone());
                Box::pin(async move {
                    match helper.request(helper::Request::Secret { name }).await? {
                        Reply::Secret { value } => Ok(SecretString::new(value)),
                        Reply::Error(e) => Err(e.message.into()),
                        _ => Err("unexpected reply".into()),
                    }
                })
            };
            let secret = Secret::with_provider(name.clone(), s.placeholder.clone(), s.patterns()?, provider)?;
            list.push(secret.with_headers(s.header_names()?));
        }
        Ok(Self {
            helper,
            providers,
            tokens,
            logins: RefCell::default(),
            rejected: RefCell::default(),
            secrets: PlaceholderInterceptor::new(list),
            logged_in: Cell::new(false),
            warnings: Throttle::default(),
        })
    }

    pub async fn login(&self, provider: Provider) -> Result<Option<Login>, Failure> {
        let rejected = self.rejected.borrow().get(&provider).cloned();
        if let Some(l) = self.logins.borrow().get(&provider)
            && l.expires_at() > now() + 60
            && rejected.as_deref() != Some(l.access_token())
        {
            return Ok(Some(l.clone()));
        }
        match self.helper.request(helper::Request::Token { provider, rejected }).await? {
            Reply::Login { login } => {
                let l = Login::from_json(provider, login);
                self.logins.borrow_mut().insert(provider, l.clone());
                self.rejected.borrow_mut().remove(&provider);
                Ok(Some(l))
            }
            Reply::Missing => Ok(None),
            Reply::Error(e) => Err(e),
            _ => Err(anyhow!("unexpected reply").into()),
        }
    }

    fn provider(&self, host: &str) -> Option<Provider> {
        self.providers.iter().copied().find(|p| p.is_at(host))
    }

    async fn token_request(&self, provider: Provider, req: Request<Body>) -> Result<Response<Body>> {
        let content_type = req.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
        let content_type = content_type.to_ascii_lowercase();
        let Buffered::Complete(body) = req.into_body().buffer(MAX_BODY).await.map_err(|e| anyhow!(e))? else {
            return Ok(oauth_error("invalid_request", "request too large"));
        };
        let body = String::from_utf8(body.to_vec()).context("request is not text")?;
        let get = |name| field(&body, &content_type, name);
        match get("grant_type").as_deref() {
            Some("refresh_token") => {
                if !get("refresh_token").is_some_and(|t| self.tokens.matches(&t)) {
                    return Ok(oauth_error("invalid_grant", "this login does not belong to the sandbox"));
                }
                Ok(match self.login(provider).await {
                    Ok(Some(l)) => json_response(StatusCode::OK, &l.token_response(&self.tokens)),
                    Ok(None) => oauth_error("invalid_grant", "not logged in"),
                    Err(e) if e.expired => oauth_error("invalid_grant", &e.message),
                    Err(_) => json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"error": "temporarily_unavailable"}),
                    ),
                })
            }
            Some("authorization_code") => {
                let exchange = helper::Request::Exchange { provider, content_type, body };
                match self.helper.request(exchange).await? {
                    Reply::Login { login } => {
                        let l = Login::from_json(provider, login);
                        self.logins.borrow_mut().insert(provider, l.clone());
                        self.rejected.borrow_mut().remove(&provider);
                        self.logged_in.set(true);
                        Ok(json_response(StatusCode::OK, &l.token_response(&self.tokens)))
                    }
                    Reply::Refused { code, body } => {
                        let mut r = Response::new(Body::full(body));
                        *r.status_mut() = StatusCode::from_u16(code)?;
                        r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                        Ok(r)
                    }
                    Reply::Error(e) => Err(anyhow!(e.message)),
                    _ => Err(anyhow!("unexpected reply")),
                }
            }
            _ => Ok(oauth_error("unsupported_grant_type", "not available in a banka sandbox")),
        }
    }

    async fn request(&self, scope: Scope<'_>, mut req: Request<Body>) -> Result<Outcome, BoxError> {
        let Some(p) = self.provider(scope.host) else { return self.secrets.on_request(scope, req).await };
        let header = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok());
        let token = header.and_then(|v| v.split_once(' ')).map(|(_, t)| t.trim());
        let placeholder = token.filter(|t| self.tokens.matches(t)).map(str::to_owned);
        match endpoint(p, req.method(), req.uri().path()) {
            Endpoint::Token => return Ok(Outcome::Respond(self.token_request(p, req).await?)),
            // Logging out concerns the sandbox, not the user's login.
            Endpoint::Revoke => return Ok(Outcome::Respond(json_response(StatusCode::OK, &json!({})))),
            Endpoint::OtherTokens => {
                return Ok(Outcome::Respond(refusal("not available in a banka sandbox")));
            }
            // This would turn the login into a permanent key.
            Endpoint::Keys if placeholder.is_some() => {
                return Ok(Outcome::Respond(refusal(
                    "a sandbox cannot create API keys; use `banka secret set anthropic` on the host",
                )));
            }
            Endpoint::Keys | Endpoint::Other => {}
        }
        let Some(placeholder) = placeholder else { return self.secrets.on_request(scope, req).await };
        if req.method() == Method::TRACE {
            // The server would send the token back.
            return Ok(Outcome::Respond(refusal("TRACE is not allowed")));
        }
        let error = |status, kind: &str, message: &str| {
            let body = json!({"type": "error", "error": {"type": kind, "message": message}});
            Ok(Outcome::Respond(json_response(status, &body)))
        };
        let login = match self.login(p).await {
            Ok(Some(l)) => l,
            Ok(None) => return error(StatusCode::UNAUTHORIZED, "authentication_error", "not logged in"),
            Err(e) => {
                if self.warnings.permit() {
                    tracing::warn!("no {p} login: {e}");
                }
                return if e.expired {
                    error(StatusCode::UNAUTHORIZED, "authentication_error", &e.message)
                } else {
                    // Agents take 401 for the end of the login, but try again after this.
                    error(StatusCode::SERVICE_UNAVAILABLE, "api_error", &e.message)
                };
            }
        };
        let token = login.access_token().to_owned();
        let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
        value.set_sensitive(true);
        req.headers_mut().insert(AUTHORIZATION, value);
        let mut inserted = Inserted::default();
        inserted.add(token.as_bytes(), placeholder.as_bytes());
        Ok(Outcome::Forward { req, ctx: Ctx::new(Used { provider: p, token, inserted }) })
    }
}

impl Interceptor for Broker {
    fn intercepts(&self, host: &str, port: u16) -> bool {
        (port == 443 && self.provider(host).is_some()) || self.secrets.intercepts(host, port)
    }

    fn on_request<'a>(
        &'a self,
        scope: Scope<'a>,
        req: Request<Body>,
    ) -> LocalBoxFuture<'a, Result<Outcome, BoxError>> {
        Box::pin(self.request(scope, req))
    }

    fn on_response<'a>(
        &'a self,
        scope: Scope<'a>,
        mut ctx: Ctx,
        mut resp: Response<Body>,
    ) -> LocalBoxFuture<'a, Result<Response<Body>, BoxError>> {
        let Some(used) = ctx.take::<Used>() else { return self.secrets.on_response(scope, ctx, resp) };
        used.inserted.remove_from(resp.headers_mut());
        if resp.status() == StatusCode::UNAUTHORIZED {
            self.rejected.borrow_mut().insert(used.provider, used.token);
        }
        Box::pin(async { Ok(resp) })
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use banka_net::http::{HttpClient, HttpClientConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn oauth_fields() {
        let json = r#"{"grant_type":"refresh_token","refresh_token":"a"}"#;
        assert_eq!(field(json, "application/json; charset=utf-8", "refresh_token").as_deref(), Some("a"));
        let form = "xgrant_type=no&grant_type=urn%3Aietf&refresh_token=b";
        assert_eq!(
            field(form, "application/x-www-form-urlencoded", "grant_type").as_deref(),
            Some("urn:ietf")
        );
        assert_eq!(field(form, "application/x-www-form-urlencoded", "refresh_token").as_deref(), Some("b"));
        assert_eq!(field("{", "application/json", "x"), None);
    }

    #[test]
    fn endpoints_in_disguise() {
        use Endpoint::*;
        let claude = |m: Method, path: &str| endpoint(Provider::Claude, &m, path);
        for path in [
            "/v1/oauth/token",
            "/v1/oauth/token/",
            "//v1/./oauth//token",
            "/v1/x/../oauth/token",
            "/v1/oauth/%74oken",
            "/v1/oauth/%2574oken",
            "/v1%2Foauth/token;x=1",
            "/V1/OAuth/Token",
        ] {
            assert_eq!(claude(Method::POST, path), Token, "{path}");
        }
        assert_eq!(claude(Method::PUT, "/v1/oauth/token"), OtherTokens);
        assert_eq!(claude(Method::POST, "/v2/oauth/token"), OtherTokens);
        assert_eq!(claude(Method::POST, "/v1/oauth/token/revoke"), Revoke);
        assert_eq!(claude(Method::POST, "/v1/oauth/token/%72evoke"), Revoke);
        for path in [
            "/api/oauth/claude_cli/create_api_key",
            "/api/oauth/claude_cli/create%5Fapi_key",
            "/api/oauth/claude_cli/create%255Fapi%5fkey/",
        ] {
            assert_eq!(claude(Method::POST, path), Keys, "{path}");
        }
        for path in ["/v1/messages", "/api/oauth/profile", "/v1/messages/count_tokens", "/", "/%", "/a%zz%4"]
        {
            assert_eq!(claude(Method::GET, path), Other, "{path}");
            assert_eq!(claude(Method::POST, path), Other, "{path}");
        }
        let codex = |path| endpoint(Provider::Codex, &Method::POST, path);
        assert_eq!(codex("/oauth/token"), Token);
        assert_eq!(codex("/api/accounts/deviceauth/token"), Other);
        assert_eq!(codex("/backend-api/codex/responses"), Other);
    }

    fn helper(seen: Rc<RefCell<Vec<Option<String>>>>) -> Helper {
        let (ours, theirs) = banka_os::socket::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        theirs.set_nonblocking(true).unwrap();
        tokio::task::spawn_local(async move {
            let mut s = banka_os::socket::AsyncStream::from_std(theirs).unwrap();
            while let Ok(len) = s.read_u32_le().await {
                let mut buf = vec![0; len as usize];
                s.read_exact(&mut buf).await.unwrap();
                let (id, r): (u64, helper::Request) = serde_json::from_slice(&buf).unwrap();
                let helper::Request::Token { rejected, .. } = r else { panic!() };
                seen.borrow_mut().push(rejected);
                let n = seen.borrow().len();
                let reply = match n {
                    1 | 2 => Reply::Login {
                        login: json!({"claudeAiOauth": {"accessToken": format!("real{n}"),
                            "expiresAt": (now() + 3600) * 1000}}),
                    },
                    _ => Reply::Error(Failure { message: "no".into(), expired: n > 3 }),
                };
                s.write_all(&banka_proto::encode(&(id, reply)).unwrap()).await.unwrap();
            }
        });
        Helper::new(ours).unwrap()
    }

    #[tokio::test]
    async fn requests_with_the_login() {
        let test = async {
            let seen = Rc::default();
            let tokens = Placeholders { id: "banka0123456789".into() };
            let b = Broker::new(helper(Rc::clone(&seen)), vec![Provider::Claude], tokens, &[]).unwrap();
            let client = HttpClient::new(HttpClientConfig::default());
            let scope = Scope { host: "api.anthropic.com", port: 443, client: &client };
            assert!(b.intercepts(scope.host, 443) && !b.intercepts("example.com", 443));
            let fake = "sk-ant-oat01-banka0123456789-x";
            let send = async |method: Method, path: &str| {
                let req = Request::builder().method(method).uri(path);
                let req = req.header("authorization", format!("Bearer {fake}")).body(Body::empty());
                b.on_request(scope, req.unwrap()).await.unwrap()
            };
            let status = |o: Outcome| match o {
                Outcome::Respond(r) => r.status().as_u16(),
                Outcome::Forward { .. } => 0,
            };
            let used = async |answer: u16| {
                let Outcome::Forward { req, ctx } = send(Method::POST, "/v1/messages").await else {
                    panic!()
                };
                let value = req.headers()["authorization"].clone();
                let echo = Response::builder().status(answer).header("x-echo", &value);
                let r = b.on_response(scope, ctx, echo.body(Body::empty()).unwrap()).await.unwrap();
                assert_eq!(r.headers()["x-echo"], format!("Bearer {fake}"));
                value.to_str().unwrap().to_owned()
            };
            assert_eq!(status(send(Method::TRACE, "/").await), 403);
            assert_eq!(status(send(Method::POST, "/api/oauth/claude_cli/create%5Fapi_key").await), 403);
            assert_eq!(used(200).await, "Bearer real1");
            assert_eq!(used(401).await, "Bearer real1");
            assert_eq!(used(401).await, "Bearer real2");
            assert_eq!(status(send(Method::GET, "/").await), 503);
            assert_eq!(status(send(Method::GET, "/").await), 401);
            let real = |n: &str| Some(n.to_owned());
            assert_eq!(*seen.borrow(), [None, real("real1"), real("real2"), real("real2")]);
        };
        tokio::task::LocalSet::new().run_until(test).await;
    }

    fn scripted(replies: Vec<Reply>, seen: Rc<RefCell<Vec<helper::Request>>>) -> Helper {
        let (ours, theirs) = banka_os::socket::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        theirs.set_nonblocking(true).unwrap();
        tokio::task::spawn_local(async move {
            let mut s = banka_os::socket::AsyncStream::from_std(theirs).unwrap();
            for reply in replies {
                let len = s.read_u32_le().await.unwrap();
                let mut buf = vec![0; len as usize];
                s.read_exact(&mut buf).await.unwrap();
                let (id, r): (u64, helper::Request) = serde_json::from_slice(&buf).unwrap();
                seen.borrow_mut().push(r);
                s.write_all(&banka_proto::encode(&(id, reply)).unwrap()).await.unwrap();
            }
        });
        Helper::new(ours).unwrap()
    }

    fn login(token: &str) -> Reply {
        Reply::Login {
            login: json!({"claudeAiOauth": {"accessToken": token, "expiresAt": (now() + 3600) * 1000}}),
        }
    }

    const FORM: &str = "application/x-www-form-urlencoded";
    const JSON: &str = "Application/JSON";

    async fn ask(b: &Broker, content_type: &str, body: &str) -> (u16, Value) {
        let client = HttpClient::new(HttpClientConfig::default());
        let scope = Scope { host: "platform.claude.com", port: 443, client: &client };
        let req = Request::builder().method(Method::POST).uri("/v1/oauth/token");
        let req = req.header("content-type", content_type).body(Body::full(body.to_owned())).unwrap();
        let Outcome::Respond(r) = b.on_request(scope, req).await.unwrap() else {
            panic!("the guest's token went to the server")
        };
        let status = r.status().as_u16();
        let Buffered::Complete(body) = r.into_body().buffer(MAX_BODY).await.unwrap() else { panic!() };
        assert!(!String::from_utf8_lossy(&body).contains("real"), "{body:?}");
        (status, serde_json::from_slice(&body).unwrap())
    }

    fn broker(replies: Vec<Reply>, seen: &Rc<RefCell<Vec<helper::Request>>>) -> Broker {
        let tokens = Placeholders { id: "banka0123456789".into() };
        Broker::new(scripted(replies, seen.clone()), vec![Provider::Claude], tokens, &[]).unwrap()
    }

    #[tokio::test]
    async fn refreshing_in_the_sandbox() {
        let test = async {
            let seen = Rc::default();
            let failure = |expired| Reply::Error(Failure { message: "no".into(), expired });
            let b = broker(vec![Reply::Missing, failure(false), failure(true), login("real1")], &seen);
            let mine = "grant_type=refresh_token&refresh_token=sk-ant-ort01-banka0123456789-placeholder";

            let (status, r) = ask(&b, FORM, "grant_type=refresh_token&refresh_token=sk-ant-ort01-x").await;
            assert_eq!((status, &r["error"]), (400, &json!("invalid_grant")));
            assert_eq!(ask(&b, FORM, "grant_type=refresh_token").await.0, 400);
            assert_eq!(seen.borrow().len(), 0);

            assert_eq!(ask(&b, FORM, mine).await.1["error"], "invalid_grant");
            assert_eq!(ask(&b, FORM, mine).await.0, 503);
            let (status, r) = ask(&b, FORM, mine).await;
            assert_eq!((status, &r["error"]), (400, &json!("invalid_grant")));

            let json = json!({"grant_type": "refresh_token",
                "refresh_token": "sk-ant-ort01-banka0123456789-placeholder"});
            let (status, r) = ask(&b, JSON, &json.to_string()).await;
            assert_eq!((status, &r["token_type"]), (200, &json!("Bearer")));
            assert!(r["access_token"].as_str().unwrap().contains("banka0123456789"));
            assert_eq!(ask(&b, FORM, mine).await, (200, r));
            assert_eq!(seen.borrow().len(), 4);
            assert!(!b.logged_in.get());

            for other in ["grant_type=client_credentials", "", "refresh_token=banka0123456789"] {
                let (status, r) = ask(&b, FORM, other).await;
                assert_eq!((status, &r["error"]), (400, &json!("unsupported_grant_type")), "{other}");
            }
            let (status, r) = ask(&b, FORM, &"x".repeat(MAX_BODY + 1)).await;
            assert_eq!((status, &r["error"]), (400, &json!("invalid_request")));
        };
        tokio::task::LocalSet::new().run_until(test).await;
    }

    #[tokio::test]
    async fn logging_in_in_the_sandbox() {
        let test = async {
            let seen = Rc::default();
            let refused = Reply::Refused { code: 401, body: r#"{"error": "wrong code"}"#.into() };
            let b = broker(vec![refused, login("real1")], &seen);
            let code = "grant_type=authorization_code&code=abc";
            assert_eq!(ask(&b, FORM, code).await, (401, json!({"error": "wrong code"})));
            assert!(!b.logged_in.get());
            let (status, r) = ask(&b, FORM, code).await;
            assert_eq!(status, 200);
            assert!(r["access_token"].as_str().unwrap().contains("banka0123456789"));
            assert!(b.logged_in.get());
            for r in seen.borrow().iter() {
                assert!(matches!(r, helper::Request::Exchange { body, content_type, .. }
                    if body == code && content_type == FORM));
            }
            let l = b.login(Provider::Claude).await.ok().flatten().unwrap();
            assert_eq!((l.access_token(), seen.borrow().len()), ("real1", 2));
        };
        tokio::task::LocalSet::new().run_until(test).await;
    }

    #[tokio::test]
    async fn requests_that_stay_here() {
        let test = async {
            let b = broker(vec![], &Rc::default());
            let client = HttpClient::new(HttpClientConfig::default());
            let send = async |host: &'static str, method: Method, path: &str, token: Option<&str>| {
                let scope = Scope { host, port: 443, client: &client };
                let mut req = Request::builder().method(method).uri(path);
                if let Some(t) = token {
                    req = req.header("authorization", format!("Bearer {t}"));
                }
                match b.on_request(scope, req.body(Body::empty()).unwrap()).await.unwrap() {
                    Outcome::Respond(r) => r.status().as_u16(),
                    Outcome::Forward { .. } => 0,
                }
            };
            let mine = Some("sk-ant-oat01-banka0123456789-x");
            let revoke = "/v1/oauth/token/revoke";
            assert_eq!(send("platform.claude.com", Method::POST, revoke, mine).await, 200);
            assert_eq!(send("api.anthropic.com", Method::POST, "/v2/oauth/token", mine).await, 403);
            assert_eq!(
                send("api.anthropic.com", Method::POST, "/v1/organizations/api_keys", mine).await,
                403
            );
            assert_eq!(send("api.anthropic.com", Method::POST, "/v1/api_keys", Some("own")).await, 0);
            assert_eq!(send("api.anthropic.com", Method::GET, "/v1/models", None).await, 0);
        };
        tokio::task::LocalSet::new().run_until(test).await;
    }

    #[tokio::test]
    async fn stored_keys() {
        let test = async {
            let seen = Rc::default();
            let info = secrets::Info {
                env: "SHOP".into(),
                hosts: vec!["shop.example.com".into()],
                placeholder: "banka-shop-placeholder".into(),
                headers: vec!["x-shop-token".into()],
            };
            let value = || Reply::Secret { value: "s3cret".into() };
            let helper = scripted(vec![value(), value()], Rc::clone(&seen));
            let tokens = Placeholders { id: "banka0123456789".into() };
            let b = Broker::new(helper, vec![], tokens, &[("shop".into(), info)]).unwrap();
            assert!(b.intercepts("shop.example.com", 443) && !b.intercepts("api.anthropic.com", 443));
            let client = HttpClient::new(HttpClientConfig::default());
            let send = async |host: &'static str, header: &'static str| {
                let scope = Scope { host, port: 443, client: &client };
                let req = Request::builder().uri("/").header(header, "banka-shop-placeholder");
                match b.on_request(scope, req.body(Body::empty()).unwrap()).await.unwrap() {
                    Outcome::Forward { req, .. } => req.headers()[header].to_str().unwrap().to_owned(),
                    Outcome::Respond(_) => panic!(),
                }
            };
            assert_eq!(send("shop.example.com", "x-shop-token").await, "s3cret");
            assert_eq!(send("shop.example.com", "authorization").await, "s3cret");
            assert_eq!(send("shop.example.com", "x-other").await, "banka-shop-placeholder");
            assert_eq!(send("example.com", "authorization").await, "banka-shop-placeholder");
            for r in seen.borrow().iter() {
                assert!(matches!(r, helper::Request::Secret { name } if name == "shop"));
            }
            assert_eq!(seen.borrow().len(), 2);
        };
        tokio::task::LocalSet::new().run_until(test).await;
    }
}
