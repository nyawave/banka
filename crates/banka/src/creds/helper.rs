use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use banka_net::http::{Body, Buffered, HttpClient, HttpClientConfig};
use banka_net::{ProxyConfig, Throttle};
use banka_os::socket::{self, AsyncStream, Stream};
use http::header::{ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};

use super::Provider;
use super::secrets::{self, Secrets};
use super::store::{Login, Store, agent_dir};
use crate::paths::Paths;
use crate::sandbox::Spec;
use crate::util::now;

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 1 << 20;
const MARGIN: u64 = 300;
/// Any request of the guest may be answered with "unauthorized". Do not use up a refresh token
/// for more than one of them in this time.
const FORCE_INTERVAL: Duration = Duration::from_secs(600);
const RETRY_AFTER: Duration = Duration::from_secs(20);
const MAX_REQUESTS: usize = 64;
const AGENT: &str = concat!("banka/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Token { provider: Provider, rejected: Option<String> },
    Exchange { provider: Provider, content_type: String, body: String },
    Secret { name: String },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Reply {
    Login { login: Value },
    Refused { code: u16, body: String },
    Secret { value: String },
    Missing,
    Error(Failure),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Failure {
    pub message: String,
    pub expired: bool,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        Self { message: format!("{e:#}"), expired: false }
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Hello {
    pub secrets: Vec<(String, secrets::Info)>,
    pub account: Option<Value>,
}

pub fn spawn(sandbox: &str) -> Result<(Stream, Hello)> {
    let (ours, theirs) = socket::pair().context("socketpair")?;
    let exe = std::env::current_exe().context("current executable")?;
    let mut child = Command::new(exe)
        .args(["__credentials", sandbox])
        .stdin(socket::stdio(theirs)?)
        .stdout(Stdio::null())
        .spawn()
        .context("cannot start the credential helper")?;
    let Ok(hello) = banka_proto::read_message(&mut &ours) else {
        drop(ours);
        bail!("the credential helper failed: {}", child.wait()?);
    };
    ours.set_nonblocking(true)?;
    Ok((ours, hello))
}

type Numbered<T> = (u64, T);

async fn read<T: DeserializeOwned>(s: &mut (impl AsyncRead + Unpin)) -> std::io::Result<T> {
    let len = s.read_u32_le().await? as usize;
    if len > banka_proto::MAX_MESSAGE {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

type Job = (Request, oneshot::Sender<Reply>);

#[derive(Clone)]
pub struct Helper(mpsc::Sender<Job>);

impl Helper {
    pub fn new(socket: Stream) -> Result<Self> {
        let (mut from, mut to) = AsyncStream::from_std(socket)?.into_split();
        let (tx, mut rx) = mpsc::channel::<Job>(MAX_REQUESTS);
        let waiting = Rc::new(RefCell::new(HashMap::new()));
        let replies = waiting.clone();
        // Tasks of their own, because the guest may abandon a request halfway.
        tokio::task::spawn_local(async move {
            let mut next = 0u64;
            while let Some((request, reply)) = rx.recv().await {
                if reply.is_closed() {
                    continue;
                }
                next += 1;
                waiting.borrow_mut().insert(next, reply);
                let sent = async { to.write_all(&banka_proto::encode(&(next, request))?).await };
                if let Err(e) = sent.await {
                    tracing::error!("lost the credential helper: {e}");
                    return waiting.borrow_mut().clear();
                }
            }
        });
        tokio::task::spawn_local(async move {
            while let Ok((id, reply)) = read::<Numbered<Reply>>(&mut from).await {
                let to: Option<oneshot::Sender<Reply>> = replies.borrow_mut().remove(&id);
                if let Some(to) = to {
                    let _ = to.send(reply);
                }
            }
            replies.borrow_mut().clear();
        });
        Ok(Self(tx))
    }

    pub async fn request(&self, r: Request) -> Result<Reply> {
        let (tx, rx) = oneshot::channel();
        let gone = || anyhow!("the credential helper is gone");
        self.0.send((r, tx)).await.map_err(|_| gone())?;
        rx.await.map_err(|_| gone())
    }
}

pub fn main(paths: &Paths, sandbox: &str) -> Result<()> {
    let socket = socket::from_stdin()?;
    let access = Access::of(&Spec::load(paths, sandbox)?);
    let hello = access.hello(paths)?;
    banka_proto::write_message(&mut &socket, &hello)?;
    socket.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let server = Server::new(paths.clone(), access);
    tokio::task::LocalSet::new().block_on(&rt, serve(socket, server))
}

async fn serve(socket: Stream, server: Server) -> Result<()> {
    let (mut from, to) = AsyncStream::from_std(socket)?.into_split();
    let (server, to) = (Rc::new(server), Rc::new(Mutex::new(to)));
    let slots = std::sync::Arc::new(Semaphore::new(MAX_REQUESTS));
    while let Ok((id, request)) = read::<Numbered<Request>>(&mut from).await {
        let slot = slots.clone().acquire_owned().await?;
        let (server, to) = (server.clone(), to.clone());
        tokio::task::spawn_local(async move {
            let reply = server.handle(request).await.unwrap_or_else(|e| {
                if server.warnings.permit() {
                    tracing::warn!("credentials: {e}");
                }
                Reply::Error(e)
            });
            if let Ok(message) = banka_proto::encode(&(id, reply)) {
                let _ = to.lock().await.write_all(&message).await;
            }
            drop(slot);
        });
    }
    // Do finish refreshes: the old token is used up, and nobody else will save the new one.
    let _ = slots.acquire_many(MAX_REQUESTS as u32).await;
    Ok(())
}

pub struct Access {
    sandbox: String,
    providers: Vec<Provider>,
    secrets: Vec<String>,
    fresh_login: bool,
}

impl Access {
    fn of(spec: &Spec) -> Self {
        Self {
            sandbox: spec.name.clone(),
            providers: spec.credentials.clone(),
            secrets: spec.secrets.clone(),
            fresh_login: spec.fresh_login,
        }
    }

    fn hello(&self, paths: &Paths) -> Result<Hello> {
        let mut all = Secrets::load(paths)?;
        let secrets = self.secrets.iter().filter_map(|n| Some((n.clone(), all.0.remove(n)?.info)));
        Ok(Hello { secrets: secrets.collect(), account: self.account(paths) })
    }

    fn account(&self, paths: &Paths) -> Option<Value> {
        if self.fresh_login || !self.providers.contains(&Provider::Claude) {
            return None;
        }
        let (store, _) = Store::find_for(Provider::Claude, paths, &self.sandbox)?;
        if store.own {
            return None;
        }
        let dir = agent_dir("CLAUDE_CONFIG_DIR").unwrap_or_else(|| paths.home.clone());
        let file = dir.join(".claude.json");
        let v: Value = serde_json::from_slice(&fs::read(file).ok()?).ok()?;
        v.get("oauthAccount").filter(|a| a.is_object()).cloned()
    }
}

#[derive(Default)]
struct Memory {
    forced: Option<Instant>,
    failed: Option<(Instant, Option<String>, Failure)>,
}

pub struct Server {
    paths: Paths,
    access: Access,
    http: HttpClient,
    token_url: Box<dyn Fn(Provider) -> String>,
    profile_url: String,
    memory: HashMap<Provider, Mutex<Memory>>,
    completed: RefCell<HashSet<Provider>>,
    warnings: Throttle,
}

fn fresh(l: &Login, seconds: u64) -> bool {
    l.expires_at() > now() + seconds
}

fn is_final(status: StatusCode, body: &str) -> bool {
    const FINAL: &[&str] =
        &["invalid_grant", "refresh_token_expired", "refresh_token_reused", "refresh_token_invalidated"];
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let error = &body["error"];
    let mut codes =
        [error, &error["code"], &error["type"], &body["code"]].into_iter().filter_map(Value::as_str);
    status.is_client_error() && codes.any(|c| FINAL.contains(&c))
}

impl Server {
    pub fn new(paths: Paths, access: Access) -> Self {
        let http = HttpClient::new(HttpClientConfig { proxy: ProxyConfig::detect(), ..Default::default() });
        Self {
            paths,
            access,
            http,
            token_url: Box::new(|p| format!("https://{}{}", p.token_host(), p.token_path())),
            profile_url: "https://api.anthropic.com/api/oauth/profile".into(),
            memory: Provider::ALL.into_iter().map(|p| (p, Mutex::default())).collect(),
            completed: RefCell::default(),
            warnings: Throttle::default(),
        }
    }

    async fn handle(&self, r: Request) -> Result<Reply, Failure> {
        if let Request::Token { provider, .. } | Request::Exchange { provider, .. } = &r
            && !self.access.providers.contains(provider)
        {
            return Err(anyhow!("the sandbox may not use {provider}").into());
        }
        Ok(match r {
            Request::Token { provider, rejected } => match self.token(provider, rejected.as_deref()).await? {
                Some(l) => Reply::Login { login: l.without_refresh_token().into_json() },
                None => Reply::Missing,
            },
            Request::Exchange { provider, content_type, body } => {
                self.exchange(provider, &content_type, body).await?
            }
            Request::Secret { name } => Reply::Secret { value: self.secret(&name)? },
        })
    }

    fn secret(&self, name: &str) -> Result<String> {
        if !self.access.secrets.iter().any(|n| n == name) {
            bail!("the sandbox may not use the secret {name}");
        }
        let secret = Secrets::load(&self.paths)?.0.remove(name);
        Ok(secret.with_context(|| format!("secret {name} was removed"))?.value)
    }

    fn find(&self, provider: Provider) -> Option<(Store, Login)> {
        if !self.access.fresh_login {
            return Store::find_for(provider, &self.paths, &self.access.sandbox);
        }
        if !self.completed.borrow().contains(&provider) {
            return None;
        }
        let store = Store::own(provider, &self.paths);
        let login = store.load().ok().flatten()?;
        Some((store, login))
    }

    async fn token(&self, provider: Provider, rejected: Option<&str>) -> Result<Option<Login>, Failure> {
        let good = |l: &Login| fresh(l, MARGIN) && rejected != Some(l.access_token());
        let Some((_, login)) = self.find(provider) else { return Ok(None) };
        if good(&login) {
            return Ok(Some(login));
        }
        let mut memory = self.memory[&provider].lock().await;
        let Some((store, login)) = self.find(provider) else { return Ok(None) };
        if good(&login) {
            return Ok(Some(login));
        }
        if fresh(&login, MARGIN) {
            if memory.forced.is_some_and(|t| t.elapsed() < FORCE_INTERVAL) {
                return Ok(Some(login));
            }
            memory.forced = Some(Instant::now());
        }
        let known = memory
            .failed
            .as_ref()
            .filter(|(at, token, _)| at.elapsed() < RETRY_AFTER && token.as_deref() == login.refresh_token());
        let failure = match known {
            Some((.., f)) => f.clone(),
            None => match self.refresh(&store, good).await {
                Ok(l) => {
                    memory.failed = None;
                    return Ok(l);
                }
                Err(f) => {
                    let token = login.refresh_token().map(str::to_owned);
                    memory.failed = Some((Instant::now(), token, f.clone()));
                    f
                }
            },
        };
        if fresh(&login, 10) && !(failure.expired && rejected == Some(login.access_token())) {
            if self.warnings.permit() {
                tracing::warn!("cannot refresh the {provider} login yet: {failure}");
            }
            return Ok(Some(login));
        }
        Err(failure)
    }

    fn local(&self, provider: Provider) -> Store {
        Store::local(provider, &self.paths, &self.access.sandbox)
    }

    async fn refresh(&self, store: &Store, good: impl Fn(&Login) -> bool) -> Result<Option<Login>, Failure> {
        let guard = store.lock(&self.paths).await?;
        let Some(login) = store.load()? else { return Ok(None) };
        if good(&login) {
            return Ok(Some(login));
        }
        let response = guard.during(self.ask_for_token(&login)).await;
        // The agent on the host may have written to the file in the meantime: other fields, a
        // new login, or none at all. Add to what is there now.
        let latest = store.load();
        let replaced = |l: &Login| l.refresh_token() != login.refresh_token();
        match (response, latest) {
            (Ok(_), Ok(None)) => Ok(None),
            (Ok(_), Ok(Some(l))) if replaced(&l) => Ok(Some(l)),
            (Ok(response), latest) => {
                let mut l = latest.ok().flatten().unwrap_or(login);
                l.update(&response)?;
                if let Err(e) = store.save(&l) {
                    tracing::error!("lost a new token of {}: {e:#}", l.provider);
                }
                tracing::info!("refreshed the {} login", l.provider);
                Ok(Some(l))
            }
            // Whoever does not know the lock may have been faster.
            (Err(_), Ok(Some(l))) if replaced(&l) && fresh(&l, 10) => Ok(Some(l)),
            (Err(f), _) if f.expired && store.path == self.local(store.provider).path => {
                let _ = fs::remove_file(&store.path);
                let message = format!(
                    "the {} login made in this sandbox has expired; log in there again, or restart \
                     the sandbox to use the one of this machine",
                    store.provider
                );
                Err(Failure { message, ..f })
            }
            (Err(f), _) => Err(f),
        }
    }

    async fn post(
        &self,
        provider: Provider,
        content_type: &str,
        body: String,
    ) -> Result<(StatusCode, String)> {
        let req = http::Request::builder()
            .method(Method::POST)
            .uri((self.token_url)(provider))
            .header(CONTENT_TYPE, content_type)
            .body(Body::full(body))?;
        self.send(req).await
    }

    async fn send(&self, mut req: http::Request<Body>) -> Result<(StatusCode, String)> {
        let h = req.headers_mut();
        h.insert(USER_AGENT, AGENT.parse()?);
        h.insert(ACCEPT, "application/json".parse()?);
        h.insert(ACCEPT_ENCODING, "identity".parse()?);
        let host = req.uri().host().unwrap_or_default().to_owned();
        let run = async {
            let resp = self.http.request(req).await?;
            let status = resp.status();
            match resp.into_body().buffer(MAX_RESPONSE).await.map_err(|e| anyhow!(e))? {
                Buffered::Complete(b) => Ok((status, String::from_utf8_lossy(&b).into_owned())),
                Buffered::TooLarge(_) => bail!("response too large"),
            }
        };
        let r = tokio::time::timeout(HTTP_TIMEOUT, run).await;
        r.context("timeout").and_then(|r| r).with_context(|| format!("request to {host} failed"))
    }

    async fn ask_for_token(&self, login: &Login) -> Result<Value, Failure> {
        let provider = login.provider;
        let mut body = json!({
            "grant_type": "refresh_token",
            "refresh_token": login.refresh_token(),
            "client_id": login.client_id(),
        });
        match provider {
            Provider::Claude => {
                if let Some(s) = login.scope() {
                    body["scope"] = s.into();
                }
            }
            Provider::Codex => body["scope"] = "openid profile email".into(),
        }
        let (status, text) = self.post(provider, "application/json", body.to_string()).await?;
        if status.is_success() {
            return Ok(serde_json::from_str(&text).context("unexpected response to the refresh")?);
        }
        if is_final(status, &text) {
            let message = format!("the {provider} login has expired; renew it with: banka login {provider}");
            return Err(Failure { message, expired: true });
        }
        Err(anyhow!("cannot refresh the {provider} login: {status}").into())
    }

    async fn exchange(&self, provider: Provider, content_type: &str, body: String) -> Result<Reply> {
        let (status, text) = self.post(provider, content_type, body).await?;
        if !status.is_success() {
            return Ok(Reply::Refused { code: status.as_u16(), body: text });
        }
        let response = serde_json::from_str(&text).context("unexpected response to the login")?;
        let mut login = Login::new(provider, &response)?;
        self.add_profile(&mut login).await;
        // Anybody in the sandbox can log in, with whatever account. Other sandboxes must not end
        // up with that unless the user has asked for it.
        let store = if self.access.fresh_login {
            Store::own(provider, &self.paths)
        } else {
            Store::local(provider, &self.paths, &self.access.sandbox)
        };
        let guard = store.lock(&self.paths).await;
        store.save(&login)?;
        drop(guard);
        self.completed.borrow_mut().insert(provider);
        tracing::info!("saved a new {provider} login");
        Ok(Reply::Login { login: login.without_refresh_token().into_json() })
    }

    async fn add_profile(&self, login: &mut Login) {
        if !login.is_claude_without_plan() {
            return;
        }
        let profile = async {
            let req = http::Request::builder()
                .uri(&self.profile_url)
                .header(AUTHORIZATION, format!("Bearer {}", login.access_token()))
                .body(Body::empty())?;
            let (status, text) = self.send(req).await?;
            if !status.is_success() {
                bail!("{status}");
            }
            Ok(serde_json::from_str::<Value>(&text)?)
        };
        match profile.await {
            Ok(p) => login.set_claude_profile(&p),
            Err(e) => tracing::warn!("cannot find out the Claude plan: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::PathBuf;

    use tokio::net::TcpListener;

    use super::*;
    use crate::util::{hex, random, write_json};

    const HOUR: u64 = 3600;

    struct Fixture {
        paths: Paths,
        requests: Rc<Cell<u32>>,
        error: Rc<RefCell<Option<(u16, &'static str)>>>,
        meanwhile: Rc<RefCell<Box<dyn Fn()>>>,
        profile: Rc<RefCell<(Value, Vec<String>)>>,
        asked: Rc<RefCell<Value>>,
        port: u16,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.paths.home);
        }
    }

    impl Fixture {
        async fn new() -> Self {
            let home = std::env::temp_dir().join(format!("banka-helper-{}", hex(&random::<8>())));
            let paths = Paths::in_dirs(&home, &home);
            fs::create_dir_all(&paths.credentials).unwrap();
            fs::create_dir_all(home.join(".claude")).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let f = Self {
                paths,
                requests: Rc::default(),
                error: Rc::default(),
                meanwhile: Rc::new(RefCell::new(Box::new(|| ()))),
                profile: Rc::default(),
                asked: Rc::default(),
                port: listener.local_addr().unwrap().port(),
            };
            let (requests, error, meanwhile) = (f.requests.clone(), f.error.clone(), f.meanwhile.clone());
            let (profile, asked) = (f.profile.clone(), f.asked.clone());
            tokio::task::spawn_local(async move {
                loop {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let mut buf = Vec::new();
                    while !buf.ends_with(b"}") && !(buf.starts_with(b"GET ") && buf.ends_with(b"\r\n\r\n")) {
                        assert!(s.read_buf(&mut buf).await.unwrap() > 0);
                    }
                    if buf.starts_with(b"GET /profile ") {
                        let head = String::from_utf8(buf).unwrap().to_ascii_lowercase();
                        let token = head.split("authorization: bearer ").nth(1).unwrap().lines().next();
                        profile.borrow_mut().1.push(token.unwrap().to_owned());
                        let body = profile.borrow().0.to_string();
                        let status = if body == "null" { 500 } else { 200 };
                        let r =
                            format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                        s.write_all(r.as_bytes()).await.unwrap();
                        continue;
                    }
                    let body = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    *asked.borrow_mut() = serde_json::from_slice(&buf[body..]).unwrap();
                    requests.set(requests.get() + 1);
                    (meanwhile.borrow())();
                    let n = requests.get();
                    let ok = json!({"access_token": format!("access{n}"),
                        "refresh_token": format!("refresh{n}"), "expires_in": HOUR})
                    .to_string();
                    let (status, body) = match *error.borrow() {
                        Some((status, body)) => (status, body.to_owned()),
                        None => (200, ok),
                    };
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    s.write_all((head + &body).as_bytes()).await.unwrap();
                }
            });
            f
        }

        fn server(&self, fresh_login: bool) -> Server {
            let access = Access {
                sandbox: "box".into(),
                providers: vec![Provider::Claude],
                secrets: vec!["mine".into()],
                fresh_login,
            };
            let port = self.port;
            Server {
                http: HttpClient::new(HttpClientConfig::default()),
                token_url: Box::new(move |_| format!("http://127.0.0.1:{port}/token")),
                profile_url: format!("http://127.0.0.1:{port}/profile"),
                ..Server::new(self.paths.clone(), access)
            }
        }

        fn host_file(&self) -> PathBuf {
            self.paths.home.join(".claude/.credentials.json")
        }

        fn host_login(&self, name: &str, lifetime: u64) {
            write_login(&self.host_file(), name, lifetime);
        }

        fn on_host(&self) -> Value {
            crate::util::read_json(&self.host_file()).unwrap()
        }
    }

    fn write_login(path: &std::path::Path, name: &str, lifetime: u64) {
        let login = json!({"other": "kept", "claudeAiOauth": {
            "accessToken": format!("access-{name}"), "refreshToken": format!("refresh-{name}"),
            "expiresAt": (now() + lifetime) * 1000, "subscriptionType": "max"}});
        write_json(path, &login).unwrap();
    }

    fn token(r: Result<Option<Login>, Failure>) -> String {
        r.unwrap().unwrap().access_token().to_owned()
    }

    async fn with<F: Future<Output = ()>>(test: impl FnOnce(Rc<Fixture>) -> F) {
        let run = async { test(Rc::new(Fixture::new().await)).await };
        tokio::task::LocalSet::new().run_until(run).await;
    }

    const CLAUDE: Provider = Provider::Claude;

    #[tokio::test]
    async fn refreshes_once_and_writes_back() {
        with(async |f| {
            f.host_login("old", 100);
            let s = f.server(false);
            let file = f.host_file();
            *f.meanwhile.borrow_mut() = Box::new(move || {
                let mut v: Value = crate::util::read_json(&file).unwrap();
                v["added"] = "too".into();
                write_json(&file, &v).unwrap();
            });
            let all = futures_util::future::join_all((0..5).map(|_| s.token(CLAUDE, None))).await;
            assert!(all.into_iter().all(|r| token(r) == "access1"));
            assert_eq!(f.requests.get(), 1);
            let expected = json!({"grant_type": "refresh_token", "refresh_token": "refresh-old",
                "client_id": CLAUDE.client_id()});
            assert_eq!(*f.asked.borrow(), expected);
            let v = f.on_host();
            assert_eq!(v["claudeAiOauth"]["refreshToken"], "refresh1");
            assert_eq!((&v["other"], &v["added"]), (&json!("kept"), &json!("too")));
            assert!(!f.paths.home.join(".claude/.oauth_refresh.lock").exists());
        })
        .await;
    }

    #[tokio::test]
    async fn a_new_login_survives_a_refresh() {
        with(async |f| {
            f.host_login("old", 0);
            let s = f.server(false);
            let g = f.clone();
            *f.meanwhile.borrow_mut() = Box::new(move || g.host_login("new", HOUR));
            assert_eq!(token(s.token(CLAUDE, None).await), "access-new");
            assert_eq!(f.on_host()["claudeAiOauth"]["refreshToken"], "refresh-new");
            f.host_login("old", 0);
            *f.error.borrow_mut() = Some((400, r#"{"error": "invalid_grant"}"#));
            assert_eq!(token(s.token(CLAUDE, None).await), "access-new");
            f.host_login("old", 0);
            *f.error.borrow_mut() = None;
            let file = f.host_file();
            *f.meanwhile.borrow_mut() = Box::new(move || fs::remove_file(&file).unwrap());
            assert!(s.token(CLAUDE, None).await.unwrap().is_none());
            assert!(!f.host_file().exists());
            *f.meanwhile.borrow_mut() = Box::new(|| ());
        })
        .await;
    }

    #[tokio::test]
    async fn rejections_do_not_use_up_refresh_tokens() {
        with(async |f| {
            f.host_login("old", HOUR);
            let s = f.server(false);
            assert_eq!(token(s.token(CLAUDE, Some("access-older")).await), "access-old");
            assert_eq!(f.requests.get(), 0);
            assert_eq!(token(s.token(CLAUDE, Some("access-old")).await), "access1");
            for _ in 0..5 {
                assert_eq!(token(s.token(CLAUDE, Some("access1")).await), "access1");
            }
            assert_eq!(f.requests.get(), 1);
        })
        .await;
    }

    #[tokio::test]
    async fn failures() {
        with(async |f| {
            f.host_login("old", 0);
            *f.error.borrow_mut() = Some((403, "<html>captive portal</html>"));
            let s = f.server(false);
            for _ in 0..3 {
                assert!(!s.token(CLAUDE, None).await.err().unwrap().expired);
            }
            assert_eq!(f.requests.get(), 1);
            f.host_login("short", 60);
            assert_eq!(token(s.token(CLAUDE, None).await), "access-short");
            assert_eq!(f.requests.get(), 2);

            *f.error.borrow_mut() = Some((400, r#"{"error": "invalid_grant"}"#));
            f.host_login("dead", 0);
            assert!(s.token(CLAUDE, None).await.err().unwrap().expired);
        })
        .await;
    }

    #[tokio::test]
    async fn a_refresh_outlives_the_sandbox() {
        with(async |f| {
            f.host_login("old", 0);
            let (ours, theirs) = socket::pair().unwrap();
            theirs.set_nonblocking(true).unwrap();
            let request = Request::Token { provider: CLAUDE, rejected: None };
            banka_proto::write_message(&mut &ours, &(1u64, request)).unwrap();
            let ours = RefCell::new(Some(ours));
            *f.meanwhile.borrow_mut() = Box::new(move || {
                ours.borrow_mut().take();
                std::thread::sleep(Duration::from_millis(100));
            });
            let (paths, port) = (f.paths.clone(), f.port);
            let helper = tokio::task::spawn_blocking(move || {
                let access = Access {
                    sandbox: "box".into(),
                    providers: vec![CLAUDE],
                    secrets: vec![],
                    fresh_login: false,
                };
                let server = Server {
                    token_url: Box::new(move |_| format!("http://127.0.0.1:{port}/token")),
                    ..Server::new(paths, access)
                };
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                tokio::task::LocalSet::new().block_on(&rt, serve(theirs, server)).unwrap();
            });
            helper.await.unwrap();
            assert_eq!(f.on_host()["claudeAiOauth"]["refreshToken"], "refresh1");
        })
        .await;
    }

    #[tokio::test]
    async fn a_dead_local_login_makes_way() {
        with(async |f| {
            *f.error.borrow_mut() = Some((400, r#"{"error": "invalid_grant"}"#));
            let local = Store::local(CLAUDE, &f.paths, "box").path;
            fs::create_dir_all(local.parent().unwrap()).unwrap();
            write_login(&local, "local", 0);
            let s = f.server(false);
            assert!(s.token(CLAUDE, None).await.is_err_and(|e| e.message.contains("in this sandbox")));
            assert!(!local.exists());
            f.host_login("host", HOUR);
            assert_eq!(token(s.token(CLAUDE, None).await), "access-host");
            f.host_login("host", 0);
            assert!(s.token(CLAUDE, None).await.is_err());
            assert!(f.host_file().exists());
        })
        .await;
    }

    #[tokio::test]
    async fn logins_stay_in_their_sandbox() {
        with(async |f| {
            let exchange = async |s: &Server| {
                let store = |s: &Server| s.find(CLAUDE).map(|(store, _)| store.path);
                let before = store(s);
                let r = s.exchange(CLAUDE, "application/json", "{}".into()).await.unwrap();
                assert!(matches!(r, Reply::Login { .. }));
                (before, store(s).unwrap())
            };
            f.host_login("host", HOUR);
            let s = f.server(false);
            let (before, after) = exchange(&s).await;
            assert_eq!(before, Some(f.host_file()));
            assert_eq!(after, f.paths.credentials.join("sandboxes/box/claude.json"));
            assert_eq!(token(s.token(CLAUDE, None).await), "access1");
            let (store, l) = Store::find(CLAUDE, &f.paths).unwrap();
            assert_eq!((store.path, l.access_token()), (f.host_file(), "access-host"));
            crate::creds::store::forget_sandbox(&f.paths, "box").unwrap();
            assert_eq!(token(s.token(CLAUDE, None).await), "access-host");

            let s = f.server(true);
            assert!(s.token(CLAUDE, None).await.unwrap().is_none());
            let (before, after) = exchange(&s).await;
            assert_eq!((before, after), (None, f.paths.credentials.join("claude.json")));
            assert_eq!(token(s.token(CLAUDE, None).await), "access2");
            assert_eq!(Store::find(CLAUDE, &f.paths).unwrap().1.access_token(), "access2");
        })
        .await;
    }

    #[tokio::test]
    async fn a_rejected_token_of_a_dead_login_is_not_handed_out_again() {
        with(async |f| {
            f.host_login("host", HOUR);
            *f.error.borrow_mut() = Some((400, r#"{"error": "invalid_grant"}"#));
            let s = f.server(false);
            assert_eq!(token(s.token(CLAUDE, None).await), "access-host");
            assert!(s.token(CLAUDE, Some("access-host")).await.err().unwrap().expired);
        })
        .await;
    }

    #[tokio::test]
    async fn a_new_login_knows_the_subscription() {
        with(async |f| {
            let organization = json!({"organization_type": "claude_max", "rate_limit_tier": "max_20x"});
            f.profile.borrow_mut().0 = json!({"organization": organization});
            let s = f.server(true);
            let r = s.exchange(CLAUDE, "application/json", "{}".into()).await.unwrap();
            assert_eq!(f.profile.borrow().1, ["access1"]);
            let Reply::Login { login } = r else { panic!() };
            let saved = Store::find(CLAUDE, &f.paths).unwrap().1.into_json();
            for l in [&login, &saved] {
                assert_eq!(l["claudeAiOauth"]["subscriptionType"], "max");
                assert_eq!(l["claudeAiOauth"]["rateLimitTier"], "max_20x");
            }
            assert_eq!(saved["claudeAiOauth"]["refreshToken"], "refresh1");
            assert!(!login.to_string().contains("refresh1"));

            f.profile.borrow_mut().0 = Value::Null;
            s.exchange(CLAUDE, "application/json", "{}".into()).await.unwrap();
            let (_, l) = Store::find(CLAUDE, &f.paths).unwrap();
            assert_eq!((l.access_token(), l.describe()), ("access2", "Claude account".into()));
        })
        .await;
    }

    #[tokio::test]
    async fn a_refused_login_changes_nothing() {
        with(async |f| {
            *f.error.borrow_mut() = Some((400, r#"{"error": "invalid_grant"}"#));
            let s = f.server(true);
            let r = s.exchange(CLAUDE, "application/json", "{}".into()).await.unwrap();
            assert!(matches!(r, Reply::Refused { code: 400, body } if body.contains("invalid_grant")));
            assert!(Store::find(CLAUDE, &f.paths).is_none());
            assert!(s.token(CLAUDE, None).await.unwrap().is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn only_what_the_sandbox_may_use() {
        with(async |f| {
            f.host_login("host", HOUR);
            let info = |env: &str| secrets::Info {
                env: env.into(),
                hosts: vec![],
                placeholder: "p".into(),
                headers: vec![],
            };
            let mut all = Secrets::default();
            for name in ["mine", "other"] {
                let s = secrets::Secret { info: info(name), value: format!("value-{name}") };
                all.0.insert(name.into(), s);
            }
            all.save(&f.paths).unwrap();
            write_json(&f.paths.home.join(".claude.json"), &json!({"oauthAccount": {"a": 1}, "b": 2}))
                .unwrap();
            let server = f.server(false);
            let hello = server.access.hello(&f.paths).unwrap();
            assert_eq!(hello.account, Some(json!({"a": 1})));
            assert_eq!(f.server(true).access.hello(&f.paths).unwrap().account, None);
            let mut without = f.server(false).access;
            without.providers.clear();
            assert_eq!(without.hello(&f.paths).unwrap().account, None);
            let hello = serde_json::to_string(&hello).unwrap();
            assert!(
                hello.contains("mine") && !hello.contains("other") && !hello.contains("value"),
                "{hello}"
            );

            let (ours, theirs) = socket::pair().unwrap();
            ours.set_nonblocking(true).unwrap();
            theirs.set_nonblocking(true).unwrap();
            tokio::task::spawn_local(serve(theirs, server));
            let helper = Helper::new(ours).unwrap();
            let secret = |n: &str| helper.request(Request::Secret { name: n.into() });
            let token = |provider| helper.request(Request::Token { provider, rejected: None });
            let (a, b, c, d) =
                tokio::join!(secret("mine"), secret("other"), token(CLAUDE), token(Provider::Codex));
            assert!(matches!(a.unwrap(), Reply::Secret { value } if value == "value-mine"));
            assert!(matches!(b.unwrap(), Reply::Error(_)));
            let Reply::Login { login } = c.unwrap() else { panic!() };
            assert!(!login.to_string().contains("refresh"));
            assert!(matches!(d.unwrap(), Reply::Error(_)));
        })
        .await;
    }

    #[test]
    fn final_answers() {
        let is = |status: u16, body| is_final(StatusCode::from_u16(status).unwrap(), body);
        assert!(is(400, r#"{"error": "invalid_grant"}"#));
        assert!(is(401, r#"{"error": {"code": "refresh_token_reused"}}"#));
        assert!(!is(400, r#"{"error": "invalid_request"}"#));
        assert!(!is(403, "blocked by the proxy: invalid_grant"));
        assert!(!is(500, r#"{"error": "invalid_grant"}"#));
    }
}
