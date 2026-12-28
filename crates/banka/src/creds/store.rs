use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use banka_os::{identity, open_dir};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, json};

use super::Provider;
use crate::paths::{Paths, private_dir};
use crate::util::{FileLock, now, now_ns, read_json, write_json};

#[derive(Clone)]
pub struct Login {
    pub provider: Provider,
    root: Value,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub provider: Provider,
    pub path: PathBuf,
    pub own: bool,
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str().filter(|s| !s.is_empty())
}

pub fn claims(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

fn fake_jwt(jwt: &str, signature: &str) -> String {
    let payload = jwt.split('.').nth(1).unwrap_or("e30");
    format!("{}.{payload}.{signature}", URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#))
}

pub fn rfc3339(secs: u64) -> String {
    let (days, s) = (secs / 86400, secs % 86400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

impl Login {
    fn parse(provider: Provider, root: Value) -> Option<Self> {
        let l = Self { provider, root };
        (l.access().is_some() && l.refresh_token().is_some()).then_some(l)
    }

    fn section(&self) -> &Value {
        let key = match self.provider {
            Provider::Claude => "claudeAiOauth",
            Provider::Codex => "tokens",
        };
        self.root.get(key).unwrap_or(&Value::Null)
    }

    fn access(&self) -> Option<&str> {
        let key = match self.provider {
            Provider::Claude => "accessToken",
            Provider::Codex => "access_token",
        };
        text(self.section(), key)
    }

    pub fn access_token(&self) -> &str {
        self.access().unwrap_or_default()
    }

    pub fn refresh_token(&self) -> Option<&str> {
        let key = match self.provider {
            Provider::Claude => "refreshToken",
            Provider::Codex => "refresh_token",
        };
        text(self.section(), key)
    }

    pub fn scope(&self) -> Option<String> {
        let scopes = self.section().get("scopes")?.as_array()?;
        Some(scopes.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).filter(|s| !s.is_empty())
    }

    pub fn client_id(&self) -> &str {
        text(self.section(), "clientId").unwrap_or(self.provider.client_id())
    }

    pub fn expires_at(&self) -> u64 {
        match self.provider {
            Provider::Claude => self.section().get("expiresAt").and_then(Value::as_u64).unwrap_or(0) / 1000,
            Provider::Codex => claims(self.access_token()).and_then(|c| c.get("exp")?.as_u64()).unwrap_or(0),
        }
    }

    pub fn describe(&self) -> String {
        let s = self.section();
        match self.provider {
            Provider::Claude => match text(s, "subscriptionType") {
                Some(plan) => format!("Claude {plan} subscription"),
                None => "Claude account".into(),
            },
            Provider::Codex => {
                let plan = text(s, "id_token").and_then(claims);
                let plan = plan
                    .as_ref()
                    .and_then(|c| text(c.get("https://api.openai.com/auth")?, "chatgpt_plan_type"));
                format!("ChatGPT {}", plan.unwrap_or("account"))
            }
        }
    }

    pub fn update(&mut self, response: &Value) -> Result<()> {
        let now_ms = now_ns() / 1_000_000;
        let access = text(response, "access_token");
        let after = |key: &str| response.get(key).and_then(Value::as_u64).map(|s| now_ms + s * 1000);
        let mut set = Map::new();
        match self.provider {
            Provider::Claude => {
                set.insert("accessToken".into(), access.context("no access token in the response")?.into());
                if let Some(r) = text(response, "refresh_token") {
                    set.insert("refreshToken".into(), r.into());
                }
                set.insert("expiresAt".into(), after("expires_in").unwrap_or(now_ms + 3_600_000).into());
                if let Some(t) = after("refresh_token_expires_in") {
                    set.insert("refreshTokenExpiresAt".into(), t.into());
                }
                if let Some(s) = text(response, "scope") {
                    set.insert("scopes".into(), s.split_whitespace().collect::<Vec<_>>().into());
                }
            }
            Provider::Codex => {
                for key in ["id_token", "access_token", "refresh_token"] {
                    if let Some(t) = text(response, key) {
                        set.insert(key.into(), t.into());
                    }
                }
                let id = set.get("id_token").and_then(Value::as_str).and_then(claims);
                let id = id
                    .as_ref()
                    .and_then(|c| text(c.get("https://api.openai.com/auth")?, "chatgpt_account_id"));
                if let Some(id) = id {
                    set.insert("account_id".into(), id.into());
                }
                self.root["last_refresh"] = rfc3339(now_ms / 1000).into();
            }
        }
        let key = match self.provider {
            Provider::Claude => "claudeAiOauth",
            Provider::Codex => "tokens",
        };
        if !self.root[key].is_object() {
            self.root[key] = json!({});
        }
        self.root[key].as_object_mut().context("damaged login")?.extend(set);
        Ok(())
    }

    pub fn new(provider: Provider, response: &Value) -> Result<Self> {
        let root = match provider {
            Provider::Claude => json!({}),
            Provider::Codex => json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null}),
        };
        let mut l = Self { provider, root };
        l.update(response)?;
        if l.access().is_none() || l.refresh_token().is_none() {
            bail!("incomplete login response");
        }
        Ok(l)
    }

    /// Adds what `/api/oauth/profile` says. Claude Code derives from it whether the user has a
    /// subscription; without, it assumes pay-per-use.
    pub fn set_claude_profile(&mut self, profile: &Value) {
        let org = profile.get("organization").unwrap_or(&Value::Null);
        let plan = match text(org, "organization_type") {
            Some("claude_max") => Some("max"),
            Some("claude_pro") => Some("pro"),
            Some("claude_team") => Some("team"),
            Some("claude_enterprise") => Some("enterprise"),
            _ => None,
        };
        let section = &mut self.root["claudeAiOauth"];
        section["subscriptionType"] = plan.into();
        section["rateLimitTier"] = org.get("rate_limit_tier").cloned().unwrap_or(Value::Null);
    }

    pub fn is_claude_without_plan(&self) -> bool {
        self.provider == Provider::Claude && text(self.section(), "subscriptionType").is_none()
    }

    /// The same file with placeholders, for the guest. Only fields that are known to be
    /// harmless are copied.
    pub fn for_guest(&self, tokens: &Placeholders) -> Value {
        let s = self.section();
        match self.provider {
            Provider::Claude => {
                let mut out = json!({
                    "accessToken": tokens.access(self),
                    "refreshToken": tokens.refresh(self.provider),
                });
                let keep = [
                    "expiresAt",
                    "refreshTokenExpiresAt",
                    "scopes",
                    "subscriptionType",
                    "rateLimitTier",
                    "clientId",
                ];
                for key in keep {
                    if let Some(v) = s.get(key) {
                        out[key] = v.clone();
                    }
                }
                json!({"claudeAiOauth": out})
            }
            Provider::Codex => json!({
                "auth_mode": "chatgpt",
                "OPENAI_API_KEY": null,
                "tokens": {
                    "id_token": tokens.id(self),
                    "access_token": tokens.access(self),
                    "refresh_token": tokens.refresh(self.provider),
                    "account_id": s.get("account_id").cloned().unwrap_or(Value::Null),
                },
                "last_refresh": rfc3339(now()),
            }),
        }
    }

    pub fn token_response(&self, tokens: &Placeholders) -> Value {
        let left = self.expires_at().saturating_sub(now()).max(60);
        let mut r = json!({
            "token_type": "Bearer",
            "access_token": tokens.access(self),
            "refresh_token": tokens.refresh(self.provider),
            "expires_in": left,
        });
        match self.provider {
            Provider::Claude => {
                if let Some(scope) = self.scope() {
                    r["scope"] = scope.into();
                }
            }
            Provider::Codex => r["id_token"] = tokens.id(self).into(),
        }
        r
    }

    pub fn without_refresh_token(&self) -> Self {
        let mut l = self.clone();
        let (section, key) = match self.provider {
            Provider::Claude => ("claudeAiOauth", "refreshToken"),
            Provider::Codex => ("tokens", "refresh_token"),
        };
        l.root = json!({ section: l.root[section].take() });
        if let Some(s) = l.root[section].as_object_mut() {
            s.remove(key);
        }
        l
    }

    pub fn into_json(self) -> Value {
        self.root
    }

    pub fn from_json(provider: Provider, root: Value) -> Self {
        Self { provider, root }
    }
}

#[derive(Debug, Clone)]
pub struct Placeholders {
    pub id: String,
}

impl Placeholders {
    pub fn matches(&self, token: &str) -> bool {
        token.contains(&self.id)
    }

    /// Agents notice a refresh by the token being different, so derive it from the real one.
    fn unique(&self, token: &str) -> String {
        let hash = crate::util::sha256(&[self.id.as_bytes(), token.as_bytes()]);
        format!("{}{}", self.id, &hash[..24])
    }

    pub fn access(&self, l: &Login) -> String {
        let unique = self.unique(l.access_token());
        match l.provider {
            Provider::Claude => format!("sk-ant-oat01-{unique}-placeholder"),
            Provider::Codex => fake_jwt(l.access_token(), &unique),
        }
    }

    pub fn refresh(&self, p: Provider) -> String {
        match p {
            Provider::Claude => format!("sk-ant-ort01-{}-placeholder", self.id),
            Provider::Codex => format!("rt_{}_placeholder", self.id),
        }
    }

    fn id(&self, l: &Login) -> String {
        fake_jwt(text(l.section(), "id_token").unwrap_or_default(), &self.id)
    }
}

const STALE: Duration = Duration::from_secs(60);
const HEARTBEAT: Duration = if cfg!(test) { Duration::from_millis(100) } else { Duration::from_secs(6) };
const RENEW: Duration = if cfg!(test) { Duration::from_millis(20) } else { Duration::from_secs(2) };
const WAIT: Duration = Duration::from_secs(75);
const WAIT_FOR_US: Duration = Duration::from_secs(150);
const POLL: Duration = Duration::from_millis(50);

struct DirLock {
    path: PathBuf,
    dir: fs::File,
}

fn look_at(path: &Path) -> io::Result<((u64, u64), SystemTime)> {
    let dir = open_dir(path)?;
    Ok((identity(&dir)?, dir.metadata()?.modified()?))
}

impl DirLock {
    async fn acquire(path: PathBuf) -> Result<Self> {
        let start = Instant::now();
        let mut seen = None;
        loop {
            match fs::create_dir(&path) {
                Ok(()) => {
                    let dir = open_dir(&path);
                    let dir = dir.with_context(|| format!("lost the lock {}", path.display()))?;
                    return Ok(Self { path, dir });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("cannot lock {}", path.display())),
            }
            let look = || look_at(&path).ok();
            if let Some(now) = look() {
                let since = match seen {
                    Some((before, since)) if before == now => since,
                    _ => seen.insert((now, Instant::now())).1,
                };
                let old = SystemTime::now().duration_since(now.1).is_ok_and(|a| a > STALE);
                let dead = since.elapsed() > STALE || (old && since.elapsed() > HEARTBEAT);
                if dead && look() == Some(now) {
                    let _ = fs::remove_dir(&path);
                }
            }
            if start.elapsed() > WAIT {
                bail!("{} is locked by another process", path.display());
            }
            tokio::time::sleep(POLL).await;
        }
    }

    fn renew(&self) {
        let _ = self.dir.set_modified(SystemTime::now());
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let ours = identity(&self.dir).is_ok_and(|a| look_at(&self.path).is_ok_and(|(b, _)| a == b));
        if ours {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

pub struct Guard {
    _file: FileLock,
    dir: Option<DirLock>,
}

impl Guard {
    pub async fn during<T>(&self, work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        loop {
            match tokio::time::timeout(RENEW, &mut work).await {
                Ok(r) => return r,
                Err(_) => self.dir.iter().for_each(DirLock::renew),
            }
        }
    }
}

fn lock_path(provider: Provider, paths: &Paths) -> PathBuf {
    paths.credentials.join(format!("{provider}.lock"))
}

fn local_dir(paths: &Paths, sandbox: &str) -> PathBuf {
    paths.credentials.join("sandboxes").join(sandbox)
}

pub fn forget_sandbox(paths: &Paths, sandbox: &str) -> Result<()> {
    let dir = local_dir(paths, sandbox);
    match fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("cannot remove {}", dir.display()))
        }
        _ => Ok(()),
    }
}

pub fn agent_dir(variable: &str) -> Option<PathBuf> {
    // Tests must not come near real logins.
    env::var_os(variable).filter(|v| !v.is_empty() && !cfg!(test)).map(PathBuf::from)
}

pub fn host_path(provider: Provider, home: &Path) -> PathBuf {
    let dir = |var: &str, default: &str| agent_dir(var).unwrap_or_else(|| home.join(default));
    match provider {
        Provider::Claude => dir("CLAUDE_CONFIG_DIR", ".claude").join(".credentials.json"),
        Provider::Codex => dir("CODEX_HOME", ".codex").join("auth.json"),
    }
}

impl Store {
    pub fn own(provider: Provider, paths: &Paths) -> Self {
        Self { provider, path: paths.credentials.join(format!("{provider}.json")), own: true }
    }

    pub fn local(provider: Provider, paths: &Paths, sandbox: &str) -> Self {
        let path = local_dir(paths, sandbox).join(format!("{provider}.json"));
        Self { provider, path, own: true }
    }

    fn found(self) -> Option<(Self, Login)> {
        let login = self.load().ok().flatten()?;
        Some((self, login))
    }

    pub fn find(provider: Provider, paths: &Paths) -> Option<(Self, Login)> {
        let host = Self { provider, path: host_path(provider, &paths.home), own: false };
        Self::own(provider, paths).found().or_else(|| host.found())
    }

    pub fn find_for(provider: Provider, paths: &Paths, sandbox: &str) -> Option<(Self, Login)> {
        Self::local(provider, paths, sandbox).found().or_else(|| Self::find(provider, paths))
    }

    pub fn load(&self) -> Result<Option<Login>> {
        if !self.path.exists() {
            return Ok(None);
        }
        Ok(Login::parse(self.provider, read_json(&self.path)?))
    }

    pub fn save(&self, login: &Login) -> Result<()> {
        // Replace the file a symlink points to, not the symlink.
        let path = banka_os::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
        if self.own
            && let Some(dir) = path.parent()
        {
            private_dir(dir)?;
        }
        write_json(&path, &login.root)
    }

    pub async fn lock(&self, paths: &Paths) -> Result<Guard> {
        let path = lock_path(self.provider, paths);
        let start = Instant::now();
        let file = loop {
            match FileLock::try_acquire(&path, true)? {
                Some(l) => break l,
                None if start.elapsed() > WAIT_FOR_US => bail!("{} is locked", path.display()),
                None => tokio::time::sleep(POLL).await,
            }
        };
        let dir = match self.path.parent() {
            Some(d) if !self.own && self.provider == Provider::Claude => {
                Some(DirLock::acquire(d.join(".oauth_refresh.lock")).await?)
            }
            _ => None,
        };
        Ok(Guard { _file: file, dir })
    }

    pub fn remove(&self, paths: &Paths) -> Result<()> {
        let _lock = FileLock::acquire(&lock_path(self.provider, paths), true)?;
        fs::remove_file(&self.path).with_context(|| self.path.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{hex, random};

    fn jwt(claims: &Value) -> String {
        format!("aGVhZA.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    #[test]
    fn dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_767_225_599), "2025-12-31T23:59:59Z");
    }

    #[test]
    fn claude_login() {
        let root = json!({"mcpOAuth": {"x": "secret"}, "claudeAiOauth": {
            "accessToken": "real-access", "refreshToken": "real-refresh", "expiresAt": 5000,
            "scopes": ["user:inference", "user:profile"], "subscriptionType": "max",
            "rateLimitTier": "t", "unknown": "secret"}});
        let mut l = Login::parse(Provider::Claude, root).unwrap();
        let ph = Placeholders { id: "banka0123456789".into() };
        let guest = l.for_guest(&ph).to_string();
        for leak in ["real-", "secret", "mcpOAuth"] {
            assert!(!guest.contains(leak), "{guest}");
        }
        assert!(guest.contains("\"max\"") && guest.contains("user:inference"));
        assert!(!l.token_response(&ph).to_string().contains("real-"));
        assert!(!l.without_refresh_token().into_json().to_string().contains("refresh"));

        let before = ph.access(&l);
        l.update(&json!({"access_token": "new", "expires_in": 3600, "scope": "a b"})).unwrap();
        assert_ne!(ph.access(&l), before);
        assert!(ph.matches(&before) && !ph.matches("sk-ant-oat01-other"));
        assert_eq!((l.access_token(), l.refresh_token()), ("new", Some("real-refresh")));
        assert_eq!(l.scope().unwrap(), "a b");
        assert!(l.expires_at() > now() + 3500);
        assert_eq!(l.root["mcpOAuth"]["x"], "secret");
    }

    #[test]
    fn claude_plans() {
        let response = json!({"access_token": "a", "refresh_token": "r", "expires_in": 60,
            "refresh_token_expires_in": 3600});
        let ph = Placeholders { id: "banka0123456789".into() };
        for (organization, plan) in [
            ("claude_max", Some("max")),
            ("claude_pro", Some("pro")),
            ("claude_team", Some("team")),
            ("claude_enterprise", Some("enterprise")),
            ("api_customer", None),
        ] {
            let mut l = Login::new(Provider::Claude, &response).unwrap();
            assert!(l.is_claude_without_plan());
            l.set_claude_profile(
                &json!({"organization": {"organization_type": organization, "rate_limit_tier": "t"}}),
            );
            assert_eq!(l.is_claude_without_plan(), plan.is_none(), "{organization}");
            let guest = &l.for_guest(&ph)["claudeAiOauth"];
            assert_eq!((guest["subscriptionType"].as_str(), &guest["rateLimitTier"]), (plan, &json!("t")));
            let expires = guest["refreshTokenExpiresAt"].as_u64().unwrap() / 1000;
            assert!((now() + 3500..now() + 3700).contains(&expires));
        }
        for incomplete in ["access_token", "refresh_token"] {
            let mut r = response.clone();
            r.as_object_mut().unwrap().remove(incomplete);
            assert!(Login::new(Provider::Claude, &r).is_err(), "{incomplete}");
        }
    }

    #[test]
    fn answers_to_the_guest() {
        let ph = Placeholders { id: "banka0123456789".into() };
        let response = json!({"access_token": "real-a", "refresh_token": "real-r", "expires_in": 600,
            "scope": "user:inference user:profile"});
        let l = Login::new(Provider::Claude, &response).unwrap();
        let r = l.token_response(&ph);
        assert_eq!(r["access_token"], l.for_guest(&ph)["claudeAiOauth"]["accessToken"]);
        assert_eq!(r["refresh_token"], l.for_guest(&ph)["claudeAiOauth"]["refreshToken"]);
        assert!(ph.matches(r["access_token"].as_str().unwrap()));
        assert!(ph.matches(r["refresh_token"].as_str().unwrap()));
        assert_eq!((&r["token_type"], &r["scope"]), (&json!("Bearer"), &response["scope"]));
        assert!((590..=600).contains(&r["expires_in"].as_u64().unwrap()));

        let id = jwt(&json!({"email": "me"}));
        let access = jwt(&json!({"exp": now() + 600}));
        let response = json!({"id_token": id, "access_token": access, "refresh_token": "real-r"});
        let r = Login::new(Provider::Codex, &response).unwrap().token_response(&ph);
        assert_eq!(claims(r["id_token"].as_str().unwrap()).unwrap()["email"], "me");
        for key in ["id_token", "access_token", "refresh_token"] {
            assert!(ph.matches(r[key].as_str().unwrap()), "{key}");
            assert_ne!(r[key], response[key]);
        }
    }

    #[test]
    fn codex_login() {
        let id = jwt(
            &json!({"email": "me", "https://api.openai.com/auth": {"chatgpt_account_id": "acc", "chatgpt_plan_type": "plus"}}),
        );
        let access = jwt(&json!({"exp": 4_000_000_000u64}));
        let l = Login::new(
            Provider::Codex,
            &json!({"id_token": id, "access_token": access, "refresh_token": "real"}),
        )
        .unwrap();
        assert_eq!((l.expires_at(), l.describe()), (4_000_000_000, "ChatGPT plus".into()));
        let ph = Placeholders { id: "banka0123456789".into() };
        let g = l.for_guest(&ph);
        let t = g["tokens"]["access_token"].as_str().unwrap();
        assert!(ph.matches(t) && claims(t).unwrap()["exp"] == 4_000_000_000u64);
        assert_eq!(g["tokens"]["account_id"], "acc");
        assert!(!g.to_string().contains("c2ln") && !g.to_string().contains("real"));
    }

    #[tokio::test]
    async fn only_the_file_of_claude_code_has_its_lock() {
        let dir = std::env::temp_dir().join(format!("banka-locks-{}", hex(&random::<8>())));
        let paths = Paths::in_dirs(&dir.join("home"), &dir.join("data"));
        for d in [".claude", ".codex"] {
            fs::create_dir_all(paths.home.join(d)).unwrap();
        }
        fs::create_dir_all(&paths.credentials).unwrap();
        let theirs = paths.home.join(".claude/.oauth_refresh.lock");
        for (store, shared) in [
            (
                Store {
                    provider: Provider::Claude,
                    path: host_path(Provider::Claude, &paths.home),
                    own: false,
                },
                true,
            ),
            (
                Store {
                    provider: Provider::Codex,
                    path: host_path(Provider::Codex, &paths.home),
                    own: false,
                },
                false,
            ),
            (Store::own(Provider::Claude, &paths), false),
        ] {
            let guard = store.lock(&paths).await.unwrap();
            assert_eq!(theirs.exists(), shared, "{store:?}");
            assert!(tokio::time::timeout(RENEW * 5, store.lock(&paths)).await.is_err(), "{store:?}");
            drop(guard);
            assert!(!theirs.exists());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn locks_like_claude_code() {
        let dir = std::env::temp_dir().join(format!("banka-lock-{}", hex(&random::<8>())));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("lock");
        let old = |p: &Path| {
            open_dir(p).unwrap().set_modified(SystemTime::now() - STALE * 2).unwrap();
        };

        fs::create_dir(&path).unwrap();
        old(&path);
        let lock = DirLock::acquire(path.clone()).await.unwrap();
        old(&path);
        let file = FileLock::acquire(&dir.join("file"), true).unwrap();
        let guard = Guard { _file: file, dir: Some(lock) };
        guard.during(tokio::time::sleep(RENEW * 5)).await;
        let age = fs::metadata(&path).unwrap().modified().unwrap().elapsed().unwrap_or_default();
        assert!(age < STALE, "{age:?}");

        fs::rename(&path, dir.join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        drop(guard);
        assert!(path.exists());

        let waiting = tokio::time::timeout(HEARTBEAT * 3, DirLock::acquire(path.clone()));
        assert!(waiting.await.is_err());
        fs::remove_dir(&path).unwrap();
        drop(DirLock::acquire(path.clone()).await.unwrap());
        assert!(!path.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
