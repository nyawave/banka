use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use banka_net::{Ca, GatewayConfig, HOST_NAME, PolicyEvent, PolicyHandle, ProxyConfig, Stats};
use banka_os::socket::{AsyncStream, Listener, Stream};
use banka_proto::{
    CONFIG_PATH, CONTROL_PORT, FS_TAG, FileAction, FileSpec, GuestConfig, MAX_MESSAGE, Mount, Net, Request,
    Response, Root, Service, Stopped,
};
use banka_vmm::{Disk, Exit, NetConfig, NetLink, Vm, VmConfig, VsockHandle, VsockStream, initrd};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::{JoinHandle, spawn_local};

use crate::agents::{self, Agent};
use crate::chats;
use crate::confine;
use crate::creds::broker::Broker;
use crate::creds::helper::{self, Helper};
use crate::creds::store::Placeholders;
use crate::creds::{Provider, secrets};
use crate::ctl::{Ctl, Ready, Reply, Status};
use crate::paths::Paths;
use crate::sandbox::{self, CONSOLE_LOG, DATA_DISK, GUEST_ID, GUEST_USER, NETWORK_LOG, Port, Share, Spec};
use crate::shares;
use crate::sys::{self, AsyncListener};
use crate::template;
use crate::util::{now, now_ns};
use crate::{git, kernel};

static INIT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/banka-init"));

const GUEST_MAC: [u8; 6] = [0x02, 0xba, 0x6b, 0xa0, 0, 2];
const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
const CA_FILE: &str = "/usr/local/share/ca-certificates/banka.crt";
const CACHE_TTL: Duration = Duration::from_secs(1);
const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
pub const STOP_TIMEOUT: Duration = Duration::from_secs(120);
const BUSY_GUEST: Duration = Duration::from_secs(10);
const COPY_BUFFER: usize = 64 << 10;
const MAX_NETWORK_LOG: u64 = 4 << 20;
const LOGS: [&str; 3] = [CONSOLE_LOG, NETWORK_LOG, "network.jsonl.old"];
const TRIM_AFTER: Duration = Duration::from_secs(60);

struct Link(NetLink);

impl banka_net::Link for Link {
    fn poll_recv(&mut self, cx: &mut TaskContext<'_>, f: &mut dyn FnMut(&[u8])) -> Poll<()> {
        self.0.poll_recv(cx, f)
    }
    fn try_send(&mut self, frame: &[u8]) -> bool {
        self.0.try_send(frame)
    }
    fn poll_send_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<()> {
        self.0.poll_send_ready(cx)
    }
    fn flush(&mut self) {
        self.0.flush();
    }
}

struct Published {
    actual: Port,
    task: JoinHandle<()>,
}

struct State {
    paths: Paths,
    spec: RefCell<Spec>,
    vsock: VsockHandle,
    fs: Option<Arc<banka_fs::Server>>,
    policy: PolicyHandle,
    stats: Arc<Stats>,
    broker: Option<Rc<Broker>>,
    ports: RefCell<HashMap<(Port, usize), Published>>,
    started: u64,
    sessions: Cell<usize>,
    last_used: Cell<Instant>,
    stop: Notify,
}

struct Session(Rc<State>);

impl Session {
    fn new(state: &Rc<State>) -> Self {
        state.sessions.set(state.sessions.get() + 1);
        Self(state.clone())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.0.sessions.set(self.0.sessions.get() - 1);
        self.0.last_used.set(Instant::now());
    }
}

async fn read_json<T: serde::de::DeserializeOwned>(s: &mut (impl AsyncReadExt + Unpin)) -> io::Result<T> {
    let len = s.read_u32_le().await? as usize;
    if len > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn to_guest(vsock: &VsockHandle, r: &Request) -> io::Result<VsockStream> {
    let mut s = vsock.connect(CONTROL_PORT).await?;
    s.write_all(&banka_proto::encode(r)?).await?;
    Ok(s)
}

async fn ask_guest(vsock: &VsockHandle, r: &Request) -> Result<()> {
    accepted(vsock, r).await.map(drop)
}

async fn accepted(vsock: &VsockHandle, r: &Request) -> Result<VsockStream> {
    let mut s = to_guest(vsock, r).await?;
    match read_json(&mut s).await? {
        Response::Ok => Ok(s),
        Response::Error { message } => bail!(message),
    }
}

async fn query_guest<T: serde::de::DeserializeOwned>(vsock: &VsockHandle, r: &Request) -> Result<T> {
    Ok(read_json(&mut accepted(vsock, r).await?).await?)
}

impl State {
    fn status(&self) -> Status {
        let stats = self.stats.snapshot();
        Status {
            pid: std::process::id(),
            started: self.started,
            sessions: self.sessions.get(),
            ports: self.ports.borrow().values().map(|p| p.actual).collect(),
            received: stats.tcp_bytes_to_guest,
            sent: stats.tcp_bytes_from_guest,
            logged_in: self.broker.as_ref().is_some_and(|b| b.logged_in.get()),
        }
    }

    fn set_rules(&self, shares: &[Share]) -> Result<()> {
        let rules = shares.iter().map(shares::rules).collect::<Result<Vec<_>>>()?;
        if let Some(fs) = &self.fs {
            rules.into_iter().enumerate().for_each(|(i, r)| fs.set_rules(i, r));
        }
        Ok(())
    }

    fn reload_rules(&self) -> Result<()> {
        self.set_rules(&self.spec.borrow().shares)
    }

    async fn reload(self: &Rc<Self>) -> Result<()> {
        let mut new = Spec::load(&self.paths, &self.spec.borrow().name)?;
        let mut shares = self.spec.borrow().shares.clone();
        for s in &mut shares {
            if let Some(n) = new.shares.iter().find(|n| n.target == s.target) {
                s.rules = n.rules.clone();
            }
        }
        // Ports first, because the rest cannot fail once the rules are known to be valid. The
        // client takes an error to mean that nothing has changed.
        shares.iter().try_for_each(|s| shares::rules(s).map(drop))?;
        std::mem::swap(&mut self.spec.borrow_mut().ports, &mut new.ports);
        if let Err(e) = self.publish().await {
            self.spec.borrow_mut().ports = new.ports;
            let _ = self.publish().await;
            return Err(e);
        }
        self.set_rules(&shares)?;
        self.policy.store(new.network.clone());
        let mut spec = self.spec.borrow_mut();
        spec.shares = shares;
        spec.network = new.network;
        spec.idle_timeout = new.idle_timeout;
        Ok(())
    }

    async fn publish(self: &Rc<Self>) -> Result<()> {
        let mut wanted: Vec<(Port, usize)> = Vec::new();
        for p in &self.spec.borrow().ports {
            let n = wanted.iter().filter(|(q, _)| q == p).count();
            if n == 0 || p.host == 0 {
                wanted.push((*p, n));
            }
        }
        let mut stopped = Vec::new();
        self.ports.borrow_mut().retain(|key, p| {
            let keep = wanted.contains(key);
            if !keep {
                p.task.abort();
                stopped.push(key.0);
            }
            keep
        });
        if !stopped.is_empty() {
            // Let the aborted tasks close their sockets, whose ports may be wanted again.
            tokio::task::yield_now().await;
        }
        let mut errors = Vec::new();
        for key in wanted {
            if self.ports.borrow().contains_key(&key) {
                continue;
            }
            let addr = SocketAddr::new(key.0.address, key.0.host);
            match banka_net::listen(addr).await {
                Ok(l) => {
                    let actual = Port { host: l.local_addr()?.port(), ..key.0 };
                    // Programs try this one first for `localhost`, and Windows takes two seconds to tell
                    // them that nobody listens.
                    let also = SocketAddr::from((Ipv6Addr::LOCALHOST, actual.host));
                    let also = match cfg!(windows) && addr.ip() == Ipv4Addr::LOCALHOST {
                        true => banka_net::listen(also).await.ok(),
                        false => None,
                    };
                    let listeners = [Some(l), also].into_iter().flatten();
                    let all = listeners.map(|l| serve_port(self.clone(), l, actual.guest));
                    let all = futures_util::future::join_all(all);
                    let task = spawn_local(async { drop(all.await) });
                    self.ports.borrow_mut().insert(key, Published { actual, task });
                }
                Err(e) => errors.push(format!("cannot publish on {addr}: {e}")),
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(anyhow!(errors.join("; "))) }
    }
}

async fn serve_port(state: Rc<State>, listener: TcpListener, port: u16) {
    loop {
        let Ok((mut tcp, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let state = state.clone();
        spawn_local(async move {
            let _session = Session::new(&state);
            let run = async {
                let mut guest = to_guest(&state.vsock, &Request::Connect { port }).await?;
                match read_json(&mut guest).await? {
                    Response::Ok => {}
                    Response::Error { .. } => return Ok(()),
                }
                copy_bidirectional_with_sizes(&mut tcp, &mut guest, COPY_BUFFER, COPY_BUFFER).await.map(drop)
            };
            if let Err(e) = run.await {
                tracing::debug!("port {port}: {e}");
            }
        });
    }
}

async fn serve_client(state: Rc<State>, mut client: AsyncStream) -> Result<()> {
    let result = match read_json(&mut client).await? {
        Ctl::Guest { request } => {
            let _session = Session::new(&state);
            let mut guest = to_guest(&state.vsock, &request).await.context("the guest does not answer")?;
            let _ = copy_bidirectional_with_sizes(&mut client, &mut guest, COPY_BUFFER, COPY_BUFFER).await;
            return Ok(());
        }
        Ctl::Status => Ok(()),
        Ctl::Reload => state.reload().await,
        Ctl::Stop => {
            state.stop.notify_one();
            Ok(())
        }
    };
    let reply = Reply { error: result.err().map(|e| format!("{e:#}")), status: Some(state.status()) };
    client.write_all(&banka_proto::encode(&reply)?).await?;
    Ok(())
}

async fn housekeeping(state: Rc<State>) {
    let offset = || now_ns() as i128 - sys::running_ns() as i128;
    let mut synced = 0;
    let mut checked = Instant::now();
    let stamps = |s: &State| s.spec.borrow().shares.iter().map(shares::stamp).collect::<Vec<_>>();
    let mut stamp = stamps(&state);
    let mut trimmed = false;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let current = offset();
        if (current - synced).abs() > 200_000_000 || checked.elapsed() > Duration::from_secs(300) {
            checked = Instant::now();
            let request = Request::SetTime { ns: now_ns() };
            let set = tokio::time::timeout(BUSY_GUEST, ask_guest(&state.vsock, &request));
            if matches!(set.await, Ok(Ok(_))) {
                synced = current;
            }
        }
        let new = stamps(&state);
        if new != stamp {
            stamp = new;
            match state.reload_rules() {
                Ok(()) => tracing::info!("reloaded the project's rules"),
                Err(e) => tracing::warn!("keeping the previous rules: {e:#}"),
            }
        }
        if state.sessions.get() > 0 {
            trimmed = false;
            continue;
        }
        let idle = state.last_used.get().elapsed();
        if idle > TRIM_AFTER && !trimmed {
            trimmed = true;
            let _ = tokio::time::timeout(BUSY_GUEST, ask_guest(&state.vsock, &Request::DropCaches)).await;
        }
        let limit = state.spec.borrow().idle_timeout;
        if limit > 0 && idle.as_secs() >= limit {
            let guest = query_guest::<banka_proto::Status>(&state.vsock, &Request::Status);
            match tokio::time::timeout(BUSY_GUEST, guest).await {
                Ok(Ok(s)) if s.detached > 0 => {
                    state.last_used.set(Instant::now());
                    continue;
                }
                _ => {}
            }
            if state.sessions.get() > 0 {
                continue;
            }
            tracing::info!("stopping after {limit} s without a session");
            state.stop.notify_one();
        }
    }
}

fn network_log(path: &Path) -> Result<impl Fn(&PolicyEvent) + use<>> {
    let open = |p: &Path| File::options().create(true).append(true).open(p);
    let state = RefCell::new((open(path).context("network log")?, 0u64));
    state.borrow_mut().1 = fs::metadata(path).map_or(0, |m| m.len());
    let path = path.to_owned();
    Ok(move |e: &PolicyEvent| {
        let Ok(mut line) = serde_json::to_vec(e) else { return };
        line.push(b'\n');
        let mut s = state.borrow_mut();
        if s.1 > MAX_NETWORK_LOG {
            let _ = fs::copy(&path, path.with_extension("jsonl.old"));
            let _ = banka_os::clear(&s.0);
            s.1 = 0;
        }
        s.1 += line.len() as u64;
        let _ = s.0.write_all(&line);
    })
}

fn drop_missing(spec: &mut Spec) -> Vec<String> {
    if spec.project().is_some_and(|p| !p.exists()) {
        spec.private.clear();
    }
    let gone = |s: &Share| !s.path.exists();
    let warnings =
        spec.shares.iter().filter(|s| gone(s)).map(|s| format!("{} no longer exists", s.path.display()));
    let warnings = warnings.collect();
    spec.shares.retain(|s| !gone(s));
    warnings
}

fn private_dirs(spec: &Spec) -> Vec<String> {
    let Some(root) = spec.workdir() else { return Vec::new() };
    let clean = spec.private.iter().map(|p| p.trim_matches('/')).filter(|p| !p.is_empty());
    clean.map(|p| format!("{root}/{p}")).collect()
}

struct Prepared {
    paths: Paths,
    spec: Spec,
    kernel: Vec<u8>,
    agent: Option<Agent>,
    git: Vec<(String, String)>,
    secrets: Vec<(String, secrets::Info)>,
    account: Option<serde_json::Value>,
    ca: Arc<Ca>,
    proxy: ProxyConfig,
    helper: Option<Stream>,
    listener: Listener,
}

impl Prepared {
    fn new(paths: Paths, spec: Spec) -> Result<Self> {
        let project = spec.workdir().and(spec.project()).filter(|_| !spec.build).map(Path::to_owned);
        let git = std::thread::spawn(move || project.map(|p| git::settings(&p)));
        let kernel = kernel::read(&kernel::find(&paths)?)?;
        let agent = if spec.build { None } else { Some(agents::load(&paths, &spec.agent)?) };
        let ca = Arc::new(Ca::load_or_create(&paths.ca).context("certificate authority")?);
        let proxy = ProxyConfig::detect();
        // The secrets themselves never enter this process as long as nobody uses them.
        let (helper, hello) = if spec.credentials.is_empty() && spec.secrets.is_empty() {
            (None, helper::Hello::default())
        } else {
            banka_net::http::load_native_roots();
            let (socket, hello) = helper::spawn(&spec.name)?;
            (Some(socket), hello)
        };
        let helper::Hello { secrets, account } = hello;
        for name in spec.secrets.iter().filter(|n| !secrets.iter().any(|(s, _)| s == *n)) {
            tracing::warn!("secret {name} no longer exists");
        }
        let dir = paths.sandbox(&spec.name);
        for log in LOGS {
            // Later on, only files that exist are writable.
            File::options().create(true).append(true).open(dir.join(log)).context(log)?;
        }
        let socket = paths.socket(&spec.name);
        let _ = fs::remove_file(&socket);
        let listener = Listener::bind(&socket);
        let listener = listener.with_context(|| format!("cannot listen on {}", socket.display()))?;
        let git = git.join().ok().flatten().unwrap_or_default();
        Ok(Self { paths, spec, kernel, agent, git, secrets, account, ca, proxy, helper, listener })
    }

    fn allowed(&self) -> confine::Allowed {
        let (p, s) = (&self.paths, &self.spec);
        let mut a = confine::Allowed::default();
        // Not the specification: it decides what the sandbox may do after its next start.
        let dir = p.sandbox(&s.name);
        a.write.push(dir.join(DATA_DISK));
        a.write.extend(s.chats.iter().map(|id| chats::disk(p, id)));
        a.write.extend(LOGS.map(|l| dir.join(l)));
        a.read.push(dir);
        a.read.push(s.image.rootfs.clone());
        a.read.extend(s.layers.iter().map(|l| template::layer_path(p, l)));
        for share in &s.shares {
            if share.read_only { &mut a.read } else { &mut a.write }.push(share.path.clone());
        }
        a
    }

    fn guest_config(&self) -> GuestConfig {
        let spec = &self.spec;
        let mut env: Vec<(String, String)> = Vec::new();
        env.extend(
            spec.image.env.iter().filter_map(|e| e.split_once('=')).map(|(k, v)| (k.into(), v.into())),
        );
        let mut set = |k: &str, v: &str| {
            env.retain(|(name, _)| name != k);
            env.push((k.to_owned(), v.to_owned()));
        };
        set("BANKA_SANDBOX", &spec.name);
        if let Some(tz) = sys::time_zone() {
            set("TZ", &tz);
        }
        let mut files = Vec::new();
        if !spec.build {
            for (key, value) in [
                ("NODE_EXTRA_CA_CERTS", CA_FILE),
                ("SSL_CERT_FILE", CA_BUNDLE),
                ("REQUESTS_CA_BUNDLE", CA_BUNDLE),
            ] {
                set(key, value);
            }
            for (path, action) in [(CA_FILE, FileAction::Replace), (CA_BUNDLE, FileAction::Append)] {
                files.push(FileSpec {
                    path: path.into(),
                    content: self.ca.cert_pem().into(),
                    mode: 0o644,
                    user: false,
                    action,
                });
            }
        }
        if let Some(a) = &self.agent {
            a.env.iter().for_each(|(k, v)| set(k, v));
            files.extend(a.file_specs(&spec.name, spec.workdir().unwrap_or("/")));
        }
        for (name, s) in &self.secrets {
            set(&s.env, &s.placeholder);
            if name == "anthropic" {
                // Claude Code asks before it uses a key from the environment.
                let tail = &s.placeholder[s.placeholder.len().saturating_sub(20)..];
                let approved =
                    serde_json::json!({"customApiKeyResponses": {"approved": [tail], "rejected": []}});
                files.push(user_json("~/.claude.json", &approved, FileAction::MergeJson));
            }
        }
        if let Some(project) = spec.workdir() {
            files.extend(git::files(&self.git, project));
        }
        spec.env.iter().for_each(|(k, v)| set(k, v));
        let docker = Service {
            name: "dockerd".into(),
            argv: ["/bin/sh", "-c", "exec dockerd"].map(String::from).to_vec(),
        };
        let last = b'b' + spec.layers.len() as u8;
        let mount = |(i, s): (usize, &Share)| Mount {
            share: i.to_string(),
            target: s.target.clone(),
            read_only: s.read_only,
        };
        let mut mounts: Vec<Mount> = spec.shares.iter().enumerate().map(mount).collect();
        // A mount would cover those below it that are already there.
        mounts.sort_by_key(|m| Path::new(&m.target).components().count());
        GuestConfig {
            hostname: spec.name.trim_start_matches('.').to_owned(),
            root: Root {
                base: "/dev/vda".into(),
                layers: (b'b'..last).map(|c| format!("/dev/vd{}", c as char)).collect(),
                data: format!("/dev/vd{}", last as char),
                chats: spec.chats.as_ref().map(|_| format!("/dev/vd{}", (last + 1) as char)),
            },
            net: Some(Net {
                address: GatewayConfig::default().guest_ip.octets(),
                prefix: 30,
                gateway: GatewayConfig::default().gateway_ip.octets(),
                hosts: vec![(GatewayConfig::default().gateway_ip.to_string(), HOST_NAME.into())],
            }),
            mounts,
            private_dirs: private_dirs(spec),
            chat_dirs: self.agent.as_ref().map(|a| a.chats.clone()).unwrap_or_default(),
            replaced: shares::translated_git_files(&spec.shares),
            user: banka_proto::User { name: GUEST_USER.into(), uid: GUEST_ID, gid: GUEST_ID },
            env,
            files,
            services: if spec.docker { vec![docker] } else { vec![] },
            time_ns: now_ns(),
        }
    }

    fn start_vm(&self) -> Result<(Vm, Option<Arc<banka_fs::Server>>)> {
        let spec = &self.spec;
        let config = serde_json::to_vec(&self.guest_config())?;
        let initrd = initrd::build(&[("/init", 0o755, INIT), (CONFIG_PATH, 0o600, &config)]);
        let disk = |path: &Path, read_only: bool| -> Result<Disk> {
            let file = File::options().read(true).write(!read_only).open(path);
            let file = file.with_context(|| format!("cannot open {}", path.display()))?;
            Ok(Disk { file, read_only, ignore_flush: spec.build })
        };
        let mut disks = vec![disk(&spec.image.rootfs, true)?];
        for l in &spec.layers {
            disks.push(disk(&template::layer_path(&self.paths, l), true)?);
        }
        let dir = self.paths.sandbox(&spec.name);
        disks.push(disk(&dir.join(DATA_DISK), false)?);
        if let Some(id) = &spec.chats {
            disks.push(disk(&chats::disk(&self.paths, id), false)?);
        }
        let fs = if spec.shares.is_empty() {
            None
        } else {
            let share = |(i, s): (usize, &Share)| -> Result<banka_fs::Share> {
                Ok(banka_fs::Share {
                    name: i.to_string(),
                    path: s.path.clone(),
                    read_only: s.read_only,
                    rules: shares::rules(s)?,
                })
            };
            Some(banka_fs::Server::new(banka_fs::ServerConfig {
                shares: spec.shares.iter().enumerate().map(share).collect::<Result<_>>()?,
                guest_uid: GUEST_ID,
                guest_gid: GUEST_ID,
                cache_ttl: CACHE_TTL,
            })?)
        };
        let vm = Vm::start(VmConfig {
            kernel: &self.kernel,
            initrd: &initrd,
            cmdline: "",
            vcpus: spec.cpus,
            memory: spec.memory,
            disks,
            fs: fs.clone().map(|f| (f, FS_TAG)),
            net: Some(NetConfig { mac: GUEST_MAC, mtu: GatewayConfig::default().mtu }),
            console: File::create(dir.join(CONSOLE_LOG)).context("console log")?,
            verbose_boot: std::env::var_os("BANKA_VERBOSE_BOOT").is_some(),
        })?;
        confine::seal();
        Ok((vm, fs))
    }
}

fn user_json(path: &str, value: &serde_json::Value, action: FileAction) -> FileSpec {
    FileSpec { path: path.into(), content: value.to_string(), mode: 0o600, user: true, action }
}

async fn write_logins(state: &State, account: Option<&serde_json::Value>) -> Result<Vec<String>> {
    let Some(broker) = &state.broker else { return Ok(Vec::new()) };
    let (providers, tokens) = {
        let s = state.spec.borrow();
        if s.fresh_login {
            return Ok(Vec::new());
        }
        (s.credentials.clone(), Placeholders { id: s.placeholder.clone() })
    };
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    for p in providers {
        let login = match broker.login(p).await {
            Ok(Some(l)) => l,
            Ok(None) => continue,
            Err(e) => {
                warnings.push(e.message);
                continue;
            }
        };
        let path = match p {
            Provider::Claude => "~/.claude/.credentials.json",
            Provider::Codex => "~/.codex/auth.json",
        };
        files.push(user_json(path, &login.for_guest(&tokens), FileAction::MergeJson));
        if let (Provider::Claude, Some(a)) = (p, account) {
            files.push(user_json(
                "~/.claude.json",
                &serde_json::json!({"oauthAccount": a}),
                FileAction::MergeJson,
            ));
        }
    }
    if !files.is_empty() {
        ask_guest(&state.vsock, &Request::Write { files }).await?;
    }
    Ok(warnings)
}

async fn wait_for_guest(vsock: &VsockHandle) -> Result<()> {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    while ask_guest(vsock, &Request::Ping).await.is_err() {
        if Instant::now() > deadline {
            bail!(Died(format!("the guest did not start within {} s", BOOT_TIMEOUT.as_secs())));
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Ok(())
}

fn announce(ready: &Ready) {
    let mut line = serde_json::to_vec(ready).unwrap_or_default();
    line.push(b'\n');
    let _ = io::stdout().write_all(&line);
    sys::end_output();
}

async fn run(p: Prepared, mut warnings: Vec<String>) -> Result<()> {
    let boot = Instant::now();
    let (vm, fs) = p.start_vm()?;
    tracing::info!("virtual machine started after {:?}", boot.elapsed());
    let Prepared { paths, spec, secrets, account, ca, proxy, helper, kernel, listener, .. } = p;
    let mut listener = AsyncListener::new(listener)?;
    drop(kernel);
    let broker = match helper {
        Some(socket) => {
            let tokens = Placeholders { id: spec.placeholder.clone() };
            Some(Rc::new(Broker::new(Helper::new(socket)?, spec.credentials.clone(), tokens, &secrets)?))
        }
        None => None,
    };
    let dir = paths.sandbox(&spec.name);
    let state = Rc::new(State {
        policy: PolicyHandle::new(spec.network.clone()),
        paths,
        vsock: VsockHandle::new(),
        fs,
        stats: Arc::default(),
        broker,
        ports: RefCell::default(),
        started: now(),
        sessions: Cell::new(0),
        last_used: Cell::new(Instant::now()),
        stop: Notify::new(),
        spec: RefCell::new(spec),
    });

    let mut exit = vm.exit;
    let driver = state.vsock.clone().run(vm.vsock);
    let mut driver = spawn_local(driver);
    if let Some(active) = vm.net {
        let gateway = GatewayConfig {
            guest_mac: Some(GUEST_MAC),
            policy: state.policy.clone(),
            events: Some(Rc::new(network_log(&dir.join(NETWORK_LOG))?)),
            proxy,
            interceptor: state.broker.clone().map(|b| b as Rc<dyn banka_net::http::Interceptor>),
            ca: Some(ca),
            stats: state.stats.clone(),
            ..Default::default()
        };
        spawn_local(async move {
            let Ok(active) = active.await else { return };
            let result = match NetLink::new(active) {
                Ok(l) => banka_net::run(Link(l), gateway, std::future::pending()).await.map_err(Into::into),
                Err(e) => Err(e),
            };
            if let Err(e) = result {
                tracing::error!("network: {e:#}");
            }
        });
    }

    let start = async {
        wait_for_guest(&state.vsock).await?;
        let status: banka_proto::Status = query_guest(&state.vsock, &Request::Status).await?;
        warnings.extend(status.warnings.iter().map(|w| crate::ui::printable(w)));
        warnings.extend(write_logins(&state, account.as_ref()).await?);
        if let Err(e) = state.publish().await {
            warnings.push(format!("{e:#}"));
        }
        Ok::<_, anyhow::Error>(warnings)
    };
    let died = |e: Option<Exit>| match e {
        Some(Exit::Error(e)) => anyhow!("the virtual machine failed: {e}"),
        _ => Died("the guest stopped during its start".into()).into(),
    };
    let warnings = tokio::select! {
        r = start => r?,
        e = exit.recv() => return Err(died(e)),
        r = &mut driver => bail!("vsock: {r:?}"),
    };
    tracing::info!("ready after {:?}", boot.elapsed());
    announce(&Ready { error: None, warnings });
    state.last_used.set(Instant::now());
    spawn_local(housekeeping(state.clone()));

    let accept = {
        let state = state.clone();
        async move {
            loop {
                match listener.accept().await {
                    Ok(client) => {
                        let state = state.clone();
                        spawn_local(async move {
                            if let Err(e) = serve_client(state, client).await {
                                tracing::debug!("client: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!("accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    };
    let accept = spawn_local(accept);
    let told_to_end = sys::told_to_end()?;
    tokio::select! {
        e = exit.recv() => return finished(e),
        () = state.stop.notified() => {}
        () = told_to_end => {}
    }
    // New clients should start the sandbox again instead of waiting for the end of this one.
    // On Windows the listener ends only with the process, but nobody finds it without its file.
    if cfg!(windows) {
        let _ = fs::remove_file(state.paths.socket(&state.spec.borrow().name));
    }
    accept.abort();
    let shutdown = async {
        match query_guest::<banka_proto::Stopped>(&state.vsock, &Request::Shutdown).await {
            Ok(Stopped { error: None }) => tracing::debug!("the disk is clean"),
            Ok(Stopped { error: Some(e) }) => tracing::warn!("guest: {}", crate::ui::printable(&e)),
            Err(e) => tracing::warn!("the guest did not confirm the end: {e:#}"),
        }
    };
    let wait = async {
        let (_, e) = tokio::join!(shutdown, exit.recv());
        e
    };
    match tokio::time::timeout(STOP_TIMEOUT, wait).await {
        Ok(e) => finished(e),
        Err(_) => bail!("the guest did not shut down in time"),
    }
}

#[derive(Debug)]
struct Died(String);

impl std::fmt::Display for Died {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Died {}

fn last_words(console: &Path) -> Option<String> {
    let text = fs::read(console).ok()?;
    let text = String::from_utf8_lossy(&text);
    let fatal = |l: &&str| l.contains("banka-init: ") && !l.contains("banka-init: warning: ");
    let line = text.lines().rev().find(fatal);
    let line = line.or_else(|| text.lines().rev().find(|l| l.contains("Kernel panic")))?;
    Some(crate::ui::printable(line.trim()))
}

fn finished(e: Option<Exit>) -> Result<()> {
    match e {
        Some(Exit::Error(e)) => bail!("the virtual machine failed: {e}"),
        _ => Ok(()),
    }
}

pub fn main(paths: Paths, name: &str) -> ! {
    let console = paths.sandbox(name).join(CONSOLE_LOG);
    let result = supervise(paths, name).map_err(|e| match last_words(&console) {
        Some(w) if e.is::<Died>() => anyhow!("{e:#}: {w}"),
        _ => e,
    });
    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("{e:#}");
            announce(&Ready { error: Some(format!("{e:#}")), warnings: vec![] });
            1
        }
    };
    sys::end(code)
}

fn supervise(paths: Paths, name: &str) -> Result<()> {
    let lock = sandbox::try_lock(&paths, name)?.with_context(|| format!("{name} is already running"))?;
    // Held until the process ends, since only then all of its files are closed.
    let lock = ManuallyDrop::new(lock);
    lock.write(&std::process::id().to_string())?;
    let mut spec = Spec::load(&paths, name)?;
    let missing = drop_missing(&mut spec);
    let p = Prepared::new(paths, spec)?;
    confine::apply(&p.allowed())?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let result = tokio::task::LocalSet::new().block_on(&rt, run(p, missing));
    rt.shutdown_background();
    tracing::info!("stopped");
    result
}

#[cfg(test)]
mod tests {
    use banka_net::Protocol;

    use super::*;

    #[test]
    fn network_log_is_bounded() {
        let dir =
            std::env::temp_dir().join(format!("banka-log-{}", crate::util::hex(&crate::util::random::<8>())));
        fs::create_dir(&dir).unwrap();
        let [path, old] = [LOGS[1], LOGS[2]].map(|l| dir.join(l));
        File::create(&path).unwrap().set_len(MAX_NETWORK_LOG + 1).unwrap();
        File::create(&old).unwrap();
        let inodes = || [&path, &old].map(|p| banka_os::identity(&File::open(p).unwrap()).unwrap());
        let before = inodes();
        let log = network_log(&path).unwrap();
        let event = PolicyEvent {
            time_ms: 0,
            allow: true,
            protocol: Protocol::Tcp,
            host: "example.com".into(),
            port: 443,
            addr: None,
            reason: String::new(),
            count: 1,
        };
        log(&event);
        log(&event);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.lines().count() == 2 && text.len() < 1000);
        assert_eq!(fs::metadata(&old).unwrap().len(), MAX_NETWORK_LOG + 1);
        assert_eq!(inodes(), before);
        fs::remove_dir_all(&dir).unwrap();
    }
}
