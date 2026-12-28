use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    mem,
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Arc, atomic::AtomicU64},
};

use serde_json::json;

use super::*;
use crate::{NoProgress, tar::testing::Builder};

const TOKEN: &str = "secret-token";

#[derive(Default)]
struct State {
    content: HashMap<String, Vec<u8>>,
    requests: Vec<String>,
    break_off: HashMap<String, usize>,
    ignore_ranges: bool,
    unavailable: usize,
    exhausted: bool,
    auth: Auth,
}

#[derive(Default, PartialEq)]
enum Auth {
    #[default]
    None,
    Token,
    Basic(&'static str),
}

struct Registry {
    port: u16,
    state: Arc<Mutex<State>>,
}

impl Registry {
    fn start() -> Self {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let state = shared.clone();
                thread::spawn(move || {
                    let _ = serve(&stream.unwrap(), port, &state);
                });
            }
        });
        Self { port, state }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn reference(&self, name: &str) -> String {
        format!("127.0.0.1:{}/{name}", self.port)
    }

    fn put_blob(&self, data: &[u8]) -> serde_json::Value {
        let digest = Digest::of(data);
        self.state().content.insert(format!("app/blobs/{digest}"), data.to_vec());
        json!({"mediaType": "application/octet-stream", "digest": digest, "size": data.len()})
    }

    fn put_manifest(&self, tag: &str, manifest: &serde_json::Value) -> serde_json::Value {
        let body = serde_json::to_vec(manifest).unwrap();
        let digest = Digest::of(&body);
        let mut state = self.state();
        for id in [tag, &digest.to_string()] {
            state.content.insert(format!("app/manifests/{id}"), body.clone());
        }
        json!({"digest": digest, "size": body.len()})
    }

    fn put_image(&self, tag: &str, layers: &[Vec<u8>]) -> Vec<Digest> {
        let (blobs, diff_ids): (Vec<_>, Vec<_>) =
            layers.iter().map(|tar| (self.put_blob(&gzip(tar)), Digest::of(tar))).unzip();
        let config = self.put_blob(
            json!({
                "architecture": Platform::host().architecture,
                "os": "linux",
                "config": {
                    "Env": ["PATH=/bin", "TAG=".to_owned() + tag],
                    "Entrypoint": null,
                    "Cmd": ["sh", "-c", "true"],
                    "WorkingDir": "/work",
                },
                "rootfs": {"type": "layers", "diff_ids": diff_ids},
            })
            .to_string()
            .as_bytes(),
        );
        let digests = blobs.iter().map(|b| b["digest"].as_str().unwrap().parse().unwrap()).collect();
        let mut entry =
            self.put_manifest("unused", &json!({"schemaVersion": 2, "config": config, "layers": blobs}));
        entry["platform"] = json!({"os": "linux", "architecture": Platform::host().architecture});
        let other = json!({
            "digest": Digest::of(b"other"), "size": 1,
            "platform": {"os": "linux", "architecture": "pdp11"},
        });
        self.put_manifest(tag, &json!({"schemaVersion": 2, "manifests": [other, entry]}));
        digests
    }

    fn take_requests(&self) -> Vec<String> {
        mem::take(&mut self.state().requests)
    }
}

fn serve(stream: &TcpStream, port: u16, state: &Mutex<State>) -> io::Result<()> {
    let mut input = BufReader::new(stream);
    let mut output = stream;
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            input.read_line(&mut line)?;
            match line.trim_end().split_once(": ") {
                Some((k, v)) => headers.insert(k.to_ascii_lowercase(), v.to_owned()),
                None => break,
            };
        }
        let authorization = headers.get("authorization");
        let mut state = state.lock().unwrap();
        state.requests.push(path.clone());
        let mut reply = |status: &str, headers: &str, body: &[u8]| {
            let len = body.len();
            write!(output, "HTTP/1.1 {status}\r\nContent-Length: {len}\r\n{headers}\r\n")?;
            output.write_all(body)
        };
        if state.exhausted {
            reply("429 Too Many Requests", "Retry-After: 86400\r\n", b"")?;
            continue;
        }
        if state.unavailable > 0 {
            state.unavailable -= 1;
            reply("503 Busy", "", b"")?;
            continue;
        }
        if let Some(query) = path.strip_prefix("/token?") {
            assert_eq!(query, "scope=repository:app:pull&service=test");
            reply("200 OK", "", json!({"token": TOKEN}).to_string().as_bytes())?;
            continue;
        }
        if let Some(digest) = path.strip_prefix("/cdn/") {
            assert_eq!(authorization, None);
            assert_eq!(headers["host"], format!("127.0.0.2:{port}"));
            let key = format!("app/blobs/{digest}");
            let body = state.content[&key].clone();
            let from = headers
                .get("range")
                .filter(|_| !state.ignore_ranges)
                .map(|r| r["bytes=".len()..r.len() - 1].parse::<usize>().unwrap());
            let part = &body[from.unwrap_or(0)..];
            let head = match from {
                Some(from) => format!(
                    "206 Partial Content\r\nContent-Range: bytes {from}-{}/{}",
                    body.len() - 1,
                    body.len()
                ),
                None => "200 OK".to_owned(),
            };
            let broken = state.break_off.get_mut(digest).filter(|n| **n > 0).map(|n| *n -= 1).is_some();
            drop(state);
            write!(output, "HTTP/1.1 {head}\r\nContent-Length: {}\r\n\r\n", part.len())?;
            if broken {
                return output.write_all(&part[..part.len() / 2]);
            }
            output.write_all(part)?;
            continue;
        }
        let challenge = match state.auth {
            Auth::None => None,
            Auth::Token if authorization.is_some_and(|a| *a == format!("Bearer {TOKEN}")) => None,
            Auth::Token => Some(format!("Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"test\"")),
            Auth::Basic(want) if authorization.is_some_and(|a| a == want) => None,
            Auth::Basic(_) => Some("Basic realm=\"test\"".to_owned()),
        };
        if let Some(c) = challenge {
            reply("401 Unauthorized", &format!("WWW-Authenticate: {c}\r\n"), b"")?;
        } else if let Some(digest) = path.strip_prefix("/v2/app/blobs/") {
            let to = format!("Location: http://127.0.0.2:{port}/cdn/{digest}\r\n");
            reply("307 Temporary Redirect", &to, b"")?;
        } else if let Some(body) = state.content.get(path.trim_start_matches("/v2/")) {
            reply("200 OK", "", &body.clone())?;
        } else {
            let body = br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"no such tag"}]}"#;
            reply("404 Not Found", "", body)?;
        }
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 1u32;
    std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as u8
    })
    .take(len)
    .collect()
}

fn layer(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = Builder::default();
    for (name, data) in files {
        b.file(name, data);
    }
    b.finish()
}

#[derive(Default)]
struct Counter {
    layers: AtomicUsize,
    total: AtomicU64,
    done: AtomicU64,
    messages: Mutex<Vec<String>>,
}

impl Progress for Counter {
    fn begin(&self, layers: usize, total: u64) {
        self.layers.store(layers, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }
    fn advance(&self, bytes: u64) {
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }
    fn message(&self, text: &str) {
        self.messages.lock().unwrap().push(text.to_owned());
    }
}

fn names(store: &ImageStore, dir: &str) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(store.root.join(dir))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn extract(image: &Image, file: &str) -> Option<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let status = Command::new("fsck.erofs")
        .arg(format!("--extract={}", dir.path().display()))
        .args(["--no-preserve", "--overwrite"])
        .arg(&image.rootfs)
        .output()
        .ok()?;
    assert!(status.status.success());
    fs::read(dir.path().join(file)).ok()
}

#[test]
fn pull_survives_an_unreliable_registry() {
    let registry = Registry::start();
    let big = noise(3 << 20);
    let empty = layer(&[]);
    let digests = registry.put_image(
        "v1",
        &[layer(&[("a", b"lower"), ("big", &big)]), empty.clone(), layer(&[("a", b"upper")]), empty],
    );
    {
        let mut state = registry.state();
        state.auth = Auth::Token;
        state.unavailable = 1;
        state.break_off.insert(digests[0].to_string(), 2);
    }
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path().join("store")).unwrap();
    let progress = Counter::default();
    let name = registry.reference("app:v1");
    let image = store.pull(&name, PullPolicy::Missing, &progress).unwrap();

    assert_eq!(image.reference, name);
    assert_eq!(image.config.env, ["PATH=/bin", "TAG=v1"]);
    assert_eq!(image.config.cmd, ["sh", "-c", "true"]);
    assert_eq!(image.config.workdir, "/work");
    assert!(image.config.entrypoint.is_empty() && image.config.user.is_empty());
    assert!(image.size > 3 << 20);
    assert_eq!(progress.layers.load(Ordering::Relaxed), 3);
    assert_eq!(progress.total.load(Ordering::Relaxed), progress.done.load(Ordering::Relaxed));
    assert_eq!(progress.messages.lock().unwrap().len(), 3);
    if Command::new("fsck.erofs").arg("-V").output().is_ok() {
        assert_eq!(extract(&image, "a").unwrap(), b"upper");
        assert!(extract(&image, "big").unwrap() == big);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = |p: &Path| p.metadata().unwrap().mode() & 0o7777;
        assert_eq!(mode(&store.root), 0o700);
        assert_eq!(mode(&image.rootfs), 0o600);
    }
    assert_eq!(names(&store, "tmp"), [""; 0]);

    registry.state().ignore_ranges = true;
    registry.state().break_off.insert(digests[0].to_string(), 1);
    let other = ImageStore::open(dir.path().join("other")).unwrap();
    let again = other.pull(&name, PullPolicy::Always, &NoProgress).unwrap();
    assert_eq!(again.digest, image.digest);
}

#[test]
fn mirrors_step_in() {
    let (first, second, third) = (Registry::start(), Registry::start(), Registry::start());
    first.state().exhausted = true;
    second.state().exhausted = true;
    third.put_image("v1", &[layer(&[("a", b"x")])]);
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path()).unwrap();
    let name = first.reference("app:v1");
    let pull = |mirrors: &[&Registry]| {
        let mirrors: Vec<_> = mirrors.iter().map(|r| r.reference("app:v1").parse().unwrap()).collect();
        store.download_from_any(&name.parse().unwrap(), &mirrors, &PullOptions::default(), &NoProgress)
    };
    let e = format!("{:#}", pull(&[&second]).unwrap_err());
    assert!(e.contains(&format!("127.0.0.1:{} ", first.port)) && e.contains("429"), "{e}");
    let image = pull(&[&second, &third]).unwrap();
    assert_eq!(image.reference, name);
    assert_eq!(store.get(&name).unwrap(), Some(image));

    first.state().exhausted = false;
    third.take_requests();
    assert!(pull(&[&third]).is_err());
    assert_eq!(third.take_requests(), [""; 0]);
}

#[test]
fn policies_and_removal() {
    let registry = Registry::start();
    registry.put_image("v", &[layer(&[("f", b"1")])]);
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path()).unwrap();
    let name = registry.reference("app:v");
    let pull = |policy| store.pull(&name, policy, &NoProgress).unwrap();
    assert_eq!(store.get(&name).unwrap(), None);
    let first = pull(PullPolicy::Missing);
    registry.take_requests();

    registry.put_image("v", &[layer(&[("f", b"2")])]);
    assert_eq!(pull(PullPolicy::Missing), first);
    assert_eq!(registry.take_requests(), [""; 0]);
    let second = pull(PullPolicy::Always);
    assert_ne!(second.digest, first.digest);
    registry.take_requests();
    assert_eq!(pull(PullPolicy::Always), second);
    let requests = registry.take_requests();
    assert!(requests.len() == 2 && requests.iter().all(|r| r.contains("/manifests/")));

    let record = store.ref_path(&name.parse().unwrap());
    fs::write(record, b"{").unwrap();
    assert_eq!(store.get(&name).unwrap(), None);
    assert_eq!(pull(PullPolicy::Missing), second);

    let pinned = registry.reference(&format!("app@{}", second.digest));
    let same = store.pull(&pinned, PullPolicy::Missing, &NoProgress).unwrap();
    assert_eq!(same.rootfs, second.rootfs);
    assert_eq!(store.list().unwrap().len(), 2);

    assert_eq!(store.gc(&[first.digest]).unwrap(), GcReport::default());
    assert!(first.rootfs.exists());
    let report = store.gc(&[]).unwrap();
    assert_eq!(report.images, 1);
    assert!(report.bytes > 0 && !first.rootfs.exists());

    assert!(store.remove(&name).unwrap());
    assert!(second.rootfs.exists(), "still in use by the other name");
    assert!(!store.remove(&name).unwrap());
    assert!(store.remove(&pinned).unwrap());
    assert!(!second.rootfs.exists());
    assert_eq!(names(&store, "images"), [""; 0]);
    assert_eq!(names(&store, "refs"), [""; 0]);
}

#[test]
fn corrupt_content_is_refused() {
    let registry = Registry::start();
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path()).unwrap();
    let pull = |tag: &str| {
        let e = store
            .pull(&registry.reference(&format!("app:{tag}")), PullPolicy::Missing, &NoProgress)
            .unwrap_err();
        assert_eq!(names(&store, "tmp"), [""; 0]);
        assert_eq!(names(&store, "images"), [""; 0]);
        e
    };
    let mismatch = |e: &anyhow::Error| {
        matches!(e.downcast_ref::<RegistryError>(), Some(RegistryError::DigestMismatch { .. }))
    };

    let digests = registry.put_image("blob", &[layer(&[("f", b"1")])]);
    let evil = gzip(&layer(&[("f", b"2")]));
    registry.state().content.insert(format!("app/blobs/{}", digests[0]), evil);
    let e = pull("blob");
    assert!(mismatch(&e), "{e:#}");

    let tar = layer(&[("f", b"3")]);
    let blob = registry.put_blob(&gzip(&tar));
    let config = registry
        .put_blob(json!({"rootfs": {"diff_ids": [Digest::of(b"something else")]}}).to_string().as_bytes());
    registry.put_manifest("diff", &json!({"config": config, "layers": [blob]}));
    let e = pull("diff");
    assert!(mismatch(&e) && e.to_string().contains("app:diff"), "{e:#}");

    let pinned = Digest::of(b"pinned");
    registry.state().content.insert(format!("app/manifests/{pinned}"), b"{}".to_vec());
    let e = store
        .pull(&registry.reference(&format!("app@{pinned}")), PullPolicy::Missing, &NoProgress)
        .unwrap_err();
    assert!(mismatch(&e), "{e:#}");

    let config = registry.put_blob(
        json!({"architecture": "pdp11", "os": "linux", "rootfs": {"diff_ids": []}}).to_string().as_bytes(),
    );
    registry.put_manifest("arch", &json!({"config": config, "layers": []}));
    let e = format!("{:#}", pull("arch"));
    assert!(e.contains("available: linux/pdp11"), "{e}");
}

#[test]
fn access_errors_are_precise() {
    let registry = Registry::start();
    registry.put_image("v", &[layer(&[])]);
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path()).unwrap();
    let pull = |name: &str, credentials: Option<(&str, &str)>| {
        let options = PullOptions {
            credentials: credentials.map(|(u, p)| Credentials { username: u.into(), password: p.into() }),
            platform: None,
        };
        store.pull_with(&registry.reference(name), PullPolicy::Missing, &options, &NoProgress)
    };
    let e = pull("app:nope", None).unwrap_err();
    assert!(matches!(e.downcast_ref::<RegistryError>(), Some(RegistryError::NotFound { .. })));
    registry.state().auth = Auth::Basic("Basic dXNlcjpwYXNz");
    for (credentials, message) in
        [(None, "requires a login"), (Some(("user", "wrong")), "login was rejected")]
    {
        let e = pull("app:v", credentials).unwrap_err();
        assert!(matches!(e.downcast_ref::<RegistryError>(), Some(RegistryError::Denied { .. })));
        assert!(format!("{e:#}").contains(message), "{e:#}");
    }
    pull("app:v", Some(("user", "pass"))).unwrap();
}

#[test]
fn concurrent_pulls_download_once() {
    let registry = Registry::start();
    let digests = registry.put_image("v", &[layer(&[("f", &noise(5 << 20))])]);
    let dir = tempfile::tempdir().unwrap();
    let name = registry.reference("app:v");
    let images: Vec<Image> = thread::scope(|scope| {
        let pulls: Vec<_> = (0..6)
            .map(|_| {
                scope.spawn(|| {
                    ImageStore::open(dir.path())
                        .unwrap()
                        .pull(&name, PullPolicy::Always, &NoProgress)
                        .unwrap()
                })
            })
            .collect();
        pulls.into_iter().map(|p| p.join().unwrap()).collect()
    });
    assert!(images.iter().all(|i| *i == images[0]));
    let requests = registry.take_requests();
    let downloads = requests.iter().filter(|r| **r == format!("/cdn/{}", digests[0])).count();
    assert_eq!(downloads, 1);
    assert_eq!(names(&ImageStore::open(dir.path()).unwrap(), "tmp"), [""; 0]);
}

#[test]
fn leftovers_are_cleaned_but_running_pulls_are_not() {
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path()).unwrap();
    let tmp = dir.path().join("tmp");
    for name in ["dead", "alive", "trash", "no-lock"] {
        fs::create_dir(tmp.join(name)).unwrap();
        fs::write(tmp.join(name).join(ROOTFS), b"x").unwrap();
    }
    fs::write(tmp.join("dead.lock"), b"").unwrap();
    fs::write(tmp.join("stray-file"), b"").unwrap();
    fs::write(tmp.join(NEW_REF), b"{").unwrap();
    let alive = FileLock::acquire(&tmp.join("alive.lock"), true).unwrap();
    ImageStore::open(dir.path()).unwrap();
    assert_eq!(names(&store, "tmp"), ["alive", "alive.lock"]);
    drop(alive);

    let digest = Digest::of(b"old");
    let image = store.image_dir(&digest);
    fs::create_dir(&image).unwrap();
    let record = ImageRecord { format: FORMAT + 1, digest, config: ImageConfig::default() };
    write_json(&image.join(METADATA), &record).unwrap();
    fs::write(image.join(ROOTFS), b"x").unwrap();
    let reference = "example.com/old:1".to_owned();
    let path = store.ref_path(&reference.parse().unwrap());
    write_json(&path, &RefRecord { reference, digest }).unwrap();
    assert_eq!(store.get("example.com/old:1").unwrap(), None);
    assert_eq!(store.list().unwrap(), []);
    assert_eq!(store.gc(&[]).unwrap().images, 1);
    assert_eq!(names(&store, "tmp"), [""; 0]);
}

#[test]
#[ignore = "needs network access"]
fn pull_alpine() {
    let dir = tempfile::tempdir().unwrap();
    let store = ImageStore::open(dir.path()).unwrap();
    let name = std::env::var("BANKA_TEST_ALPINE")
        .unwrap_or_else(|_| "public.ecr.aws/docker/library/alpine:latest".to_owned());
    let image = store.pull(&name, PullPolicy::Missing, &NoProgress).unwrap();
    assert_eq!(image.config.cmd, ["/bin/sh"]);
    assert!(image.size > 1 << 20);
    if let Some(release) = extract(&image, "etc/alpine-release") {
        assert!(release.starts_with(b"3."));
    }
    assert_eq!(store.pull(&name, PullPolicy::Always, &NoProgress).unwrap(), image);
}
