#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use banka_init::accounts::Account;
use banka_init::boot::System;
use banka_init::{serve, session};
use banka_proto::{read_message, write_message};
use serde_json::{Value, json};

const HOME: &str = "BANKA_TEST_GUEST";

/// Not a test but the supervisor and the guest of the others, in a process of its own because init
/// collects all children.
#[test]
#[ignore = "started by the other tests"]
fn guest() {
    let Some(dir) = std::env::var_os(HOME).map(PathBuf::from) else { return };
    let lock = File::create(dir.join("sandboxes/box/lock")).unwrap();
    // SAFETY: plain syscall on our descriptor.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    // SAFETY: trivial getters.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let home = dir.join("home").to_str().unwrap().to_owned();
    let user = Account { name: "me".into(), uid, gid, groups: vec![gid], home, shell: "/bin/sh".into() };
    let system = Arc::new(System { config: Default::default(), user, logs: dir.join("logs") });
    thread::spawn(session::reap);
    let listener = UnixListener::bind(dir.join("run/box.sock")).unwrap();
    for conn in listener.incoming() {
        let (mut conn, system) = (conn.unwrap(), system.clone());
        thread::spawn(move || {
            let ctl: Value = read_message(&mut conn).unwrap();
            if ctl["ctl"] != "guest" {
                return write_message(&mut conn, &json!({})).unwrap();
            }
            let (mut to, from) = UnixStream::pair().unwrap();
            write_message(&mut to, &ctl["request"]).unwrap();
            let guest = thread::spawn(move || {
                let _ = serve::handle(&system, OwnedFd::from(from), &channel().0);
            });
            let (mut a, mut b) = (conn.try_clone().unwrap(), to.try_clone().unwrap());
            thread::spawn(move || {
                let _ = std::io::copy(&mut a, &mut b);
                let _ = b.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut to, &mut conn);
            let _ = conn.shutdown(std::net::Shutdown::Both);
            let _ = guest.join();
        });
    }
}

struct Sandbox {
    dir: PathBuf,
    guest: Child,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("banka-client-{name}-{}", std::process::id()));
        for d in ["sandboxes/box", "run", "credentials", "home", "project", "here"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        for private in ["run", "credentials"] {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
            fs::set_permissions(dir.join(private), mode).unwrap();
        }
        let project = dir.join("project");
        let spec = json!({
            "name": "box", "created": 1, "agent": "shell", "placeholder": "x",
            "image": {"reference": "i", "digest": "sha256:00", "rootfs": "/x", "env": []},
            "layers": [], "disk": 1 << 30, "cpus": 1, "memory": 1 << 30,
            "shares": [{"path": project, "target": project, "read_only": false}],
            "private": [], "env": {}, "network": {"preset": "open", "allow": [], "deny": []},
            "ports": [], "credentials": [], "secrets": [], "safe": false, "docker": false,
            "idle_timeout": 0,
        });
        fs::write(dir.join("sandboxes/box/sandbox.json"), spec.to_string()).unwrap();
        let mut guest = Command::new(std::env::current_exe().unwrap());
        guest.args(["--exact", "guest", "--ignored"]).env(HOME, &dir);
        let guest = guest.stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap();
        wait_for("the guest", || dir.join("run/box.sock").exists());
        Self { dir, guest }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_banka"));
        c.args(args).current_dir(self.dir.join("here"));
        c.env("BANKA_HOME", &self.dir).env("HOME", self.dir.join("here"));
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }

    fn banka(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.join(path)
    }

    fn write(&self, path: &str, content: &[u8]) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.guest.kill();
        let _ = self.guest.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < deadline, "timeout: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn signal(child: &Child, sig: i32) {
    // SAFETY: plain syscall; the child has not been waited for.
    unsafe { libc::kill(child.id() as i32, sig) };
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

#[test]
fn exec_passes_everything_on() {
    let s = Sandbox::new("exec");
    let o = s.banka(&["exec", "box", "--", "no-such-program"]);
    assert_eq!(o.status.code(), Some(127), "{}", stderr(&o));

    let mut child = s.command(&["exec", "box", "--", "cat"]).stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let data: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    let copy = data.clone();
    let writer = thread::spawn(move || stdin.write_all(&copy).unwrap());
    let o = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(o.status.success() && o.stdout == data, "{} {}", o.stdout.len(), stderr(&o));
}

#[test]
fn signals_reach_a_process_that_does_not_read() {
    let s = Sandbox::new("signals");
    let script = "trap 'echo got it; exit 3' TERM; echo ready; while :; do sleep 0.05; done";
    let mut c = s.command(&["exec", "box", "--", "sh", "-c", script]);
    let mut child = c.stdin(File::open("/dev/zero").unwrap()).spawn().unwrap();
    let mut line = [0; 6];
    child.stdout.as_mut().unwrap().read_exact(&mut line).unwrap();
    thread::sleep(Duration::from_millis(300));
    signal(&child, libc::SIGTERM);
    let o = child.wait_with_output().unwrap();
    assert_eq!((o.status.code(), &o.stdout[..]), (Some(3), &b"got it\n"[..]), "{}", stderr(&o));
}

#[test]
fn copies_to_the_sandbox() {
    let s = Sandbox::new("to");
    s.write("here/f", b"one");
    s.write("here/d/g", b"two");
    fs::create_dir(s.path("home/sub")).unwrap();
    for from in ["f", "d"] {
        let o = s.banka(&["cp", from, "box:~/sub"]);
        assert!(o.status.success(), "{}", stderr(&o));
    }
    assert_eq!(fs::read(s.path("home/sub/f")).unwrap(), b"one");
    assert_eq!(fs::read(s.path("home/sub/d/g")).unwrap(), b"two");

    s.write("here/big/a", b"");
    File::create(s.path("here/big/b")).unwrap().set_len(50 << 20).unwrap();
    s.write("home/sub/big", b"in the way");
    let o = s.banka(&["cp", "big", "box:~/sub"]);
    let text = stderr(&o);
    assert_eq!(o.status.code(), Some(1));
    assert!(text.contains("File exists") || text.contains("Not a directory"), "{text}");
    let o = s.banka(&["cp", "f", "box:~/missing/f"]);
    assert!(stderr(&o).contains("there is no directory"), "{}", stderr(&o));
}

#[test]
fn copies_from_the_sandbox() {
    let s = Sandbox::new("from");
    for i in 0..5 {
        s.write(&format!("project/tree/{i}"), b"x");
    }
    let _socket = UnixListener::bind(s.path("project/tree/socket")).unwrap();
    let o = s.banka(&["cp", "box:tree", "."]);
    assert!(o.status.success() && stderr(&o).contains("/tree/socket"), "{}", stderr(&o));
    assert_eq!(entries(&s.path("here/tree")), ["0", "1", "2", "3", "4"]);

    std::os::unix::fs::symlink("/etc/passwd", s.path("project/link")).unwrap();
    let o = s.banka(&["cp", "box:link", "."]);
    assert!(o.status.success() && stderr(&o).contains("/etc/passwd"), "{}", stderr(&o));

    assert_eq!(s.banka(&["cp", "box:tree/socket", "."]).status.code(), Some(1));
    assert_eq!(s.banka(&["cp", "box:nothing", "."]).status.code(), Some(1));
    assert_eq!(entries(&s.path("here")), ["link", "tree"]);
}

#[test]
fn an_interrupted_copy_leaves_nothing() {
    let s = Sandbox::new("interrupted");
    File::create(s.path("project/huge")).unwrap().set_len(1 << 40).unwrap();
    let child = s.command(&["cp", "box:huge", "."]).spawn().unwrap();
    let unpacking = || entries(&s.path("run")).into_iter().any(|e| e.starts_with("copy-"));
    wait_for("the copy to begin", unpacking);
    signal(&child, libc::SIGINT);
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.signal(), Some(libc::SIGINT), "{}", stderr(&o));
    assert!(entries(&s.path("here")).is_empty());
    assert!(!unpacking());
}

fn stdout(o: &Output) -> String {
    assert!(o.status.success(), "{}", stderr(o));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

impl Sandbox {
    fn with_input(&self, args: &[&str], input: &str) -> Output {
        let mut child = self.command(args).stdin(Stdio::piped()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    fn spec(&self) -> Value {
        serde_json::from_slice(&fs::read(self.path("sandboxes/box/sandbox.json")).unwrap()).unwrap()
    }
}

#[test]
fn secrets_are_kept_but_not_shown() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new("secrets");
    let file = s.path("credentials/secrets.json");
    assert_eq!(stdout(&s.banka(&["secret", "ls"])), "");
    assert!(s.with_input(&["secret", "set", "github"], "gho_first\n").status.success());
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let stored = || serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap();
    let first = stored();
    assert_eq!(
        (&first["github"]["value"], &first["github"]["env"]),
        (&json!("gho_first"), &json!("GH_TOKEN"))
    );
    let placeholder = first["github"]["placeholder"].as_str().unwrap();
    assert!(placeholder.starts_with("gho_banka") && !placeholder.contains("first"));

    assert!(s.with_input(&["secret", "set", "github"], "gho_second").status.success());
    assert_eq!(stored()["github"]["value"], "gho_second");
    assert_eq!(stored()["github"]["placeholder"], placeholder);

    let args = ["secret", "set", "shop", "--env", "SHOP", "--host", "shop.example.com", "--header", "X-Shop"];
    assert!(s.with_input(&args, "s3cret").status.success());
    assert_eq!(stored()["shop"]["hosts"], json!(["shop.example.com"]));
    assert_eq!(stored()["shop"]["headers"], json!(["x-shop"]));
    let list = stdout(&s.banka(&["secret", "ls"]));
    assert!(list.contains("GH_TOKEN") && list.contains("shop.example.com"), "{list}");
    assert!(!list.contains("s3cret") && !list.contains("gho_"), "{list}");

    for (args, input) in [
        (&["secret", "set", "unknown"][..], "x"),
        (&["secret", "set", "x", "--env", "X"], "x"),
        (&["secret", "set", "github"], " \n"),
        (&["secret", "set", "github"], "two\nlines"),
        (&["secret", "set", "x", "--env", "X", "--host", "a.com", "--header", "cookie"], "x"),
    ] {
        assert!(!s.with_input(args, input).status.success(), "{args:?}");
    }
    assert_eq!(stored()["github"]["value"], "gho_second");
    assert!(!s.banka(&["secret", "rm", "shop", "unknown"]).status.success());
    assert!(stored().get("shop").is_some());
    assert!(s.banka(&["secret", "rm", "shop"]).status.success());
    assert_eq!(stored().as_object().unwrap().keys().collect::<Vec<_>>(), ["github"]);
}

#[test]
fn rules_of_a_running_sandbox() {
    let s = Sandbox::new("rules");
    for f in ["main.rs", ".env", "notes.txt", "ci/run.sh"] {
        s.write(&format!("project/{f}"), b"x");
    }
    let all = json!({"defaults": true, "hide": [], "read_only": [], "only": [], "never": [],
        "project_files": true, "protect_git": true});
    let mut spec = s.spec();
    spec["shares"][0]["rules"] = all;
    fs::write(s.path("sandboxes/box/sandbox.json"), spec.to_string()).unwrap();
    let shown = stdout(&s.banka(&["files", "box"]));
    assert!(shown.contains(".env") && !shown.contains("notes.txt"), "{shown}");
    let shown = stdout(&s.banka(&["files", "box", "--hide", "notes.txt", "--read-only", "ci"]));
    let line = |label: &str, f: &str| shown.lines().any(|l| l.contains(label) && l.contains(f));
    assert!(line("hidden", "notes.txt") && line("read-only", "ci"), "{shown}");
    assert_eq!(s.spec()["shares"][0]["rules"]["hide"], json!(["notes.txt"]));
    assert_eq!(s.spec()["shares"][0]["rules"]["read_only"], json!(["ci"]));
    assert!(stdout(&s.banka(&["files", "box", "--show", ".env"])).contains("notes.txt"));

    let project = s.path("project");
    let shown = stdout(&s.banka(&["files", project.to_str().unwrap()]));
    assert!(shown.contains(".env") && !shown.contains("notes.txt"), "{shown}");
    assert!(!s.banka(&["files", project.to_str().unwrap(), "--hide", "x"]).status.success());
}

#[test]
fn network_of_a_running_sandbox() {
    let s = Sandbox::new("network");
    let network = |args: &[&str]| {
        let shown = stdout(&s.banka(&[&["network", "box"], args].concat()));
        (shown, s.spec()["network"].clone())
    };
    let (shown, n) = network(&["deny", "a.com", "b.com"]);
    assert!(shown.contains("preset  open") && shown.contains("a.com"), "{shown}");
    assert_eq!(n["deny"], json!(["a.com", "b.com"]));
    let (_, n) = network(&["allow", "a.com", "host:80"]);
    assert_eq!((&n["allow"], &n["deny"]), (&json!(["a.com", "host:80"]), &json!(["b.com"])));
    let (_, n) = network(&["remove", "b.com", "host:80"]);
    assert_eq!((&n["allow"], &n["deny"]), (&json!(["a.com"]), &json!([])));
    assert_eq!(network(&["preset", "locked"]).1["preset"], "locked");
    assert!(!s.banka(&["network", "box", "preset", "strict"]).status.success());
    assert!(!s.banka(&["network", "box", "allow", "not a host"]).status.success());
    assert_eq!(network(&[]).1["preset"], "locked");
}

#[test]
fn logging_out_forgets_only_our_login() {
    let s = Sandbox::new("logout");
    let login = br#"{"claudeAiOauth": {"accessToken": "a", "refreshToken": "r", "expiresAt": 1}}"#;
    s.write("credentials/claude.json", login);
    s.write("here/.claude/.credentials.json", login);
    let shown = stdout(&s.banka(&["logout", "claude"]));
    assert!(shown.contains("Removed") && shown.contains("--no-credentials"), "{shown}");
    assert!(!s.path("credentials/claude.json").exists());
    assert_eq!(fs::read(s.path("here/.claude/.credentials.json")).unwrap(), login);
    assert!(!stdout(&s.banka(&["logout", "claude"])).contains("Removed"));
}
