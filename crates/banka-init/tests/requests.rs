use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use banka_init::accounts::Account;
use banka_init::boot::System;
use banka_init::{serve, session, sys};
use banka_proto::{Exec, Frame, Request, Response, Status, pack, read_message, write_message};

struct Guest {
    system: Arc<System>,
    home: PathBuf,
}

impl Guest {
    fn new(name: &str) -> Self {
        static REAPER: OnceLock<()> = OnceLock::new();
        REAPER.get_or_init(|| drop(thread::spawn(session::reap)));
        let home = std::env::temp_dir().join(format!("banka-init-{name}-{}", std::process::id()));
        fs::create_dir_all(&home).unwrap();
        // SAFETY: trivial getters.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let user = Account {
            name: "me".into(),
            uid,
            gid,
            groups: vec![gid],
            home: home.to_str().unwrap().into(),
            shell: "/bin/sh".into(),
        };
        let system = System { config: Default::default(), user, logs: home.join("logs") };
        Self { system: Arc::new(system), home }
    }

    fn request(&self, r: &Request) -> (UnixStream, Response) {
        let (mut host, guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        host.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        let system = self.system.clone();
        thread::spawn(move || {
            let _ = serve::handle(&system, OwnedFd::from(guest), &channel::<File>().0);
        });
        write_message(&mut host, r).unwrap();
        let response = read_message(&mut host).unwrap();
        (host, response)
    }

    fn exec(&self, argv: &[&str], detach: bool) -> UnixStream {
        let argv = argv.iter().map(|a| a.to_string()).collect();
        let (conn, r) = self.request(&Request::Exec(Exec { argv, detach, ..Default::default() }));
        assert_eq!(r, Response::Ok);
        conn
    }

    fn status(&self) -> Status {
        let (mut conn, r) = self.request(&Request::Status);
        assert_eq!(r, Response::Ok);
        read_message(&mut conn).unwrap()
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.home);
    }
}

fn send(conn: &mut UnixStream, kind: u8, data: &[u8]) {
    conn.write_all(&Frame::header(kind, data.len())).unwrap();
    conn.write_all(data).unwrap();
}

fn finish(conn: &mut UnixStream) -> (String, usize, i32) {
    let (mut text, mut consumed) = (Vec::new(), 0);
    loop {
        let mut h = [0; Frame::HEADER];
        conn.read_exact(&mut h).unwrap();
        let (kind, len) = Frame::parse_header(h).unwrap();
        let mut data = vec![0; len];
        conn.read_exact(&mut data).unwrap();
        match kind {
            Frame::EXIT => {
                let code = i32::from_le_bytes(data.try_into().unwrap());
                return (String::from_utf8(text).unwrap(), consumed, code);
            }
            Frame::CONSUMED => consumed += u32::from_le_bytes(data.try_into().unwrap()) as usize,
            _ => text.extend(data),
        }
    }
}

fn script(guest: &Guest, name: &str, text: &str, mode: u32) -> String {
    let path = guest.home.join(name);
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn exit_codes_of_shells() {
    let g = Guest::new("codes");
    let plain = script(&g, "plain", "#!/bin/sh\n", 0o644);
    let run = |argv: &[&str]| finish(&mut g.exec(argv, false));
    assert_eq!(run(&["sh", "-c", "echo hi; exit 3"]), ("hi\n".into(), 0, 3));
    assert_eq!(run(&["sh", "-c", "kill -9 $$"]).2, 137);
    let (text, _, code) = run(&["no-such-program"]);
    assert_eq!((text.as_str(), code), ("banka: no-such-program: command not found in the sandbox\n", 127));
    assert_eq!(run(&[&plain]).2, 126);
}

#[test]
fn programs_that_cannot_start_do_no_harm() {
    let g = Guest::new("reaper");
    let broken = script(&g, "broken", "#!/no/such/interpreter\n", 0o755);
    let mut other = g.exec(&["sleep", "60"], false);
    for _ in 0..100 {
        let (text, _, code) = finish(&mut g.exec(&[&broken], false));
        assert_eq!(code, 126, "{text}");
    }
    send(&mut other, Frame::SIGNAL, &[libc::SIGKILL as u8]);
    assert_eq!(finish(&mut other).2, 137);
}

#[test]
fn input_nobody_reads_does_not_block_signals() {
    let g = Guest::new("window");
    let mut conn = g.exec(&["sleep", "60"], false);
    let piece = vec![0; 64 << 10];
    for _ in 0..Frame::STDIN_WINDOW / piece.len() {
        send(&mut conn, Frame::STDIN, &piece);
    }
    send(&mut conn, Frame::SIGNAL, &[libc::SIGTERM as u8]);
    assert_eq!(finish(&mut conn).2, 143);

    let mut conn = g.exec(&["sh", "-c", "sleep 5 <&0 >/dev/null 2>&1 & exit 4"], false);
    for _ in 0..4 {
        send(&mut conn, Frame::STDIN, &piece);
    }
    let start = Instant::now();
    assert_eq!(finish(&mut conn).2, 4);
    conn.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(conn.read(&mut [0]).unwrap(), 0);
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[test]
fn input_is_acknowledged() {
    let g = Guest::new("consumed");
    let mut conn = g.exec(&["wc", "-c"], false);
    send(&mut conn, Frame::STDIN, &[b'x'; 5000]);
    send(&mut conn, Frame::STDIN, &[b'x'; 7]);
    send(&mut conn, Frame::STDIN, &[]);
    let (text, consumed, code) = finish(&mut conn);
    assert_eq!((text.trim(), consumed, code), ("5007", 5007, 0));
}

#[test]
fn counts_detached_commands() {
    let g = Guest::new("detached");
    assert_eq!(g.status().detached, 0);
    let stop = g.home.join("stop");
    let wait = format!("(until [ -e {} ]; do sleep 0.05; done) & exit 0", stop.display());
    g.exec(&["sh", "-c", &wait], true);
    g.exec(&["true"], true);
    let until = |n| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while g.status().detached != n {
            assert!(Instant::now() < deadline, "{} instead of {n}", g.status().detached);
            thread::sleep(Duration::from_millis(20));
        }
    };
    until(1);
    thread::sleep(Duration::from_millis(200));
    until(1);
    fs::write(stop, "").unwrap();
    until(0);
}

#[test]
fn reports_warnings() {
    let g = Guest::new("warnings");
    sys::warn("something is odd");
    assert!(g.status().warnings.iter().any(|w| w == "something is odd"));
}

#[test]
fn errors_while_unpacking_have_a_cause() {
    let g = Guest::new("unpack");
    let from = g.home.join("from");
    fs::create_dir_all(&from).unwrap();
    fs::write(from.join("a"), "one").unwrap();
    let (mut data, _) = pack(Vec::new(), &from, "x".as_ref()).unwrap();
    data.resize(8 << 20, 0);
    let unpack = |dir: &str| {
        let (mut conn, r) = g.request(&Request::Unpack { dir: dir.into() });
        if r != Response::Ok {
            return r;
        }
        conn.write_all(&data).unwrap();
        conn.shutdown(std::net::Shutdown::Write).unwrap();
        read_message(&mut conn).unwrap()
    };
    assert_eq!(unpack("~"), Response::Ok);
    assert_eq!(fs::read(g.home.join("x/a")).unwrap(), b"one");
    let Response::Error { message } = unpack("~/missing") else { panic!() };
    assert!(message.starts_with("there is no directory"), "{message}");
    fs::remove_dir_all(g.home.join("x")).unwrap();
    fs::write(g.home.join("x"), "a file").unwrap();
    let Response::Error { message } = unpack("~") else { panic!() };
    assert!(message.contains("os error"), "{message}");
}
