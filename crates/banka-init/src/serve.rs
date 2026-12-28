use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use banka_proto::{
    CONTROL_PORT, Exec, Request, Response, Stat, Status, Stopped, causes, pack, read_message, write_message,
    write_report,
};
use serde::Serialize;

use crate::boot::{CHATS, DATA, System};
use crate::sys::{self, Context, Error, Result, check};
use crate::{files, session};

static STOPPING: OnceLock<()> = OnceLock::new();

fn start_thread(f: impl FnOnce() + Send + 'static) {
    if let Err(e) = thread::Builder::new().stack_size(256 << 10).spawn(f) {
        sys::warn(format!("cannot start a thread: {e}"));
    }
}

pub fn serve(system: System) -> Result<()> {
    let system = Arc::new(system);
    let listener = sys::vsock_listen(CONTROL_PORT).context("vsock")?;
    start_thread(session::reap);
    for service in system.config.services.clone() {
        let system = system.clone();
        if service.argv.first().is_some_and(|p| Path::new(p).exists()) {
            start_thread(move || supervise(&system, &service.name, service.argv));
        }
    }
    let (stop, stopped) = channel();
    start_thread(move || {
        loop {
            match sys::accept(&listener) {
                Ok(conn) => {
                    let (system, stop) = (system.clone(), stop.clone());
                    start_thread(move || {
                        if let Err(e) = handle(&system, conn, &stop) {
                            eprintln!("banka-init: session: {e}");
                        }
                    });
                }
                Err(e) => {
                    sys::warn(format!("accept: {e}"));
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
    let first = stopped.recv().ok();
    let report = Stopped { error: shut_down().err().map(|e| e.0) };
    if let Some(e) = &report.error {
        sys::warn(format!("the disk is not clean: {e}"));
    }
    for mut conn in first.into_iter().chain(stopped.try_iter()) {
        if write_message(&mut conn, &report).is_ok() {
            sys::shutdown_write(&conn);
            sys::poll_in(&conn, 1000);
        }
    }
    Ok(())
}

fn supervise(system: &System, name: &str, argv: Vec<String>) {
    let exec = Exec { argv, user: Some("root".into()), cwd: Some("/".into()), ..Default::default() };
    let mut delay = Duration::from_secs(1);
    while STOPPING.get().is_none() {
        let started = Instant::now();
        match session::spawn_logged(system, name, &exec) {
            Ok(exit) => drop(exit.recv()),
            Err(e) => sys::warn(format!("{name}: {e}")),
        }
        if started.elapsed() > Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        thread::sleep(delay);
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

pub fn handle(system: &System, conn: OwnedFd, stop: &Sender<File>) -> Result<()> {
    let mut conn = File::from(conn);
    let request = match read_message::<Request>(&mut conn) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(e) => return Err(e).context("bad request"),
    };
    let result = match request {
        Request::Ping => Ok(()),
        Request::Exec(_) if STOPPING.get().is_some() => Err(Error("the sandbox is stopping".into())),
        Request::Exec(exec) => return session::run(system, &exec, conn.into()),
        Request::Connect { port } => match connect(port) {
            Ok(tcp) => {
                write_message(&mut conn, &Response::Ok).context("reply")?;
                return relay(conn, tcp).context("forward");
            }
            Err(e) => Err(e),
        },
        Request::Write { files } => files.iter().try_for_each(|f| files::apply(f, &system.user)),
        Request::Pack { path, name } => {
            let path = files::expand(&path, &system.user);
            match fs::symlink_metadata(&path).context(path.display()) {
                Ok(_) => {
                    write_message(&mut conn, &Response::Ok).context("reply")?;
                    return send_files(conn, &path, &name).context("send files");
                }
                Err(e) => Err(e),
            }
        }
        Request::Unpack { dir } => {
            let dir = files::expand(&dir, &system.user);
            if dir.is_dir() {
                write_message(&mut conn, &Response::Ok).context("reply")?;
                return receive_files(system, conn, &dir).context("reply");
            }
            Err(Error(format!("there is no directory {} in the sandbox", dir.display())))
        }
        Request::Stat { path } => {
            let meta = fs::metadata(files::expand(&path, &system.user));
            let stat = Stat { exists: meta.is_ok(), is_dir: meta.is_ok_and(|m| m.is_dir()) };
            return answer(&mut conn, &stat);
        }
        Request::Status => {
            let status = Status { detached: session::detached(), warnings: sys::warnings() };
            return answer(&mut conn, &status);
        }
        Request::SetTime { ns } => sys::set_time(ns).context("set clock"),
        Request::DropCaches => {
            sys::sync();
            fs::write("/proc/sys/vm/drop_caches", "3").context("drop caches")
        }
        Request::Shutdown => {
            let _ = write_message(&mut conn, &Response::Ok);
            let _ = stop.send(conn);
            return Ok(());
        }
    };
    let reply = match result {
        Ok(()) => Response::Ok,
        Err(e) => Response::Error { message: e.0 },
    };
    write_message(&mut conn, &reply).context("reply")
}

fn answer(conn: &mut File, message: &impl Serialize) -> Result<()> {
    write_message(conn, &Response::Ok).and_then(|()| write_message(conn, message)).context("reply")
}

fn connect(port: u16) -> Result<TcpStream> {
    let timeout = Duration::from_secs(5);
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let tcp = TcpStream::connect_timeout(&v4, timeout)
        .or_else(|e| TcpStream::connect_timeout(&v6, timeout).map_err(|_| e))
        .context(format_args!("port {port}"))?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

fn relay(host: File, tcp: TcpStream) -> io::Result<()> {
    let (mut host_r, mut tcp_w) = (host.try_clone()?, tcp.try_clone()?);
    let (mut host_w, mut tcp_r) = (host, tcp);
    thread::scope(|s| {
        s.spawn(move || {
            let _ = io::copy(&mut host_r, &mut tcp_w);
            let _ = tcp_w.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut tcp_r, &mut host_w);
        sys::shutdown_write(&host_w);
    });
    Ok(())
}

fn send_files(conn: File, path: &Path, name: &str) -> io::Result<()> {
    let (mut out, report) = pack(BufWriter::with_capacity(256 << 10, conn), path, Path::new(name))?;
    write_report(&mut out, &report)?;
    out.flush()
}

fn receive_files(system: &System, mut conn: File, dir: &Path) -> io::Result<()> {
    match unpack(system, &conn, dir) {
        Ok(()) => {
            io::copy(&mut conn, &mut io::sink())?;
            write_message(&mut conn, &Response::Ok)
        }
        Err(e) => {
            write_message(&mut conn, &Response::Error { message: e.0 })?;
            // Hanging up in the middle of the stream could discard the message.
            session::finish(&mut conn);
            Ok(())
        }
    }
}

fn unpack(system: &System, conn: &File, dir: &Path) -> Result<()> {
    let archive = |e: io::Error| Error(causes(&e));
    let mut tar = tar::Archive::new(BufReader::with_capacity(256 << 10, conn));
    tar.set_preserve_permissions(true);
    tar.set_preserve_ownerships(false);
    let (uid, gid) = (system.user.uid, system.user.gid);
    for entry in tar.entries().map_err(archive)? {
        let mut entry = entry.map_err(archive)?;
        let path = entry.path().map_err(archive)?.into_owned();
        if entry.unpack_in(dir).map_err(archive)? {
            let _ = sys::chown(&dir.join(path), uid, gid);
        }
    }
    Ok(())
}

fn processes_left() -> bool {
    let Ok(proc) = fs::read_dir("/proc") else { return false };
    proc.flatten().any(|e| {
        let pid = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok());
        pid.is_some_and(|p| p != 1) && fs::read_link(e.path().join("exe")).is_ok()
    })
}

fn shut_down() -> Result<()> {
    let _ = STOPPING.set(());
    // SAFETY: init may signal everybody; it is not affected itself.
    let others = |sig| check(unsafe { libc::kill(-1, sig) }).is_ok();
    let wait = |sig, limit| {
        let deadline = Instant::now() + Duration::from_secs(limit);
        while processes_left() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
            if sig == libc::SIGKILL {
                others(sig);
            }
        }
    };
    others(libc::SIGCONT);
    others(libc::SIGTERM);
    wait(libc::SIGTERM, 5);
    others(libc::SIGKILL);
    wait(libc::SIGKILL, 5);
    sys::sync();
    if Path::new(CHATS).exists()
        && let Err(e) = settle(CHATS)
    {
        eprintln!("banka-init: {e}");
    }
    settle(DATA)
}

fn settle(disk: &str) -> Result<()> {
    let read_only = |target| sys::mount("", target, "", libc::MS_REMOUNT | libc::MS_RDONLY, "");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let _ = read_only("/");
        match read_only(disk) {
            Ok(()) => return Ok(()),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                eprintln!("banka-init: {e}");
                return sys::freeze(disk).context(format_args!("freeze {disk}"));
            }
        }
    }
}
