use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard, PoisonError};

use banka_proto::{Exec, Frame, MAX_FRAME, Response, Size, write_message};

use crate::accounts::{self, Account};
use crate::boot::System;
use crate::sys::{self, Context, Error, Result, check};

struct Children {
    waiting: BTreeMap<i32, Sender<i32>>,
    detached: BTreeSet<i32>,
}

static CHILDREN: Mutex<Children> =
    Mutex::new(Children { waiting: BTreeMap::new(), detached: BTreeSet::new() });

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn reap() {
    loop {
        // Only look at first. If a program cannot be executed, the standard library waits for the
        // forked process itself, and panics should somebody else have been faster.
        // SAFETY: valid pointer.
        let pid = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            match libc::waitid(libc::P_ALL, 0, &mut info, libc::WEXITED | libc::WNOWAIT) {
                0 => info.si_pid(),
                _ => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
            }
        };
        let mut children = lock(&CHILDREN);
        let mut status = 0;
        // SAFETY: valid pointer.
        if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } != pid {
            continue;
        }
        let code =
            if libc::WIFSIGNALED(status) { 128 + libc::WTERMSIG(status) } else { libc::WEXITSTATUS(status) };
        if let Some(tx) = children.waiting.remove(&pid) {
            let _ = tx.send(code);
        }
    }
}

fn spawn(cmd: &mut Command, detached: bool) -> io::Result<(i32, Receiver<i32>)> {
    // The reaper needs the lock for every process it collects, so it cannot interfere.
    let mut children = lock(&CHILDREN);
    let pid = cmd.spawn()?.id() as i32;
    let (tx, rx) = channel();
    children.waiting.insert(pid, tx);
    children.detached.remove(&pid);
    if detached {
        children.detached.insert(pid);
    }
    Ok((pid, rx))
}

fn session_of(stat: &str) -> Option<i32> {
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let state = fields.next()?;
    let session = fields.nth(2)?;
    if matches!(state, "Z" | "X") { None } else { session.parse().ok() }
}

pub fn detached() -> usize {
    let mut children = lock(&CHILDREN);
    let mut gone = children.detached.clone();
    // A process that forks and ends while we go through the list is missing there, and so is the
    // new one. That does not happen every time.
    for _ in 0..3 {
        if gone.is_empty() {
            break;
        }
        for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let stat = fs::read(e.path().join("stat")).unwrap_or_default();
            if let Some(sid) = session_of(&String::from_utf8_lossy(&stat)) {
                gone.remove(&sid);
            }
        }
    }
    children.detached.retain(|sid| !gone.contains(sid));
    children.detached.len()
}

fn open_pty(size: Size) -> io::Result<(File, File)> {
    let ws = libc::winsize { ws_row: size.rows, ws_col: size.cols, ws_xpixel: 0, ws_ypixel: 0 };
    let (mut m, mut s) = (0, 0);
    let (name, term) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: valid pointers; both descriptors are new and ours.
    unsafe {
        check(libc::openpty(&mut m, &mut s, name, term, (&raw const ws).cast_mut()))?;
        libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((File::from_raw_fd(m), File::from_raw_fd(s)))
    }
}

enum Failure {
    Program(i32, String),
    Other(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Other(e)
    }
}

impl From<Failure> for Error {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Program(_, message) => Self(message),
            Failure::Other(e) => e,
        }
    }
}

fn find_program(name: &str, path: &str, cwd: &Path) -> std::result::Result<PathBuf, Failure> {
    use std::os::unix::fs::PermissionsExt;
    let candidates: Vec<PathBuf> = if name.contains('/') {
        vec![cwd.join(name)]
    } else {
        path.split(':').map(|d| Path::new(d).join(name)).collect()
    };
    let mut found = false;
    for p in candidates {
        let Ok(meta) = fs::metadata(&p) else { continue };
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            return Ok(p);
        }
        found |= meta.is_file() || name.contains('/');
    }
    Err(if found {
        Failure::Program(126, format!("{name}: not executable in the sandbox"))
    } else {
        Failure::Program(127, format!("{name}: command not found in the sandbox"))
    })
}

fn command(system: &System, exec: &Exec) -> std::result::Result<Command, Failure> {
    let account = match &exec.user {
        Some(who) => accounts::lookup(who)?,
        None => system.user.clone(),
    };
    let Account { name, uid, gid, groups, home, shell } = account;
    let mut env: HashMap<&str, &str> = HashMap::from([
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LANG", "C.UTF-8"),
    ]);
    env.extend(system.config.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    env.extend([("HOME", &*home), ("USER", &*name), ("LOGNAME", &*name), ("SHELL", &*shell)]);
    env.extend(exec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let local = format!("{home}/.local/bin:{}", env["PATH"]);
    if uid != 0 && !env["PATH"].split(':').any(|d| d == format!("{home}/.local/bin")) {
        env.insert("PATH", &local);
    }

    let cwd = exec.cwd.as_deref().unwrap_or(&home);
    if !Path::new(cwd).is_dir() {
        return Err(Error(format!("no directory {cwd} in the sandbox")).into());
    }
    let argv0 = exec.argv.first().filter(|a| !a.is_empty()).map_or(shell.as_str(), |a| a);
    let program = find_program(argv0, env["PATH"], Path::new(cwd))?;
    let mut cmd = Command::new(program);
    cmd.arg0(argv0).args(exec.argv.iter().skip(1)).current_dir("/").env_clear().envs(env);
    let cwd = sys::cstr(cwd).context("working directory")?;
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            check(libc::setsid())?;
            if libc::geteuid() == 0 {
                check(libc::setgroups(groups.len(), groups.as_ptr()))?;
                check(libc::setresgid(gid, gid, gid))?;
                check(libc::setresuid(uid, uid, uid))?;
            }
            // As the user: root may lack access to a directory shared from the host.
            check(libc::chdir(cwd.as_ptr()))?;
            Ok(())
        });
    }
    Ok(cmd)
}

fn cannot_run(exec: &Exec, e: &io::Error) -> Failure {
    let program = exec.argv.first().map_or("the shell", |a| a);
    Failure::Program(126, format!("cannot run {program}: {e}"))
}

pub fn spawn_logged(system: &System, name: &str, exec: &Exec) -> Result<Receiver<i32>> {
    fs::create_dir_all(&system.logs).context(system.logs.display())?;
    let path = system.logs.join(format!("{name}.log"));
    let log = File::options().append(true).create(true).open(&path).context(path.display())?;
    let mut cmd = command(system, exec)?;
    cmd.stdin(Stdio::null()).stdout(log.try_clone().context(path.display())?).stderr(log);
    Ok(spawn(&mut cmd, exec.detach).map(|(_, rx)| rx).map_err(|e| cannot_run(exec, &e))?)
}

type Output = Mutex<File>;

fn send(out: &Output, kind: u8, data: &[u8]) -> io::Result<()> {
    let mut o = lock(out);
    o.write_all(&Frame::header(kind, data.len()))?;
    o.write_all(data)
}

fn pump(mut from: File, out: &Output, kind: u8, exited: &AtomicBool) {
    let mut buf = vec![0; MAX_FRAME];
    loop {
        // Background processes may keep the stream open after the main one is gone.
        while !sys::poll_in(&from, 50) {
            if exited.load(Relaxed) {
                return;
            }
        }
        match from.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if send(out, kind, &buf[..n]).is_err() {
                    return;
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
            Err(_) => return,
        }
    }
}

fn read_frame(from: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<u8> {
    let mut h = [0; Frame::HEADER];
    from.read_exact(&mut h)?;
    let (kind, len) = Frame::parse_header(h)?;
    buf.resize(len, 0);
    from.read_exact(buf)?;
    Ok(kind)
}

fn write_input(to: &mut File, mut data: &[u8], exited: &AtomicBool) -> bool {
    while !data.is_empty() {
        while !sys::poll_out(to, 50) {
            if exited.load(Relaxed) {
                return false;
            }
        }
        match to.write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {
                if exited.load(Relaxed) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn feed(input: Receiver<Vec<u8>>, stdin: File, is_tty: bool, out: &Output, exited: &AtomicBool) {
    // Background processes may keep the other end open without ever reading from it.
    let mut stdin = sys::set_nonblocking(&stdin).is_ok().then_some(stdin);
    for data in input {
        if data.is_empty() {
            // Closing our end of a terminal would not be noticed.
            stdin = stdin.filter(|_| is_tty);
            continue;
        }
        if let Some(f) = &mut stdin
            && !write_input(f, &data, exited)
        {
            stdin = None;
        }
        // Even if the process has closed its input: the host's end may be a pipe that somebody
        // wants to get rid of.
        if send(out, Frame::CONSUMED, &(data.len() as u32).to_le_bytes()).is_err() {
            return;
        }
    }
}

/// Nothing in here may block: a signal has to get through whatever the process does.
fn control(mut conn: File, input: Sender<Vec<u8>>, tty: Option<&File>, pid: i32, exited: &AtomicBool) {
    let signal = |sig| {
        if !exited.load(Relaxed) {
            // SAFETY: plain syscall.
            unsafe { libc::kill(-pid, sig) };
        }
    };
    let mut buf = Vec::new();
    while let Ok(kind) = read_frame(&mut conn, &mut buf) {
        match kind {
            Frame::STDIN => drop(input.send(std::mem::take(&mut buf))),
            Frame::RESIZE => {
                if let (Some(t), Some(s)) = (tty, Frame::parse_resize(&buf)) {
                    let ws = libc::winsize { ws_row: s.rows, ws_col: s.cols, ws_xpixel: 0, ws_ypixel: 0 };
                    // SAFETY: valid winsize.
                    unsafe { libc::ioctl(t.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
                }
            }
            Frame::SIGNAL => {
                if let Some(&sig) = buf.first() {
                    signal(i32::from(sig));
                }
            }
            _ => {}
        }
    }
    signal(libc::SIGHUP);
}

pub fn run(system: &System, exec: &Exec, conn: OwnedFd) -> Result<()> {
    let mut conn = File::from(conn);
    if exec.detach {
        let name = exec.argv.first().and_then(|a| a.rsplit('/').next()).unwrap_or("shell");
        let r = spawn_logged(system, name, exec);
        let reply = match r {
            Ok(_) => Response::Ok,
            Err(e) => Response::Error { message: e.0 },
        };
        return write_message(&mut conn, &reply).context("reply");
    }
    match start(system, exec) {
        Ok(p) => {
            write_message(&mut conn, &Response::Ok).context("reply")?;
            stream(p, conn)
        }
        Err(Failure::Program(code, message)) => {
            write_message(&mut conn, &Response::Ok).context("reply")?;
            let end = if exec.tty.is_some() { "\r\n" } else { "\n" };
            let out = Mutex::new(conn);
            send(&out, Frame::STDERR, format!("banka: {message}{end}").as_bytes())
                .and_then(|()| send(&out, Frame::EXIT, &code.to_le_bytes()))
                .context("reply")?;
            // Closing with unread input would discard what we have just sent.
            finish(&mut lock(&out));
            Ok(())
        }
        Err(Failure::Other(e)) => {
            write_message(&mut conn, &Response::Error { message: e.0 }).context("reply")
        }
    }
}

pub fn finish(conn: &mut File) {
    sys::shutdown_write(conn);
    let _ = io::copy(conn, &mut io::sink());
}

struct Process {
    pid: i32,
    exit: Receiver<i32>,
    stdin: File,
    stdout: File,
    stderr: Option<File>,
    tty: Option<File>,
}

fn start(system: &System, exec: &Exec) -> std::result::Result<Process, Failure> {
    let mut cmd = command(system, exec)?;
    if let Some(size) = exec.tty {
        let (master, slave) = open_pty(size).context("openpty")?;
        let tty = || slave.try_clone().context("dup");
        cmd.stdin(tty()?).stdout(tty()?).stderr(tty()?);
        // SAFETY: async-signal-safe; stdin is the terminal at this point.
        unsafe { cmd.pre_exec(|| check(libc::ioctl(0, libc::TIOCSCTTY, 0)).map(drop)) };
        let who = exec.user.as_deref().map_or(Ok(system.user.clone()), accounts::lookup)?;
        // SAFETY: plain syscall on our descriptor.
        check(unsafe { libc::fchown(slave.as_raw_fd(), who.uid, 5) }).context("chown tty")?;
        let (pid, exit) = spawn(&mut cmd, false).map_err(|e| cannot_run(exec, &e))?;
        let dup = || master.try_clone().context("dup");
        return Ok(Process { pid, exit, stdin: dup()?, stdout: dup()?, stderr: None, tty: Some(master) });
    }
    let pipe = || {
        let mut p = [0; 2];
        // SAFETY: valid array; both descriptors are new and ours.
        unsafe {
            check(libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC)).context("pipe")?;
            Ok::<_, Error>((File::from_raw_fd(p[0]), File::from_raw_fd(p[1])))
        }
    };
    let ((in_r, in_w), (out_r, out_w), (err_r, err_w)) = (pipe()?, pipe()?, pipe()?);
    cmd.stdin(in_r).stdout(out_w).stderr(err_w);
    let (pid, exit) = spawn(&mut cmd, false).map_err(|e| cannot_run(exec, &e))?;
    Ok(Process { pid, exit, stdin: in_w, stdout: out_r, stderr: Some(err_r), tty: None })
}

fn stream(p: Process, conn: File) -> Result<()> {
    let out: Output = Mutex::new(conn.try_clone().context("dup")?);
    let hangup = conn.try_clone().context("dup")?;
    let exited = AtomicBool::new(false);
    let (input, pieces) = channel();
    std::thread::scope(|s| {
        let (tty, pid, out, exited) = (p.tty.as_ref(), p.pid, &out, &exited);
        s.spawn(move || control(conn, input, tty, pid, exited));
        s.spawn(move || feed(pieces, p.stdin, tty.is_some(), out, exited));
        let pumps = [Some((p.stdout, Frame::STDOUT)), p.stderr.map(|e| (e, Frame::STDERR))];
        let pumps: Vec<_> = pumps
            .into_iter()
            .flatten()
            .map(|(f, kind)| s.spawn(move || pump(f, out, kind, exited)))
            .collect();
        let code = p.exit.recv().unwrap_or(255);
        exited.store(true, Relaxed);
        for t in pumps {
            let _ = t.join();
        }
        let _ = send(out, Frame::EXIT, &code.to_le_bytes());
        sys::shutdown_write(&hangup);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_of_processes() {
        assert_eq!(session_of("12 (a) b (c) S 1 12 7 34816 12 4194560"), Some(7));
        assert_eq!(session_of("12 (sh) Z 1 12 7 0 -1 4194560"), None);
        assert_eq!(session_of(""), None);
    }
}
