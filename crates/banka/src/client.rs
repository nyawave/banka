use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use banka_os::socket::{self, Stream};
use banka_proto::{Exec, Frame, MAX_FRAME, Request, Size};

use crate::ctl::{self, Ctl, Ready};
use crate::paths::Paths;
use crate::sandbox::{self, SUPERVISOR_LOG};
use crate::supervisor::STOP_TIMEOUT;
use crate::sys::{self, Event, Signals};
use crate::{term, ui};

const MAX_LOG: u64 = 1 << 20;

pub fn start(paths: &Paths, name: &str) -> Result<()> {
    if sandbox::is_running(paths, name) {
        if ctl::call(paths, name, &Ctl::Status).is_ok() {
            return Ok(());
        }
        wait_until_stopped(paths, name, STOP_TIMEOUT)?;
    }
    let log = paths.sandbox(name).join(SUPERVISOR_LOG);
    if fs::metadata(&log).is_ok_and(|m| m.len() > MAX_LOG) {
        let _ = fs::rename(&log, log.with_extension("log.old"));
    }
    let log = File::options().create(true).append(true).open(&log).context("supervisor log")?;
    let mut cmd = Command::new(std::env::current_exe().context("current executable")?);
    cmd.args(["__supervise", name]).current_dir(&paths.run);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(log);
    let mut child = sys::spawn_detached(&mut cmd).context("cannot start the supervisor")?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().context("stdout")?).read_line(&mut line)?;
    let Ok(ready) = serde_json::from_str::<Ready>(&line) else {
        let status = child.wait()?;
        bail!("the supervisor ended with {status}; see `banka logs {name}`");
    };
    if let Some(e) = ready.error {
        let _ = child.wait();
        bail!(e);
    }
    ready.warnings.iter().for_each(ui::warn);
    thread::spawn(move || child.wait());
    Ok(())
}

pub fn wait_until_stopped(paths: &Paths, name: &str, limit: Duration) -> Result<()> {
    let deadline = Instant::now() + limit;
    while sandbox::is_running(paths, name) {
        if Instant::now() > deadline {
            bail!("{name} does not stop");
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

pub fn stop(paths: &Paths, name: &str) -> Result<()> {
    if !sandbox::is_running(paths, name) {
        return Ok(());
    }
    let hangs = ctl::call(paths, name, &Ctl::Stop).is_err() && ctl::is_listening(paths, name);
    let patience = Duration::from_secs(if hangs { 1 } else { STOP_TIMEOUT.as_secs() + 10 });
    if wait_until_stopped(paths, name, patience).is_err() {
        let pid = sandbox::supervisor(paths, name).with_context(|| format!("{name} does not stop"))?;
        ui::warn(format!("{name} does not respond and is being killed"));
        // It still holds the lock, so the number is not reused.
        let _ = sys::kill(pid);
        wait_until_stopped(paths, name, Duration::from_secs(10))?;
    }
    if sandbox::needs_recovery(paths, name).unwrap_or(false) {
        ui::warn(format!("{name} was not shut down cleanly; what it wrote last may be lost"));
    }
    Ok(())
}

pub fn read_hidden_line() -> Result<String> {
    let guard = term::RawMode::hidden().context("terminal")?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    drop(guard);
    Ok(line)
}

type Sink = Mutex<Stream>;

fn send(sink: &Sink, kind: u8, data: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(Frame::HEADER + data.len());
    frame.extend(Frame::header(kind, data.len()));
    frame.extend(data);
    sink.lock().unwrap_or_else(PoisonError::into_inner).write_all(&frame)
}

/// A signal must never have to wait behind input that the process does not want.
struct Window {
    left: Mutex<Option<usize>>,
    changed: Condvar,
}

impl Window {
    fn new() -> Self {
        Self { left: Mutex::new(Some(Frame::STDIN_WINDOW)), changed: Condvar::new() }
    }

    fn change(&self, f: impl FnOnce(usize) -> Option<usize>) {
        let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        *left = left.and_then(f);
        self.changed.notify_all();
    }

    fn wait(&self) -> Option<usize> {
        let left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        *self.changed.wait_while(left, |l| *l == Some(0)).unwrap_or_else(PoisonError::into_inner)
    }
}

fn forward_input(sink: &Sink, window: &Window, mut input: term::Input) {
    let mut buf = vec![0; MAX_FRAME];
    while let Some(room) = window.wait() {
        match input.read(&mut buf[..room.min(MAX_FRAME)]) {
            None => return,
            Some(Ok(0) | Err(_)) => {
                let _ = send(sink, Frame::STDIN, &[]);
                return;
            }
            Some(Ok(n)) => {
                window.change(|left| Some(left - n));
                if send(sink, Frame::STDIN, &buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

fn receive(conn: Stream, mut output: impl FnMut(u8, &[u8]) -> io::Result<()>) -> Result<i32> {
    let mut conn = BufReader::with_capacity(MAX_FRAME, conn);
    let mut buf = vec![0; MAX_FRAME];
    loop {
        let mut header = [0; Frame::HEADER];
        conn.read_exact(&mut header).context("the sandbox has stopped")?;
        let (kind, len) = Frame::parse_header(header)?;
        conn.read_exact(&mut buf[..len]).context("the sandbox has stopped")?;
        match kind {
            Frame::STDOUT | Frame::STDERR | Frame::CONSUMED => output(kind, &buf[..len])?,
            Frame::EXIT => {
                return Ok(i32::from_le_bytes(buf[..len].try_into().context("bad exit code")?));
            }
            _ => {}
        }
    }
}

fn terminal_env(var: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let known =
        ["xterm", "xterm-256color", "screen", "screen-256color", "tmux", "tmux-256color", "linux", "dumb"];
    let mut env = Vec::new();
    for key in ["TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "NO_COLOR", "FORCE_COLOR"] {
        let default = || term::DEFAULTS.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string());
        let Some(value) = var(key).or_else(default) else { continue };
        let unknown = key == "TERM" && !known.contains(&value.as_str());
        env.push((key.into(), if unknown { "xterm-256color".into() } else { value }));
    }
    env
}

pub fn attach(paths: &Paths, name: &str, mut exec: Exec) -> Result<i32> {
    let tty = term::is_available();
    let mut env = terminal_env(|key| std::env::var(key).ok());
    env.append(&mut exec.env);
    exec.env = env;
    exec.tty = if tty { Some(term::size().unwrap_or(Size { rows: 24, cols: 80 })) } else { None };

    let size = exec.tty;
    let conn = ctl::guest(paths, name, Request::Exec(exec))?;
    let sink = Arc::new(Mutex::new(conn.try_clone()?));
    let signals = {
        let sink = sink.clone();
        Signals::handle(move |event| {
            let _ = match event {
                Event::Signal(sig) => send(&sink, Frame::SIGNAL, &[sig]),
                Event::Resized => match term::size().filter(|_| tty) {
                    Some(s) => send(&sink, Frame::RESIZE, &Frame::resize(s)),
                    None => Ok(()),
                },
            };
        })?
    };
    if let Some(s) = term::size().filter(|s| size.is_some_and(|old| old != *s)) {
        send(&sink, Frame::RESIZE, &Frame::resize(s))?;
    }
    let _utf8 = term::Utf8::new();
    let raw = if tty { Some(term::RawMode::new().context("terminal")?) } else { None };
    let (input, stop) = term::input()?;
    let window = Arc::new(Window::new());
    let forward = {
        let window = window.clone();
        thread::spawn(move || forward_input(&sink, &window, input))
    };
    let result = receive(conn.try_clone()?, |kind, data| {
        if kind == Frame::CONSUMED {
            let n = data.try_into().map_or(0, u32::from_le_bytes) as usize;
            window.change(|left| Some(left.saturating_add(n).min(Frame::STDIN_WINDOW)));
            return Ok(());
        }
        match term::write(kind == Frame::STDERR, data) {
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                socket::hang_up(&conn);
                Err(e)
            }
            r => r,
        }
    });
    socket::hang_up(&conn);
    window.change(|_| None);
    stop.join(forward);
    if tty && result.is_err() {
        let _ = term::write(false, term::RESET);
    }
    drop(raw);
    drop(signals);
    match result {
        Err(e) if e.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) => {
            Ok(128 + i32::from(sys::SIGPIPE))
        }
        r => r,
    }
}

pub fn capture(paths: &Paths, name: &str, exec: Exec, mut output: impl FnMut(&[u8])) -> Result<i32> {
    let conn = ctl::guest(paths, name, Request::Exec(exec))?;
    send(&Mutex::new(conn.try_clone()?), Frame::STDIN, &[])?;
    receive(conn, |kind, data| {
        if kind != Frame::CONSUMED {
            output(data);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guest_knows_the_terminal() {
        let env = |set: &[(&str, &str)]| {
            let var = |k: &str| set.iter().find(|(key, _)| *key == k).map(|(_, v)| v.to_string());
            terminal_env(var).into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>()
        };
        let console: &[&str] =
            if cfg!(windows) { &["TERM=xterm-256color", "COLORTERM=truecolor"] } else { &[] };
        assert_eq!(env(&[("PATH", "x")]), console);
        assert_eq!(
            env(&[("TERM", "xterm-kitty"), ("COLORTERM", "24bit"), ("NO_COLOR", "1")]),
            ["TERM=xterm-256color", "COLORTERM=24bit", "NO_COLOR=1"]
        );
        assert_eq!(env(&[("TERM", "dumb")])[0], "TERM=dumb");
    }
}
