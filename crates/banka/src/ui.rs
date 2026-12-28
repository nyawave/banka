use std::io::{IsTerminal, Write, stderr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::term;
use crate::util::format_size;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn warn(text: impl std::fmt::Display) {
    let text = printable_lines(&text.to_string());
    if stderr().is_terminal() {
        eprintln!("\x1b[33mwarning:\x1b[0m {text}");
    } else {
        eprintln!("warning: {text}");
    }
}

/// Terminal escapes in text from the guest must not reach the user's terminal.
pub fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub fn printable_lines(s: &str) -> String {
    s.chars().filter(|c| *c == '\n' || !c.is_control()).collect()
}

#[derive(Default)]
struct State {
    detail: String,
    done: bool,
}

struct Shared {
    title: String,
    state: Mutex<State>,
    wake: Condvar,
    total: AtomicU64,
    current: AtomicU64,
}

pub struct Task {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    started: Instant,
}

fn draw(shared: &Shared) {
    const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    let mut state = lock(&shared.state);
    let mut wait = Duration::from_millis(150);
    for frame in FRAMES.iter().cycle() {
        state = shared
            .wake
            .wait_timeout_while(state, wait, |s| !s.done)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        if state.done {
            break;
        }
        wait = Duration::from_millis(80);
        let total = shared.total.load(Relaxed);
        let mut line = shared.title.clone();
        if total > 0 {
            let cur = shared.current.load(Relaxed).min(total);
            line += &format!("  {} / {}", format_size(cur), format_size(total));
        } else if !state.detail.is_empty() {
            line += &format!("  {}", state.detail);
        }
        let line: String = line.chars().take(term::width().saturating_sub(3)).collect();
        let _ = write!(stderr(), "\r\x1b[K\x1b[36m{frame}\x1b[0m {line}");
    }
    let _ = write!(stderr(), "\r\x1b[K");
}

impl Task {
    pub fn new(title: impl Into<String>) -> Self {
        let shared = Arc::new(Shared {
            title: title.into(),
            state: Mutex::default(),
            wake: Condvar::new(),
            total: AtomicU64::new(0),
            current: AtomicU64::new(0),
        });
        let thread = if stderr().is_terminal() {
            let s = shared.clone();
            Some(std::thread::spawn(move || draw(&s)))
        } else {
            eprintln!("{}...", shared.title);
            None
        };
        Self { shared, thread, started: Instant::now() }
    }

    pub fn detail(&self, text: &str) {
        lock(&self.shared.state).detail = printable(text);
    }

    fn end(&mut self) {
        lock(&self.shared.state).done = true;
        self.shared.wake.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    pub fn finish(mut self) {
        self.end();
        if stderr().is_terminal() {
            let secs = self.started.elapsed().as_secs_f32();
            eprintln!("\x1b[32m✓\x1b[0m {}  \x1b[2m{secs:.1}s\x1b[0m", self.shared.title);
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.end();
    }
}

impl banka_image::Progress for Task {
    fn begin(&self, _layers: usize, total_bytes: u64) {
        self.shared.current.store(0, Relaxed);
        self.shared.total.store(total_bytes, Relaxed);
    }

    fn advance(&self, bytes: u64) {
        self.shared.current.fetch_add(bytes, Relaxed);
    }

    fn message(&self, text: &str) {
        self.detail(text);
    }
}

pub fn table(rows: &[Vec<String>]) {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|i| rows.iter().filter_map(|r| r.get(i)).map(|c| c.chars().count()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for r in rows {
        let line: Vec<String> = r.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect();
        out += line.join("   ").trim_end();
        out.push('\n');
    }
    print(&out);
}

/// Like `print!`, but quiet when the reader is gone (`banka ls | head -1`).
pub fn print(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

pub fn confirm(question: &str) -> bool {
    if !std::io::stdin().is_terminal() || !stderr().is_terminal() {
        return false;
    }
    eprint!("{question} [y/N] ");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    matches!(line.trim(), "y" | "Y" | "yes")
}
