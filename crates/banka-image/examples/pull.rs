use std::{
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use banka_image::{ImageStore, Progress, PullPolicy};

struct Terminal {
    total: AtomicU64,
    done: AtomicU64,
}

impl Progress for Terminal {
    fn begin(&self, layers: usize, total_bytes: u64) {
        self.total.store(total_bytes, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
        eprintln!("{layers} layers, {:.1} MB", total_bytes as f64 / 1e6);
    }

    fn advance(&self, bytes: u64) {
        let total = self.total.load(Ordering::Relaxed).max(1);
        let before = self.done.fetch_add(bytes, Ordering::Relaxed);
        let percent = |v: u64| v * 100 / total;
        if percent(before) != percent(before + bytes) {
            eprint!("\r{:3} %", percent(before + bytes).min(100));
            let _ = std::io::stderr().flush();
        }
    }

    fn message(&self, text: &str) {
        eprintln!("\r{text}");
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (dir, reference, policy) = match args.as_slice() {
        [dir, reference] => (dir, reference, PullPolicy::Missing),
        [dir, reference, flag] if flag == "--always" => (dir, reference, PullPolicy::Always),
        _ => anyhow::bail!("usage: pull STORE REFERENCE [--always]"),
    };
    let progress = Terminal { total: AtomicU64::new(0), done: AtomicU64::new(0) };
    let start = Instant::now();
    let image = ImageStore::open(dir)?.pull(reference, policy, &progress)?;
    eprintln!("\rdone in {:.2?}", start.elapsed());
    println!("{image:#?}");
    Ok(())
}
