mod agents;
mod chats;
mod cli;
mod client;
mod commands;
mod config;
mod confine;
mod copy;
mod creds;
mod ctl;
mod doctor;
mod git;
mod kernel;
mod launch;
mod paths;
mod sandbox;
mod shares;
mod supervisor;
mod sys;
mod template;
mod term;
mod ui;
mod util;

use std::io::{self, IsTerminal, Write};

use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Command};
use crate::paths::Paths;

/// The guest causes some of the messages, so start over instead of filling the disk.
struct Log {
    background: bool,
}

impl Write for Log {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        const LIMIT: u64 = 4 << 20;
        if self.background
            && let Some(file) = sys::log_file()
        {
            if file.metadata().is_ok_and(|m| m.len() > LIMIT) {
                let _ = banka_os::clear(&file);
            }
            return (&*file).write(data);
        }
        io::stderr().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn init_logging(default: &str, background: bool) {
    let filter = EnvFilter::try_from_env("BANKA_LOG").unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(move || Log { background })
        .with_ansi(false)
        .with_target(false)
        .init();
}

fn main() {
    sys::init();
    let cli = Cli::parse();
    let result = Paths::new().and_then(|paths| match cli.command {
        Command::Supervise { name } => {
            init_logging("info", true);
            supervisor::main(paths, &name)
        }
        Command::Credentials { name } => {
            init_logging("info", true);
            if let Err(e) = creds::helper::main(&paths, &name) {
                tracing::error!("credentials: {e:#}");
                sys::end(1);
            }
            sys::end(0)
        }
        command => {
            init_logging("warn", false);
            commands::run(&paths, command)
        }
    });
    let code = result.unwrap_or_else(|e| {
        let (red, reset) = if std::io::stderr().is_terminal() { ("\x1b[31m", "\x1b[0m") } else { ("", "") };
        eprintln!("{red}error:{reset} {}", ui::printable_lines(&format!("{e:#}")));
        1
    });
    std::process::exit(code);
}
