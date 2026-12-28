use std::path::PathBuf;

use banka_net::Rule;
use banka_net::policy::{NamePattern, Preset};
use clap::{Args, Parser, Subcommand, ValueHint};

use crate::creds::Provider;
use crate::sandbox::Port;
use crate::shares::ShareArg;
use crate::util::parse_size;

#[derive(Parser)]
#[command(name = "banka", version, about, max_term_width = 100, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

fn preset(s: &str) -> Result<Preset, String> {
    s.parse()
}

fn env(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some(("", _)) => Err("the name is empty".into()),
        Some((k, v)) => Ok((k.into(), v.into())),
        None => std::env::var(s).map(|v| (s.into(), v)).map_err(|_| format!("{s} is not set; use {s}=VALUE")),
    }
}

/// Everything here can be changed later by passing it to `banka run` or `banka create` again.
#[derive(Args, Clone, Default)]
pub struct Options {
    /// Hide matching files from the sandbox (.gitignore syntax; `!pattern` reveals)
    #[arg(long, value_name = "PATTERN", help_heading = "Files", allow_hyphen_values = true)]
    pub hide: Vec<String>,
    /// Make files visible that are hidden by default, such as .env
    #[arg(long, value_name = "PATTERN", help_heading = "Files")]
    pub show: Vec<String>,
    /// Hide everything except matching files
    #[arg(long, value_name = "PATTERN", help_heading = "Files")]
    pub only: Vec<String>,
    /// Let the sandbox read matching files, but not change them
    #[arg(long, value_name = "PATTERN", help_heading = "Files")]
    pub read_only: Vec<String>,
    /// Give the sandbox its own version of a directory, e.g. node_modules
    #[arg(long, value_name = "DIR", help_heading = "Files")]
    pub private: Vec<String>,
    /// Do not hide files that typically contain secrets
    #[arg(long, help_heading = "Files")]
    pub no_default_hide: bool,
    /// Let the sandbox change .git/config and git hooks, which can run programs on the host
    #[arg(long, help_heading = "Files")]
    pub unprotected_git: bool,

    /// What the sandbox may reach: open (internet), balanced (known services) or locked
    #[arg(long, value_name = "PRESET", value_parser = preset, help_heading = "Network")]
    pub network: Option<Preset>,
    /// Allow a destination: HOST, *.DOMAIN, IP, NETWORK/BITS or `host`, each with optional :PORT
    #[arg(long, value_name = "DEST", help_heading = "Network")]
    pub allow: Vec<Rule>,
    /// Deny a destination
    #[arg(long, value_name = "DEST", help_heading = "Network")]
    pub deny: Vec<Rule>,
    /// Publish a port of the sandbox on this machine: [[ADDRESS:]HOST:]GUEST
    #[arg(short, long = "publish", value_name = "PORT", help_heading = "Network")]
    pub publish: Vec<Port>,

    /// Number of virtual CPUs
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=64), help_heading = "Resources")]
    pub cpus: Option<u8>,
    /// Memory limit, e.g. 4G. What the sandbox does not use stays available to this machine
    #[arg(long, value_name = "SIZE", value_parser = parse_size, help_heading = "Resources")]
    pub memory: Option<u64>,
    /// Size limit of the sandbox's disk [default: 64G]
    #[arg(long, value_name = "SIZE", value_parser = parse_size, help_heading = "Resources")]
    pub disk: Option<u64>,

    /// OCI image to use instead of the standard one
    #[arg(long, help_heading = "System")]
    pub image: Option<String>,
    /// Install Docker inside of the sandbox
    #[arg(long, help_heading = "System")]
    pub docker: bool,
    /// Set an environment variable; without value, pass on the current one
    #[arg(short, long, value_name = "NAME[=VALUE]", value_parser = env, help_heading = "System")]
    pub env: Vec<(String, String)>,
    /// Make a stored secret available, see `banka secret`
    #[arg(long, value_name = "NAME", help_heading = "System")]
    pub secret: Vec<String>,
    /// Make a login available that the agent would not get by itself
    #[arg(long, value_name = "PROVIDER", help_heading = "System")]
    pub credentials: Vec<Provider>,
    /// Do not give the sandbox any logins or secrets
    #[arg(long, conflicts_with_all = ["secret", "credentials"], help_heading = "System")]
    pub no_credentials: bool,
    /// Stop after this many seconds without a session; 0 means never [default: 600]
    #[arg(long, value_name = "SECONDS", help_heading = "System")]
    pub idle_timeout: Option<u64>,
}

#[derive(Args)]
pub struct Create {
    /// claude, codex, antigravity, copilot, opencode, shell, or one of your own
    pub agent: String,
    /// Project directory [default: current], followed by others to share: PATH[:TARGET][:ro]
    #[arg(value_hint = ValueHint::DirPath)]
    pub paths: Vec<ShareArg>,
    /// Name of the sandbox [default: derived from directory and agent]
    #[arg(long, short)]
    pub name: Option<String>,
    #[command(flatten)]
    pub options: Options,
    /// Leave the agent's permission prompts on
    #[arg(long)]
    pub safe: bool,
    /// Nothing of it is meant to last.
    #[arg(skip)]
    pub disposable: bool,
}

#[derive(Subcommand)]
pub enum Command {
    /// Start an agent in a sandbox for the current directory, creating it if necessary
    Run {
        #[command(flatten)]
        create: Create,
        /// Remove the sandbox when the agent exits
        #[arg(long)]
        rm: bool,
        /// Run the agent in the background
        #[arg(long, short, conflicts_with = "rm")]
        detach: bool,
        /// Arguments for the agent
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Create a sandbox without starting the agent, or change its settings
    Create(Create),
    /// List sandboxes
    #[command(alias = "list")]
    Ls {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Only names
        #[arg(long, short, conflicts_with = "json")]
        quiet: bool,
    },
    /// Boot sandboxes
    Start {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Shut sandboxes down; their files are kept
    Stop {
        #[arg(required_unless_present = "all")]
        names: Vec<String>,
        #[arg(long, conflicts_with = "names")]
        all: bool,
    },
    /// Delete sandboxes with everything installed or stored in them. Shared directories are not
    /// touched, and chats are kept for the next sandbox with the same name and project
    Rm {
        #[arg(required_unless_present = "all")]
        names: Vec<String>,
        #[arg(long, conflicts_with = "names")]
        all: bool,
        /// Delete the chats, too
        #[arg(long)]
        chats: bool,
        /// Do not ask, and stop running ones
        #[arg(long, short)]
        force: bool,
    },
    /// Run a command in a sandbox
    Exec {
        name: String,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
        /// User to run as; the sandbox's main user is `agent`
        #[arg(long, short)]
        user: Option<String>,
        /// Working directory [default: the project]
        #[arg(long, short)]
        workdir: Option<String>,
        #[arg(long, short, value_name = "NAME[=VALUE]", value_parser = env)]
        env: Vec<(String, String)>,
        /// Do not wait for the command; its output goes to /var/log/banka in the sandbox
        #[arg(long, short)]
        detach: bool,
    },
    /// Open a shell in a sandbox
    #[command(alias = "sh")]
    Shell {
        name: String,
        /// As root
        #[arg(long)]
        root: bool,
    },
    /// Copy files: `banka cp FILE NAME:PATH` or `banka cp NAME:PATH FILE`
    Cp { source: String, destination: String },
    /// Show what a sandbox sees of a project, or change it
    Files {
        /// Name of a sandbox, or a directory
        #[arg(default_value = ".")]
        target: String,
        /// Hide more files
        #[arg(long, value_name = "PATTERN", allow_hyphen_values = true)]
        hide: Vec<String>,
        /// Make files visible
        #[arg(long, value_name = "PATTERN")]
        show: Vec<String>,
        /// Make files read-only
        #[arg(long, value_name = "PATTERN")]
        read_only: Vec<String>,
    },
    /// Show or change a sandbox's network policy
    #[command(alias = "policy")]
    Network {
        name: String,
        #[command(subcommand)]
        command: Option<Network>,
    },
    /// Show or change which ports of a sandbox are published on this machine
    Ports {
        name: String,
        #[arg(long, short, value_name = "PORT")]
        publish: Vec<Port>,
        /// Port in the sandbox
        #[arg(long, short, value_name = "PORT")]
        unpublish: Vec<u16>,
    },
    /// Show or delete the chats that agents keep, also those of deleted sandboxes
    Chats {
        #[command(subcommand)]
        command: Option<Chats>,
    },
    /// Log in to a service for all sandboxes
    Login { provider: Provider },
    /// Forget a login made with `banka login`
    Logout { provider: Provider },
    /// Manage API keys. Sandboxes get placeholders, which work only for the key's own service
    Secret {
        #[command(subcommand)]
        command: Secret,
    },
    /// Manage the prepared systems that sandboxes start from
    Template {
        #[command(subcommand)]
        command: Template,
    },
    /// Show what a sandbox's supervisor or kernel has to say
    Logs {
        name: String,
        /// Kernel and init messages
        #[arg(long)]
        kernel: bool,
    },
    /// List known agents
    Agents,
    /// Check whether this machine is ready
    Doctor,
    /// Print a completion script
    Completions { shell: clap_complete::Shell },
    #[command(name = "__supervise", hide = true)]
    Supervise { name: String },
    #[command(name = "__credentials", hide = true)]
    Credentials { name: String },
}

#[derive(Subcommand)]
pub enum Network {
    /// Show the policy
    Show,
    /// Show recent connections
    Log {
        /// Only refused ones
        #[arg(long)]
        denied: bool,
        #[arg(long)]
        json: bool,
    },
    /// Allow destinations
    Allow {
        #[arg(required = true)]
        destinations: Vec<Rule>,
    },
    /// Deny destinations
    Deny {
        #[arg(required = true)]
        destinations: Vec<Rule>,
    },
    /// Remove rules
    Remove {
        #[arg(required = true)]
        destinations: Vec<Rule>,
    },
    /// Choose what happens to destinations without a rule: open, balanced or locked
    Preset {
        #[arg(value_parser = preset)]
        preset: Preset,
    },
}

#[derive(Subcommand)]
pub enum Chats {
    /// List them
    Ls,
    /// Delete the chats of sandboxes that do not exist any more
    Rm {
        #[arg(required_unless_present = "all")]
        names: Vec<String>,
        #[arg(long, conflicts_with = "names")]
        all: bool,
        /// Do not ask
        #[arg(long, short)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum Secret {
    /// Store a secret, read from stdin or a prompt
    Set {
        /// A known service such as github or openai, or any name together with --env and --host
        name: String,
        /// Variable that holds the placeholder in the sandbox
        #[arg(long)]
        env: Option<String>,
        /// Host that may receive the secret
        #[arg(long, value_name = "HOST")]
        host: Vec<NamePattern>,
        /// Header that may carry the secret, besides the common ones for credentials
        #[arg(long, value_name = "NAME", value_parser = crate::creds::secrets::parse_header)]
        header: Vec<http::HeaderName>,
    },
    /// List secrets, without their values
    Ls,
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum Template {
    /// List templates
    Ls,
    /// Install the latest version of an agent for new sandboxes
    Update {
        agent: String,
        /// Update the base system as well
        #[arg(long)]
        all: bool,
        #[arg(long)]
        docker: bool,
        #[arg(long)]
        image: Option<String>,
    },
    /// Remove what no sandbox and no current template needs
    Prune {
        /// Also remove templates that no sandbox uses
        #[arg(long)]
        all: bool,
    },
}

pub fn target(s: &str) -> Option<(&str, PathBuf)> {
    if !crate::sys::split_drive(s).0.is_empty() {
        return None;
    }
    let (name, path) = s.split_once(':')?;
    (!name.contains('/') && !name.is_empty()).then(|| (name, path.into()))
}
