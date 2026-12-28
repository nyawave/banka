use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use banka_net::PolicyEvent;
use banka_proto::Exec;
use clap::CommandFactory;
use serde_json::json;

use crate::chats;
use crate::cli::{self, Chats, Cli, Command, Create, Network, Options};
use crate::creds::store::Store;
use crate::creds::{Provider, secrets};
use crate::ctl::{self, Ctl, Status};
use crate::launch;
use crate::paths::Paths;
use crate::sandbox::{self, CONSOLE_LOG, DATA_DISK, NETWORK_LOG, SUPERVISOR_LOG, Share, ShareRules, Spec};
use crate::shares::{self, ShareArg};
use crate::template::{self, Update, disk_usage};
use crate::ui::{self, printable};
use crate::util::{format_size, hex, now, now_ns, random, slug};
use crate::{agents, client, copy, doctor};

pub fn run(paths: &Paths, command: Command) -> Result<i32> {
    let code = match command {
        Command::Run { create, rm, detach, args } => run_agent(paths, create, rm, detach, &args)?,
        Command::Create(c) => {
            let spec = launch::ensure_sandbox(paths, &c)?;
            ui::print(&format!("{}\n", spec.name));
            0
        }
        Command::Ls { json, quiet } => list(paths, json, quiet)?,
        Command::Start { names } => for_each(&names, |n| {
            let spec = Spec::load(paths, n)?;
            launch::boot(paths, &spec)?;
            launch::set_up(paths, &spec)
        })?,
        Command::Stop { names, all } => {
            let names = selection(paths, names, all, true)?;
            for_each(&names, |n| Spec::load(paths, n).and_then(|_| client::stop(paths, n)))?
        }
        Command::Rm { names, all, chats, force } => remove(paths, names, all, chats, force)?,
        Command::Exec { name, command, user, workdir, env, detach } => {
            let spec = Spec::load(paths, &name)?;
            launch::boot_only(paths, &spec)?;
            let cwd = workdir.or_else(|| spec.workdir().map(str::to_owned));
            let exec = Exec { argv: command, env, cwd, user, detach, ..Default::default() };
            if detach {
                ctl::guest(paths, &name, banka_proto::Request::Exec(exec))?;
                0
            } else {
                client::attach(paths, &name, exec)?
            }
        }
        Command::Shell { name, root } => {
            let spec = Spec::load(paths, &name)?;
            launch::boot_only(paths, &spec)?;
            let exec = Exec {
                cwd: spec.workdir().map(str::to_owned),
                user: root.then(|| "root".into()),
                ..Default::default()
            };
            client::attach(paths, &name, exec)?
        }
        Command::Cp { source, destination } => copy(paths, &source, &destination)?,
        Command::Files { target, hide, show, read_only } => files(paths, &target, hide, show, read_only)?,
        Command::Network { name, command } => network(paths, &name, command.unwrap_or(Network::Show))?,
        Command::Ports { name, publish, unpublish } => ports(paths, &name, publish, &unpublish)?,
        Command::Chats { command } => chats(paths, command.unwrap_or(Chats::Ls))?,
        Command::Login { provider } => login(paths, provider)?,
        Command::Logout { provider } => logout(paths, provider)?,
        Command::Secret { command } => secret(paths, command)?,
        Command::Template { command } => templates(paths, command)?,
        Command::Logs { name, kernel } => {
            Spec::load(paths, &name)?;
            let file = paths.sandbox(&name).join(if kernel { CONSOLE_LOG } else { SUPERVISOR_LOG });
            let text = fs::read(&file).with_context(|| format!("no log at {}", file.display()))?;
            let text = String::from_utf8_lossy(&text);
            text.lines().for_each(|l| ui::print(&format!("{}\n", printable(l))));
            0
        }
        Command::Agents => {
            let mut rows = Vec::new();
            for name in agents::names(paths) {
                let text = agents::load(paths, &name).map_or_else(|e| format!("{e:#}"), |a| a.description);
                rows.push(vec![name, text]);
            }
            ui::table(&rows);
            0
        }
        Command::Doctor => doctor::run(paths)?,
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "banka", &mut io::stdout());
            0
        }
        Command::Supervise { .. } | Command::Credentials { .. } => unreachable!("handled in main"),
    };
    Ok(code)
}

fn for_each(names: &[String], mut f: impl FnMut(&str) -> Result<()>) -> Result<i32> {
    let mut code = 0;
    for n in names {
        match f(n) {
            Ok(()) => ui::print(&format!("{n}\n")),
            Err(e) if names.len() == 1 => return Err(e),
            Err(e) => {
                eprintln!("error: {n}: {e:#}");
                code = 1;
            }
        }
    }
    Ok(code)
}

fn selection(paths: &Paths, names: Vec<String>, all: bool, running: bool) -> Result<Vec<String>> {
    if !all {
        return Ok(names);
    }
    let all = sandbox::list(paths)?.into_iter().map(|s| s.name);
    Ok(all.filter(|n| !running || sandbox::is_running(paths, n)).collect())
}

fn run_agent(paths: &Paths, mut create: Create, rm: bool, detach: bool, args: &[String]) -> Result<i32> {
    if !agents::exists(paths, &create.agent) && Path::new(&create.agent).is_dir() {
        bail!("name an agent first, for example: banka run claude {}", create.agent);
    }
    if rm {
        create.disposable = true;
        let name =
            create.name.get_or_insert_with(|| format!("{}-{}", slug(&create.agent), hex(&random::<4>())));
        let exists = paths.sandbox(name).join(sandbox::SPEC_FILE).exists();
        ensure!(!exists, "{name} exists already, and --rm would delete it");
    }
    let spec = launch::ensure_sandbox(paths, &create)?;
    let start = now_ns() / 1_000_000;
    let result = start_agent(paths, &spec, detach, args);
    let blocked = blocked(&events(paths, &spec.name), start);
    if !blocked.is_empty() && io::stderr().is_terminal() {
        let list = blocked.join(" ");
        let how = if rm { "--allow HOST".into() } else { format!("banka network {} allow HOST", spec.name) };
        eprintln!("The network policy has blocked: {list}\nTo allow one of them: {how}");
    }
    if rm {
        launch::remove(paths, &spec.name, true)?;
    }
    result
}

fn events(paths: &Paths, name: &str) -> Vec<PolicyEvent> {
    let text = fs::read_to_string(paths.sandbox(name).join(NETWORK_LOG)).unwrap_or_default();
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn blocked(events: &[PolicyEvent], since_ms: u64) -> Vec<String> {
    const TELEMETRY: &[&str] = &["datadoghq.com", "sentry.io", "play.googleapis.com"];
    let mut hosts: Vec<String> = Vec::new();
    for e in events.iter().filter(|e| !e.allow && e.time_ms >= since_ms && e.reason.ends_with(" preset")) {
        let host = printable(&e.host);
        if !TELEMETRY.iter().any(|t| host.ends_with(t)) && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts.truncate(8);
    hosts
}

fn start_agent(paths: &Paths, spec: &Spec, detach: bool, args: &[String]) -> Result<i32> {
    launch::boot(paths, spec)?;
    launch::set_up(paths, spec)?;
    let mut exec = launch::agent_exec(paths, spec, args)?;
    if detach {
        exec.detach = true;
        ctl::guest(paths, &spec.name, banka_proto::Request::Exec(exec))?;
        ui::print(&format!("{}\n", spec.name));
        return Ok(0);
    }
    client::attach(paths, &spec.name, exec)
}

fn status(paths: &Paths, name: &str) -> Option<Status> {
    if !sandbox::is_running(paths, name) {
        return None;
    }
    ctl::call(paths, name, &Ctl::Status).ok()?.status
}

fn list(paths: &Paths, as_json: bool, quiet: bool) -> Result<i32> {
    let specs = sandbox::list(paths)?;
    if quiet {
        specs.iter().for_each(|s| ui::print(&format!("{}\n", s.name)));
        return Ok(0);
    }
    let rows: Vec<(Spec, Option<Status>, u64)> = specs
        .into_iter()
        .map(|s| {
            let (status, disk) =
                (status(paths, &s.name), disk_usage(&paths.sandbox(&s.name).join(DATA_DISK)));
            (s, status, disk)
        })
        .collect();
    if as_json {
        let out: Vec<_> = rows
            .iter()
            .map(|(s, status, disk)| {
                json!({
                    "name": s.name, "agent": s.agent, "created": s.created, "disk_used": disk,
                    "running": status.is_some(), "status": status, "cpus": s.cpus, "memory": s.memory,
                    "shares": s.shares.iter().map(|s| json!({"path": s.path, "target": s.target, "read_only": s.read_only})).collect::<Vec<_>>(),
                })
            })
            .collect();
        ui::print(&format!("{}\n", serde_json::to_string_pretty(&out)?));
        return Ok(0);
    }
    if rows.is_empty() {
        eprintln!("No sandboxes yet. Create one with: banka run claude");
        return Ok(0);
    }
    let mut table = vec![["NAME", "AGENT", "STATE", "DISK", "PORTS", "PROJECT"].map(str::to_owned).to_vec()];
    for (s, status, disk) in rows {
        let state = match &status {
            Some(s) if s.sessions == 0 => "idle".into(),
            Some(s) => format!("running ({})", s.sessions),
            None => "stopped".into(),
        };
        let ports = status.map(|s| s.ports).unwrap_or_default();
        let ports: Vec<String> = ports.iter().map(|p| format!("{}->{}", p.host, p.guest)).collect();
        let project = s.project().map(|p| short(paths, p)).unwrap_or_default();
        table.push(vec![s.name, s.agent, state, format_size(disk), ports.join(","), project]);
    }
    ui::table(&table);
    Ok(0)
}

fn short(paths: &Paths, p: &Path) -> String {
    match p.strip_prefix(&paths.home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => p.display().to_string(),
    }
}

fn remove(paths: &Paths, names: Vec<String>, all: bool, chats: bool, force: bool) -> Result<i32> {
    let names = selection(paths, names, all, false)?;
    if names.is_empty() {
        return Ok(0);
    }
    for n in &names {
        ensure!(
            paths.sandbox(n).join(sandbox::SPEC_FILE).exists() && !n.starts_with('.') && !n.contains('/'),
            "no sandbox named {n}"
        );
    }
    let kept: Vec<&String> =
        names.iter().filter(|n| !chats && Spec::load(paths, n).is_ok_and(|s| s.chats.is_some())).collect();
    if !force {
        let what = match (chats, kept.is_empty()) {
            (true, _) => " in it, chats included",
            (false, true) => " in it",
            (false, false) => " in it except chats",
        };
        let question = format!("Delete {} and everything installed or stored{what}?", names.join(", "));
        ensure!(ui::confirm(&question), "nothing deleted; use --force to skip the question");
    }
    let code = for_each(&names, |n| launch::remove(paths, n, chats))?;
    if !kept.is_empty() {
        let names = kept.into_iter().map(String::as_str).collect::<Vec<_>>().join(" ");
        eprintln!(
            "Chats are kept for the next sandbox with the same name. To delete them: banka chats rm {names}"
        );
    }
    Ok(code)
}

fn chats(paths: &Paths, command: Chats) -> Result<i32> {
    let mut list = chats::list(paths)?;
    match command {
        Chats::Ls => {
            if list.is_empty() {
                eprintln!("No chats yet");
                return Ok(0);
            }
            let mut table =
                vec![["SANDBOX", "STATE", "LAST USED", "DISK", "PROJECT"].map(str::to_owned).to_vec()];
            for c in list {
                let state = if chats::in_use(paths, &c) { "in use" } else { "kept" };
                let days = now().saturating_sub(chats::last_used(paths, &c.id).unwrap_or_default()) / 86400;
                let used = match days {
                    0 => "today".into(),
                    1 => "yesterday".into(),
                    n => format!("{n} days ago"),
                };
                let size = format_size(disk_usage(&chats::disk(paths, &c.id)));
                let project = c.record.project.map(|p| short(paths, &p)).unwrap_or_default();
                table.push(vec![c.record.name, state.into(), used, size, project]);
            }
            ui::table(&table);
            Ok(0)
        }
        Chats::Rm { names, all, force } => {
            if all {
                list.retain(|c| !chats::in_use(paths, c));
            } else {
                for n in &names {
                    ensure!(list.iter().any(|c| c.record.name == *n), "there are no chats of {n}");
                }
                list.retain(|c| names.contains(&c.record.name));
            }
            if list.is_empty() {
                return Ok(0);
            }
            if !force {
                let of = |c: &chats::Chats| match &c.record.project {
                    Some(p) => format!("{} ({})", c.record.name, short(paths, p)),
                    None => c.record.name.clone(),
                };
                let question =
                    format!("Delete all chats of {}?", list.iter().map(of).collect::<Vec<_>>().join(", "));
                ensure!(ui::confirm(&question), "nothing deleted; use --force to skip the question");
            }
            list.iter().try_for_each(|c| chats::remove(paths, c))?;
            Ok(0)
        }
    }
}

fn copy(paths: &Paths, source: &str, destination: &str) -> Result<i32> {
    match (cli::target(source), cli::target(destination)) {
        (Some((name, from)), None) => {
            let spec = Spec::load(paths, name)?;
            launch::boot_only(paths, &spec)?;
            copy::from_guest(paths, name, spec.workdir(), &from, Path::new(destination))?;
        }
        (None, Some((name, to))) => {
            let spec = Spec::load(paths, name)?;
            launch::boot_only(paths, &spec)?;
            copy::to_guest(paths, name, spec.workdir(), Path::new(source), &to)?;
        }
        _ => bail!("exactly one side must be in a sandbox, written as NAME:PATH"),
    }
    Ok(0)
}

fn files(
    paths: &Paths,
    target: &str,
    hide: Vec<String>,
    show: Vec<String>,
    read_only: Vec<String>,
) -> Result<i32> {
    let changes = !(hide.is_empty() && show.is_empty() && read_only.is_empty());
    let is_sandbox =
        sandbox::check_name(target).is_ok() && paths.sandbox(target).join(sandbox::SPEC_FILE).exists();
    let options = Options { hide, show, read_only, ..Default::default() };
    let shares: Vec<Share> = if is_sandbox {
        let _lock = sandbox::change_lock(paths, target)?;
        let old = Spec::load(paths, target)?;
        let mut new = old.clone();
        launch::apply(&options, &mut new)?;
        launch::update(paths, &old, &new)?;
        new.shares
    } else {
        ensure!(Path::new(target).is_dir(), "{target} is neither a sandbox nor a directory");
        ensure!(
            !changes,
            "only the view of an existing sandbox can be changed; put patterns for a project into .bankaignore"
        );
        let config = crate::config::Config::load(paths)?;
        let rules = ShareRules {
            defaults: !config.no_default_hide,
            hide: config.hide,
            read_only: config.read_only,
            only: vec![],
            never: vec![],
            project_files: true,
            protect_git: !config.unprotected_git,
        };
        let arg = ShareArg { path: target.into(), target: Some("/preview".into()), read_only: true };
        vec![Share {
            read_only: false,
            ..arg.resolve(ShareRules { only: vec!["*".into()], ..rules.clone() }, paths)?
        }]
        .into_iter()
        .map(|s| Share { rules: ShareRules { only: vec![], ..s.rules }, ..s })
        .collect()
    };
    for s in shares.iter().filter(|s| s.path.is_dir()) {
        let o = shares::overview(s, 200_000)?;
        let more = if o.truncated { "more than " } else { "" };
        let note = if s.read_only { ", all read-only" } else { "" };
        ui::print(&format!("{}: {more}{} files visible{note}\n", short(paths, &s.path), o.visible));
        for (label, list) in [("hidden", &o.hidden), ("read-only", &o.read_only)] {
            for p in list {
                let slash = if s.path.join(p).is_dir() { "/" } else { "" };
                ui::print(&format!("  {label:<9}  {}{slash}\n", printable(&p.to_string_lossy())));
            }
        }
    }
    Ok(0)
}

fn change(paths: &Paths, name: &str, f: impl FnOnce(&mut Spec)) -> Result<Spec> {
    let _lock = sandbox::change_lock(paths, name)?;
    let old = Spec::load(paths, name)?;
    let mut new = old.clone();
    f(&mut new);
    launch::update(paths, &old, &new)?;
    Ok(new)
}

fn network(paths: &Paths, name: &str, command: Network) -> Result<i32> {
    let spec = match command {
        Network::Log { denied, json } => return network_log(paths, name, denied, json),
        Network::Show => Spec::load(paths, name)?,
        Network::Preset { preset } => {
            let stored = secrets::Secrets::load(paths)?;
            change(paths, name, |s| {
                s.network.preset = preset;
                let names = s.secrets.clone();
                launch::allow_secrets(s, &names, &stored);
            })?
        }
        Network::Allow { destinations } => change(paths, name, |s| {
            s.network.deny.retain(|r| !destinations.contains(r));
            s.network.allow.retain(|r| !destinations.contains(r));
            s.network.allow.extend(destinations);
        })?,
        Network::Deny { destinations } => change(paths, name, |s| {
            s.network.allow.retain(|r| !destinations.contains(r));
            s.network.deny.retain(|r| !destinations.contains(r));
            s.network.deny.extend(destinations);
        })?,
        Network::Remove { destinations } => change(paths, name, |s| {
            s.network.allow.retain(|r| !destinations.contains(r));
            s.network.deny.retain(|r| !destinations.contains(r));
        })?,
    };
    ui::print(&format!("preset  {}\n", spec.network.preset));
    for (label, list) in [("deny", &spec.network.deny), ("allow", &spec.network.allow)] {
        list.iter().for_each(|r| ui::print(&format!("{label:<6}  {r}\n")));
    }
    Ok(0)
}

fn network_log(paths: &Paths, name: &str, denied: bool, as_json: bool) -> Result<i32> {
    Spec::load(paths, name)?;
    let mut rows = Vec::new();
    for e in events(paths, name) {
        if denied && e.allow {
            continue;
        }
        if as_json {
            ui::print(&format!("{}\n", serde_json::to_string(&e)?));
            continue;
        }
        let time = crate::creds::store::rfc3339(e.time_ms / 1000).replace('T', " ");
        let what =
            if e.port == 0 { printable(&e.host) } else { format!("{}:{}", printable(&e.host), e.port) };
        let verdict = if e.allow { "allowed" } else { "denied" };
        let protocol = format!("{:?}", e.protocol).to_lowercase();
        rows.push(vec![time, verdict.into(), protocol, what, format!("x{}", e.count), printable(&e.reason)]);
    }
    ui::table(&rows);
    Ok(0)
}

fn ports(paths: &Paths, name: &str, publish: Vec<sandbox::Port>, unpublish: &[u16]) -> Result<i32> {
    let spec = change(paths, name, |s| {
        s.ports.retain(|p| !unpublish.contains(&p.guest));
        for p in publish {
            if p.host == 0 || !s.ports.contains(&p) {
                s.ports.push(p);
            }
        }
    })?;
    match status(paths, name) {
        Some(s) => s.ports.iter().for_each(|p| ui::print(&format!("{p}\n"))),
        None if spec.ports.is_empty() => {}
        None => spec.ports.iter().for_each(|p| ui::print(&format!("{p}  (when {name} runs)\n"))),
    }
    Ok(0)
}

fn login(paths: &Paths, provider: Provider) -> Result<i32> {
    ensure!(io::stdin().is_terminal() && io::stdout().is_terminal(), "logging in needs a terminal");
    let agent = agents::load(paths, &provider.to_string())?;
    ensure!(!agent.login.is_empty(), "{} has no login command", agent.name);
    let name = format!("login-{}", hex(&random::<4>()));
    let create = Create {
        agent: agent.name.clone(),
        paths: vec![ShareArg { path: paths.empty.clone(), target: Some("/work".into()), read_only: true }],
        name: Some(name.clone()),
        options: Options::default(),
        safe: false,
        disposable: true,
    };
    let mut spec = launch::ensure_sandbox(paths, &create)?;
    let result = (|| {
        spec.fresh_login = true;
        spec.private.clear();
        spec.save(paths)?;
        launch::boot(paths, &spec)?;
        let exec = Exec { argv: agent.login.clone(), cwd: Some("/work".into()), ..Default::default() };
        client::attach(paths, &name, exec)?;
        Ok::<_, anyhow::Error>(status(paths, &name).is_some_and(|s| s.logged_in))
    })();
    launch::remove(paths, &name, true)?;
    ensure!(result?, "the login was not completed");
    let (_, login) = Store::find(provider, paths).context("the login was not saved")?;
    ui::print(&format!("Logged in: {}. All sandboxes use it from their next start.\n", login.describe()));
    Ok(0)
}

fn logout(paths: &Paths, provider: Provider) -> Result<i32> {
    let own = Store::own(provider, paths);
    if own.path.exists() {
        own.remove(paths)?;
        ui::print("Removed the login.\n");
    }
    if let Some((s, _)) = Store::find(provider, paths) {
        ui::print(&format!(
            "Sandboxes use the login of {provider} on this machine ({}). Use --no-credentials to prevent that.\n",
            s.path.display()
        ));
    }
    Ok(0)
}

fn read_secret(name: &str) -> Result<String> {
    let mut value = String::new();
    if io::stdin().is_terminal() {
        eprint!("Value of {name} (not shown): ");
        io::stderr().flush()?;
        value = client::read_hidden_line()?;
        eprintln!();
    } else {
        io::stdin().take(64 << 10).read_to_string(&mut value)?;
    }
    let value = value.trim().to_owned();
    ensure!(!value.is_empty(), "the value is empty");
    ensure!(
        value.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
        "the value contains characters that cannot be sent in a header"
    );
    Ok(value)
}

fn secret(paths: &Paths, command: cli::Secret) -> Result<i32> {
    let mut all = secrets::Secrets::load(paths)?;
    match command {
        cli::Secret::Set { name, env, host, header } => {
            let known = secrets::known(&name);
            let env = env.or(known.map(|k| k.env.to_owned())).with_context(|| {
                let names: Vec<&str> = secrets::KNOWN.iter().map(|k| k.name).collect();
                format!("{name} is not a known service ({}); add --env and --host", names.join(", "))
            })?;
            let hosts = match known {
                Some(k) if host.is_empty() => k.hosts.iter().map(|h| h.to_string()).collect(),
                _ => host.iter().map(ToString::to_string).collect::<Vec<_>>(),
            };
            ensure!(!hosts.is_empty(), "say which hosts may receive the secret with --host");
            let value = read_secret(&name)?;
            // Keep the placeholder: running sandboxes have it.
            let placeholder = all.0.get(&name).map(|s| s.info.placeholder.clone());
            let placeholder =
                placeholder.unwrap_or_else(|| secrets::placeholder(known.map_or("", |k| k.prefix)));
            let headers = header.iter().map(ToString::to_string).collect();
            let info = secrets::Info { env, hosts, placeholder, headers };
            all.0.insert(name, secrets::Secret { info, value });
            all.save(paths)?;
        }
        cli::Secret::Ls => {
            let rows: Vec<_> = all
                .0
                .iter()
                .map(|(name, s)| vec![name.clone(), s.info.env.clone(), s.info.hosts.join(", ")])
                .collect();
            ui::table(&rows);
        }
        cli::Secret::Rm { names } => {
            for n in names {
                ensure!(all.0.remove(&n).is_some(), "there is no secret named {n}");
            }
            all.save(paths)?;
        }
    }
    Ok(0)
}

fn templates(paths: &Paths, command: cli::Template) -> Result<i32> {
    match command {
        cli::Template::Ls => {
            let mut rows = Vec::new();
            for (_, r) in template::records(paths)? {
                let size = format_size(disk_usage(&template::layer_path(paths, &r.layer)));
                let days = now().saturating_sub(r.created) / 86400;
                rows.push(vec![r.title, size, format!("{days} days old")]);
            }
            ui::table(&rows);
        }
        cli::Template::Update { agent, all, docker, image } => {
            let config = crate::config::Config::load(paths)?;
            let agent = agents::load(paths, &agent)?;
            let image = image.unwrap_or_else(|| config.image());
            let update = if all { Update::Everything } else { Update::Agent };
            template::prepare(paths, &image, &agent, docker || config.docker, update)?;
            template::prune(paths, false)?;
            ui::print("New sandboxes will use it. Existing ones keep what they have.\n");
        }
        cli::Template::Prune { all } => {
            let freed = template::prune(paths, all)?;
            ui::print(&format!("Freed {}\n", format_size(freed)));
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_hosts() {
        let event = |time_ms, allow, host: &str, reason: &str| -> PolicyEvent {
            let e = json!({"time_ms": time_ms, "allow": allow, "protocol": "tcp", "host": host, "port": 443,
                "reason": reason, "count": 1});
            serde_json::from_value(e).unwrap()
        };
        let events = [
            event(1, false, "earlier.com", "balanced preset"),
            event(5, false, "api.shop.com", "balanced preset"),
            event(6, true, "github.com", "balanced preset"),
            event(6, false, "api.shop.com", "balanced preset"),
            event(7, false, "forbidden.com", "rule forbidden.com"),
            event(7, false, "10.0.0.1", "10.0.0.1 is a blocked address (private); allow it explicitly"),
            event(8, false, "http-intake.logs.us5.datadoghq.com", "balanced preset"),
            event(9, false, "x\u{1b}[31m.com", "locked preset"),
        ];
        assert_eq!(blocked(&events, 5), ["api.shop.com", "x[31m.com"]);
    }
}
