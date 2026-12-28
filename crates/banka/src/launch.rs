use std::path::Path;

use anyhow::{Result, bail, ensure};
use banka_net::Rule;
use banka_net::policy::{Policy, Preset};
use banka_proto::Exec;

use crate::agents::{self, Agent};
use crate::chats;
use crate::cli::{Create, Options};
use crate::client;
use crate::config::{self, Config, MIN_MEMORY, Project, host_cpus};
use crate::creds::secrets::Secrets;
use crate::creds::store::Store;
use crate::ctl::{self, Ctl};
use crate::paths::Paths;
use crate::sandbox::{self, SPEC_FILE, Share, ShareRules, Spec};
use crate::shares::{self, ShareArg};
use crate::sys;
use crate::template::{self, Template, Update};
use crate::ui;
use crate::util::{self, format_size, hex, now, random, sha256, slug, write_private};

const SETUP_DONE: &str = "setup.done";
const STALE_DAYS: u64 = 14;

fn default_name(paths: &Paths, project: &Path, agent: &str) -> String {
    let dir = project.file_name().map(|n| slug(&n.to_string_lossy())).unwrap_or_default();
    let dir = if dir.is_empty() { "box" } else { &dir };
    let name = format!("{dir}-{}", slug(agent));
    let long = format!("{name}-{}", &sha256(&[project.as_os_str().as_encoded_bytes()])[..6]);
    let exists = |n: &str| paths.sandbox(n).join(SPEC_FILE).exists();
    let other = |n: &str| Spec::load(paths, n).is_ok_and(|s| s.project() != Some(project));
    let has_chats = |n: &str| chats::disk(paths, &chats::id(n, agent, Some(project))).exists();
    if exists(&long) || exists(&name) && other(&name) || has_chats(&long) { long } else { name }
}

fn dedup(list: &mut Vec<String>, new: impl IntoIterator<Item = String>) {
    for n in new {
        if !list.contains(&n) {
            list.push(n);
        }
    }
}

fn negate(p: &str) -> String {
    p.strip_prefix('!').map_or_else(|| format!("!{p}"), str::to_owned)
}

pub fn apply(o: &Options, spec: &mut Spec) -> Result<()> {
    for (i, s) in spec.shares.iter_mut().enumerate() {
        let r = &mut s.rules;
        if !r.project_files {
            if o.unprotected_git {
                r.read_only.clear();
            }
            continue;
        }
        // The last pattern that matches wins, so repeated ones have to move to the end.
        let new: Vec<String> = o.hide.iter().cloned().chain(o.show.iter().map(|p| negate(p))).collect();
        r.hide.retain(|p| !new.contains(p));
        r.hide.extend(new);
        dedup(&mut r.read_only, o.read_only.iter().cloned());
        if i == 0 {
            dedup(&mut r.only, o.only.iter().cloned());
        }
        r.defaults &= !o.no_default_hide;
        r.protect_git &= !o.unprotected_git;
    }
    dedup(&mut spec.private, o.private.iter().cloned());
    for p in &spec.private {
        let relative = Path::new(p.trim_matches('/'));
        let plain = relative.components().all(|c| matches!(c, std::path::Component::Normal(_)));
        ensure!(
            plain && relative.components().count() > 0,
            "--private takes a directory below the project, not {p:?}"
        );
    }
    if let Some(p) = o.network {
        spec.network.preset = p;
    }
    let net = &mut spec.network;
    net.deny.retain(|r| !o.allow.contains(r));
    net.allow.retain(|r| !o.deny.contains(r));
    for (list, new) in [(&mut net.allow, &o.allow), (&mut net.deny, &o.deny)] {
        for r in new {
            if !list.contains(r) {
                list.push(r.clone());
            }
        }
    }
    for p in &o.publish {
        if !spec.ports.contains(p) {
            spec.ports.push(*p);
        }
    }
    if let Some(n) = o.cpus {
        spec.cpus = n;
    }
    if let Some(n) = o.memory {
        ensure!(n >= MIN_MEMORY, "a sandbox needs at least 256M of memory");
        spec.memory = n >> 21 << 21;
    }
    spec.env.extend(o.env.iter().cloned());
    dedup(&mut spec.secrets, o.secret.iter().cloned());
    for p in &o.credentials {
        if !spec.credentials.contains(p) {
            spec.credentials.push(*p);
        }
    }
    if o.no_credentials {
        spec.credentials.clear();
        spec.secrets.clear();
    }
    if let Some(s) = o.idle_timeout {
        spec.idle_timeout = s;
    }
    Ok(())
}

fn fixed_at_boot(s: &Spec) -> Spec {
    let mut s = s.clone();
    s.network = Default::default();
    s.ports.clear();
    s.shares.iter_mut().for_each(|s| s.rules = ShareRules::default());
    s
}

fn default_secrets(agent: &Agent, config: &Config, paths: &Paths) -> Result<Vec<String>> {
    let stored = Secrets::load(paths)?;
    let mut out: Vec<String> = config.secrets.clone();
    let logged_in = agent.credentials.iter().any(|p| Store::find(*p, paths).is_some());
    // An API key would make the agent ignore the subscription.
    if !logged_in {
        dedup(&mut out, agent.secrets.iter().filter(|s| stored.0.contains_key(*s)).cloned());
    }
    Ok(out)
}

fn disk_size(wanted: u64) -> u64 {
    wanted.max(1 << 30) >> 20 << 20
}

struct Sources {
    config: Config,
    agent: Agent,
    wishes: Project,
}

impl Sources {
    fn load(paths: &Paths, agent: &str, project: &Path) -> Result<Self> {
        let wishes = if project.is_dir() { Project::load(project)? } else { Project::default() };
        Ok(Self { config: Config::load(paths)?, agent: agents::load(paths, agent)?, wishes })
    }

    fn image(&self, o: &Options) -> String {
        o.image.clone().or(self.wishes.image.clone()).unwrap_or_else(|| self.config.image())
    }

    fn docker(&self, o: &Options) -> bool {
        o.docker || self.wishes.docker.unwrap_or(self.config.docker)
    }
}

fn new_spec(paths: &Paths, name: String, c: &Create, project: Share, more: Vec<Share>) -> Result<Spec> {
    let from = Sources::load(paths, &c.agent, &project.path)?;
    let (o, agent) = (&c.options, &from.agent);
    let t = template::prepare(paths, &from.image(o), agent, from.docker(o), Update::Nothing)?;
    let days = now().saturating_sub(t.created) / 86400;
    if days >= STALE_DAYS && agent.setup.is_some() {
        ui::warn(format!(
            "{} was installed {days} days ago; get the latest version with: banka template update {}",
            agent.description, agent.name
        ));
    }
    let mut shares = vec![project];
    shares.extend(more);
    compose(paths, name, c, &from, shares, t)
}

fn compose(
    paths: &Paths,
    name: String,
    c: &Create,
    from: &Sources,
    mut shares: Vec<Share>,
    t: Template,
) -> Result<Spec> {
    let Sources { config, agent, wishes } = from;
    let o = &c.options;
    let mut network = config.policy();
    wishes.tighten(&mut network);
    let mut env = config.env.clone();
    env.extend(wishes.env.clone());
    let git = shares::git_dir_share(&shares[0], shares[0].rules.protect_git);
    shares.extend(git.filter(|g| !shares.iter().any(|s| g.path.starts_with(&s.path))));
    shares::check_overlap(&shares)?;
    let mut private = config.private.clone();
    dedup(&mut private, wishes.private.clone());
    let keep = !agent.chats.is_empty() && !c.disposable && config.keep_chats.unwrap_or(true);
    let chats = keep.then(|| chats::id(&name, &agent.name, Some(&shares[0].path)));
    let mut spec = Spec {
        name,
        created: now(),
        agent: agent.name.clone(),
        placeholder: format!("banka{}", hex(&random::<16>())),
        image: t.image,
        layers: t.layers,
        disk: disk_size(o.disk.unwrap_or(config.disk())),
        // A project may ask for more than the default, but not for the whole machine.
        cpus: wishes.cpus.map_or(config.cpus(), |n| n.clamp(1, host_cpus())),
        memory: wishes.memory.map_or(config.memory(), |m| {
            m.clamp(MIN_MEMORY, (sys::host_memory() / 2).max(1 << 30)) >> 21 << 21
        }),
        shares,
        private,
        env,
        network,
        ports: vec![],
        credentials: agent.credentials.clone(),
        secrets: default_secrets(agent, config, paths)?,
        chats,
        safe: c.safe,
        docker: from.docker(o),
        idle_timeout: config.idle_timeout(),
        fresh_login: false,
        build: false,
    };
    apply(o, &mut spec)?;
    let stored = Secrets::load(paths)?;
    if let Some(s) = spec.secrets.iter().find(|s| !stored.0.contains_key(*s)) {
        bail!("there is no secret named {s}; create it with: banka secret set {s}");
    }
    let secrets = spec.secrets.clone();
    allow_secrets(&mut spec, &secrets, &stored);
    let refused = wishes.refused(&spec.network);
    if !refused.is_empty() {
        let list = refused.join(" ");
        ui::warn(format!(
            "the project asks for access to {list}, which your network settings do not allow. If you \
             agree: banka network {} allow {list}",
            spec.name
        ));
    }
    Ok(spec)
}

pub fn allow_secrets(spec: &mut Spec, names: &[String], stored: &Secrets) {
    if spec.network.preset != Preset::Balanced {
        return;
    }
    for host in names.iter().filter_map(|n| stored.0.get(n)).flat_map(|s| &s.info.hosts) {
        let Ok(rule) = format!("{host}:443").parse::<Rule>() else { continue };
        if !Policy::new(spec.network.clone()).check_name(host, 443).allow
            && !spec.network.allow.contains(&rule)
        {
            spec.network.allow.push(rule);
        }
    }
}

fn resolve_shares(paths: &Paths, c: &Create) -> Result<(Share, Vec<Share>)> {
    let config = Config::load(paths)?;
    let rules = ShareRules {
        defaults: !config.no_default_hide,
        hide: config.hide.clone(),
        read_only: config.read_only.clone(),
        only: c.options.only.clone(),
        never: vec![],
        project_files: true,
        protect_git: !config.unprotected_git,
    };
    let here = ShareArg { path: ".".into(), target: None, read_only: false };
    let (first, rest) = c.paths.split_first().map_or((&here, &[][..]), |(f, r)| (f, r));
    let project = first.resolve(rules.clone(), paths)?;
    let others = ShareRules { only: vec![], ..rules };
    let rest = rest.iter().map(|a| a.resolve(others.clone(), paths)).collect::<Result<_>>()?;
    Ok((project, rest))
}

fn report(spec: &Spec) {
    if let Some(project) = spec.shares.first().filter(|s| s.path.is_dir()) {
        if project.path.join(".git").is_file() && !spec.shares.iter().any(|s| !s.rules.project_files) {
            ui::warn("the project's git repository is somewhere else, so git will not work in the sandbox");
        }
        let tracked = shares::hidden_but_tracked(project);
        if !tracked.is_empty() {
            let mut names: Vec<String> = tracked.iter().take(5).map(|p| p.display().to_string()).collect();
            if tracked.len() > 5 {
                names.push(format!("{} more", tracked.len() - 5));
            }
            ui::warn(format!(
                "git tracks files that are hidden from the sandbox: {}. There they look deleted; \
                 make sure the agent does not commit that, or use --show. What was committed of them \
                 can still be read from .git",
                names.join(", ")
            ));
        }
    }
}

pub fn ensure_sandbox(paths: &Paths, c: &Create) -> Result<Spec> {
    banka_vmm::check_hypervisor()?;
    template::clean_up(paths);
    if let Some(n) = &c.name {
        sandbox::check_name(n)?;
        if c.paths.is_empty() && paths.sandbox(n).join(SPEC_FILE).exists() {
            let _lock = sandbox::change_lock(paths, n)?;
            return change_existing(paths, n, c, vec![]);
        }
    }
    let (project, more) = resolve_shares(paths, c)?;
    let name = match &c.name {
        Some(n) => n.clone(),
        None => default_name(paths, &project.path, &c.agent),
    };
    let _lock = sandbox::change_lock(paths, &name)?;
    if !paths.sandbox(&name).join(SPEC_FILE).exists() {
        let _hold = template::hold(paths)?;
        let spec = new_spec(paths, name, c, project, more)?;
        for s in &spec.shares {
            shares::rules(s)?;
        }
        template::create(paths, &spec)?;
        if chats::prepare(paths, &spec).inspect_err(|_| drop(sandbox::remove(paths, &spec.name)))? {
            eprintln!("The chats of an earlier {} are back", spec.name);
        }
        report(&spec);
        return Ok(spec);
    }

    let old = Spec::load(paths, &name)?;
    ensure!(
        old.project() == Some(&project.path),
        "{name} exists and is for {}; choose another name with --name",
        old.project().unwrap_or(Path::new("?")).display()
    );
    change_existing(paths, &name, c, more)
}

fn change_existing(paths: &Paths, name: &str, c: &Create, more: Vec<Share>) -> Result<Spec> {
    let old = Spec::load(paths, name)?;
    let o = &c.options;
    ensure!(old.agent == c.agent, "{name} exists and is for {}; choose another name with --name", old.agent);
    let fixed = [
        ("--image", o.image.as_ref().is_some_and(|i| *i != old.image.reference)),
        ("--docker", o.docker && !old.docker),
        ("--disk", o.disk.is_some_and(|d| disk_size(d) != old.disk)),
        (
            "another shared directory",
            more.iter().any(|m| !old.shares.iter().any(|s| (&s.path, &s.target) == (&m.path, &m.target))),
        ),
    ];
    if let Some((what, _)) = fixed.iter().find(|(_, changed)| *changed) {
        bail!(
            "{name} exists, and {what} works only for new sandboxes; remove it first with: banka rm {name}"
        );
    }
    let mut new = old.clone();
    apply(o, &mut new)?;
    allow_secrets(&mut new, &o.secret, &Secrets::load(paths)?);
    new.safe = c.safe;
    update(paths, &old, &new)?;
    Ok(new)
}

pub fn update(paths: &Paths, old: &Spec, new: &Spec) -> Result<()> {
    if old == new {
        return Ok(());
    }
    for s in &new.shares {
        shares::rules(s)?;
    }
    let running = sandbox::is_running(paths, &new.name);
    let mut comparable = fixed_at_boot(new);
    comparable.safe = old.safe;
    comparable.idle_timeout = old.idle_timeout;
    if running && comparable != fixed_at_boot(old) {
        bail!(
            "{0} is running, and these settings need a restart; stop it first with: banka stop {0}",
            new.name
        );
    }
    new.save(paths)?;
    if running {
        ctl::call(paths, &new.name, &Ctl::Reload).inspect_err(|_| drop(old.save(paths)))?;
    }
    Ok(())
}

pub fn boot(paths: &Paths, spec: &Spec) -> Result<()> {
    let _lock = sandbox::change_lock(paths, &spec.name)?;
    if let Some(free) = sys::free_space(&paths.sandboxes).filter(|f| *f < 1 << 30) {
        ui::warn(format!("only {} left on the disk that holds the sandboxes", format_size(free)));
    }
    client::start(paths, &spec.name)
}

fn pending_setup(paths: &Paths, spec: &Spec) -> Result<Option<String>> {
    if paths.sandbox(&spec.name).join(SETUP_DONE).exists() {
        return Ok(None);
    }
    match spec.shares.first().filter(|s| s.rules.project_files && s.path.is_dir()) {
        Some(s) => Ok(Project::load(&s.path)?.setup),
        None => Ok(None),
    }
}

pub fn set_up(paths: &Paths, spec: &Spec) -> Result<()> {
    if pending_setup(paths, spec)?.is_none() {
        return Ok(());
    }
    let dir = paths.sandbox(&spec.name);
    let _lock = util::lock(&dir.join("setup.lock"), true, "running the project's setup script")?;
    let Some(script) = pending_setup(paths, spec)? else { return Ok(()) };
    eprintln!("Running the project's setup script in the sandbox");
    let argv = ["bash", "-eo", "pipefail", "-c", &script].map(str::to_owned).to_vec();
    let exec = Exec { argv, cwd: spec.workdir().map(str::to_owned), ..Default::default() };
    let code = client::attach(paths, &spec.name, exec)?;
    ensure!(
        code == 0,
        "the setup script in {} failed ({code}); look around with: banka shell {}",
        config::PROJECT_FILE,
        spec.name
    );
    write_private(&dir.join(SETUP_DONE), b"")
}

pub fn boot_only(paths: &Paths, spec: &Spec) -> Result<()> {
    boot(paths, spec)?;
    if pending_setup(paths, spec).is_ok_and(|s| s.is_some()) {
        ui::warn(format!("the project's setup script has not run yet; banka start {} does that", spec.name));
    }
    Ok(())
}

pub fn agent_exec(paths: &Paths, spec: &Spec, args: &[String]) -> Result<Exec> {
    let agent = agents::load(paths, &spec.agent)?;
    let unattended = agent.unattended_env.iter().filter(|(k, _)| !spec.safe && !spec.env.contains_key(*k));
    Ok(Exec {
        env: unattended.map(|(k, v)| (k.clone(), v.clone())).collect(),
        argv: agent.argv(spec.safe, args),
        cwd: spec.workdir().map(str::to_owned),
        ..Default::default()
    })
}

pub fn remove(paths: &Paths, name: &str, with_chats: bool) -> Result<()> {
    let lock = sandbox::change_lock(paths, name)?;
    client::stop(paths, name)?;
    let chats = Spec::load(paths, name).ok().and_then(|s| s.chats).filter(|_| with_chats);
    sandbox::remove(paths, name)?;
    if let Some(id) = chats {
        chats::delete(paths, &id)?;
    }
    drop(lock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use banka_fs::Access;
    use clap::Parser;

    use super::*;
    use crate::cli::{Cli, Command};
    use crate::creds::Provider;
    use crate::creds::secrets::{Info, Secret};
    use crate::sandbox::Image;

    struct Home {
        dir: PathBuf,
        paths: Paths,
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    impl Home {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("banka-launch-{}", hex(&random::<8>())));
            for d in ["home/shop", "home/lib", "other/shop", "data/config", "data/credentials", "data/chats"]
            {
                fs::create_dir_all(dir.join(d)).unwrap();
            }
            let dir = banka_os::canonicalize(&dir).unwrap();
            let paths = Paths::in_dirs(&dir.join("home"), &dir.join("data"));
            Self { dir, paths }
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn create(&self, agent: &str, args: &[&str]) -> Result<Spec> {
            let project = self.dir.join("home/shop");
            let c = parse(&[&["create", agent, project.to_str().unwrap()], args].concat());
            let (project, more) = resolve_shares(&self.paths, &c)?;
            let name = default_name(&self.paths, &project.path, agent);
            let from = Sources::load(&self.paths, agent, &project.path)?;
            let image = Image {
                reference: from.image(&c.options),
                digest: String::new(),
                rootfs: PathBuf::new(),
                env: vec![],
            };
            let t = Template { image, layers: vec!["layer".into()], created: now() };
            compose(&self.paths, name, &c, &from, [vec![project], more].concat(), t)
        }

        fn save(&self, spec: &Spec) {
            fs::create_dir_all(self.paths.sandbox(&spec.name)).unwrap();
            spec.save(&self.paths).unwrap();
        }

        fn change(&self, name: &str, args: &[&str]) -> Result<Spec> {
            change_existing(&self.paths, name, &parse(&[&["create", "claude"], args].concat()), vec![])
        }

        fn store_secret(&self, name: &str) {
            self.store_secret_for(name, &[]);
        }

        fn store_secret_for(&self, name: &str, hosts: &[&str]) {
            let mut all = Secrets::load(&self.paths).unwrap();
            let hosts = hosts.iter().map(|h| h.to_string()).collect();
            let info = Info { env: "X".into(), hosts, placeholder: "p".into(), headers: vec![] };
            all.0.insert(name.into(), Secret { info, value: "v".into() });
            all.save(&self.paths).unwrap();
        }
    }

    fn parse(args: &[&str]) -> Create {
        match Cli::try_parse_from([&["banka"], args].concat()).unwrap().command {
            Command::Create(c) => c,
            _ => panic!(),
        }
    }

    fn access(spec: &Spec, share: usize, path: &str) -> Access {
        shares::rules(&spec.shares[share]).unwrap().access(Path::new(path), false)
    }

    fn text<T: ToString>(list: &[T]) -> Vec<String> {
        list.iter().map(T::to_string).collect()
    }

    #[test]
    fn a_plain_sandbox_is_careful() {
        let h = Home::new();
        let s = h.create("claude", &[]).unwrap();
        assert_eq!((s.name.as_str(), s.agent.as_str()), ("shop-claude", "claude"));
        assert_eq!(s.project(), Some(h.dir.join("home/shop").as_path()));
        assert_eq!(access(&s, 0, ".env"), Access::Hidden);
        assert_eq!(access(&s, 0, ".git/config"), Access::ReadOnly);
        assert_eq!(access(&s, 0, "main.rs"), Access::Full);
        assert_eq!(s.credentials, [Provider::Claude]);
        assert!(s.secrets.is_empty() && s.ports.is_empty() && s.network.allow.is_empty());
        assert_eq!(s.network.preset.to_string(), "balanced");
        assert!(!s.safe && !s.docker && !s.shares[0].read_only && s.chats.is_some());
        assert_eq!(s.idle_timeout, 600);
        assert!((1..=16).contains(&s.cpus) && s.memory >= 1 << 30);
        assert_ne!(s.placeholder, h.create("claude", &[]).unwrap().placeholder);
    }

    #[test]
    fn options_for_files() {
        let h = Home::new();
        let lib = format!("{}:/lib2:ro", h.dir.join("home/lib").display());
        let s = h
            .create(
                "claude",
                &[
                    &lib,
                    "--hide",
                    "*.sqlite",
                    "--show",
                    ".env.test",
                    "--read-only",
                    "migrations/",
                    "--private",
                    "node_modules",
                ],
            )
            .unwrap();
        for i in [0, 1] {
            assert_eq!(access(&s, i, "x.sqlite"), Access::Hidden);
            assert_eq!(access(&s, i, ".env"), Access::Hidden);
            assert_eq!(access(&s, i, ".env.test"), Access::Full);
        }
        let r = shares::rules(&s.shares[0]).unwrap();
        assert_eq!(r.access(Path::new("migrations"), true), Access::ReadOnly);
        assert_eq!((s.shares[1].read_only, s.shares[1].target.as_str()), (true, "/lib2"));
        assert_eq!(s.private, ["node_modules"]);

        let s = h.create("claude", &[&lib, "--only", "src"]).unwrap();
        let visible = |i: usize| shares::rules(&s.shares[i]).unwrap().access(Path::new("docs"), true);
        assert_eq!((visible(0), visible(1)), (Access::Hidden, Access::Full));

        let s = h.create("claude", &["--no-default-hide", "--unprotected-git"]).unwrap();
        assert_eq!(access(&s, 0, ".env"), Access::Full);
        assert_eq!(access(&s, 0, ".git/config"), Access::Full);

        for bad in ["../x", "/", "a/../b", "."] {
            assert!(h.create("claude", &["--private", bad]).is_err(), "{bad}");
        }
        let below = h.dir.join("home/shop/sub");
        fs::create_dir(&below).unwrap();
        assert!(h.create("claude", &[below.to_str().unwrap()]).is_err());
    }

    #[test]
    fn the_last_word_about_a_file_counts() {
        let h = Home::new();
        let mut s = h.create("claude", &["--hide", "a", "--show", "b"]).unwrap();
        apply(&parse(&["create", "claude", "--show", "a"]).options, &mut s).unwrap();
        assert_eq!(access(&s, 0, "a"), Access::Full);
        apply(&parse(&["create", "claude", "--hide", "b", "--hide", "a"]).options, &mut s).unwrap();
        assert_eq!((access(&s, 0, "a"), access(&s, 0, "b")), (Access::Hidden, Access::Hidden));
        apply(&parse(&["create", "claude", "--hide", "!a"]).options, &mut s).unwrap();
        assert_eq!(access(&s, 0, "a"), Access::Full);
        assert_eq!(s.shares[0].rules.hide.len(), 4);
    }

    #[test]
    fn options_for_the_network() {
        let h = Home::new();
        let args = ["--network", "locked", "--allow", "a.com", "--allow", "host:80", "--deny", "b.com"];
        let mut s = h.create("claude", &[&args[..], &["-p", "3000"]].concat()).unwrap();
        assert_eq!(s.network.preset.to_string(), "locked");
        assert_eq!(
            (text(&s.network.allow), text(&s.network.deny)),
            (vec!["a.com".to_owned(), "host:80".into()], vec!["b.com".to_owned()])
        );
        assert_eq!(text(&s.ports), ["127.0.0.1:3000 -> 3000"]);
        let args = ["--deny", "a.com", "--allow", "b.com", "--allow", "host:80", "-p", "3000"];
        apply(&parse(&[&["create", "claude"], &args[..]].concat()).options, &mut s).unwrap();
        assert_eq!(
            (text(&s.network.allow), text(&s.network.deny)),
            (vec!["host:80".to_owned(), "b.com".into()], vec!["a.com".to_owned()])
        );
        assert_eq!(s.ports.len(), 1);
        assert_eq!(s.network.preset.to_string(), "locked");
    }

    #[test]
    fn secrets_bring_their_service() {
        let h = Home::new();
        h.store_secret_for("shop", &["shop.example.net", "*.shop.example.net"]);
        h.store_secret_for("github", &["api.github.com"]);
        let allow = |s: &Spec| text(&s.network.allow);
        let shop = ["shop.example.net:443", "*.shop.example.net:443"];
        let s = h.create("claude", &["--secret", "shop", "--secret", "github"]).unwrap();
        assert_eq!(allow(&s), shop);
        for preset in ["open", "locked"] {
            let s = h.create("claude", &["--secret", "shop", "--network", preset]).unwrap();
            assert!(s.network.allow.is_empty(), "{preset}");
        }
        let s = h.create("claude", &[]).unwrap();
        h.save(&s);
        assert_eq!(allow(&h.change(&s.name, &["--secret", "shop"]).unwrap()), shop);
        assert_eq!(allow(&h.change(&s.name, &["--secret", "shop"]).unwrap()), shop);
        let mut s = Spec::load(&h.paths, &s.name).unwrap();
        s.network.allow.clear();
        h.save(&s);
        assert!(allow(&h.change(&s.name, &["--safe"]).unwrap()).is_empty());
    }

    #[test]
    fn other_options() {
        let h = Home::new();
        h.store_secret("github");
        let s = h
            .create(
                "codex",
                &[
                    "--safe",
                    "--docker",
                    "--cpus",
                    "3",
                    "--memory",
                    "3G",
                    "--disk",
                    "5G",
                    "--idle-timeout",
                    "0",
                    "-e",
                    "A=b=c",
                    "--secret",
                    "github",
                    "--credentials",
                    "claude",
                    "--image",
                    "node:22",
                ],
            )
            .unwrap();
        assert!(s.safe && s.docker);
        assert_eq!((s.cpus, s.memory, s.disk, s.idle_timeout), (3, 3 << 30, 5 << 30, 0));
        assert_eq!((s.env["A"].as_str(), s.image.reference.as_str()), ("b=c", "node:22"));
        assert_eq!(
            (s.secrets, s.credentials),
            (vec!["github".into()], vec![Provider::Codex, Provider::Claude])
        );
        assert!(h.create("codex", &["--memory", "100M"]).is_err());
        assert!(h.create("codex", &["--secret", "unknown"]).is_err());
        let s = h.create("codex", &["--no-credentials"]).unwrap();
        assert!(s.secrets.is_empty() && s.credentials.is_empty());
    }

    #[test]
    fn agents_ask_only_with_safe() {
        let h = Home::new();
        let start = |agent: &str, args: &[&str]| {
            agent_exec(&h.paths, &h.create(agent, args).unwrap(), &["-c".into()]).unwrap()
        };
        let exec = start("claude", &[]);
        assert_eq!(exec.argv, ["claude", "--dangerously-skip-permissions", "-c"]);
        assert_eq!(exec.cwd, sys::guest_path(&h.dir.join("home/shop")));
        assert_eq!(start("claude", &["--safe"]).argv, ["claude", "-c"]);
        let env = |args: &[&str]| start("opencode", args).env;
        assert_eq!(env(&[])[0].0, "OPENCODE_PERMISSION");
        assert!(env(&["--safe"]).is_empty());
        assert!(env(&["-e", "OPENCODE_PERMISSION=x"]).is_empty());
    }

    #[test]
    fn keys_only_without_a_login() {
        let h = Home::new();
        h.store_secret("anthropic");
        assert_eq!(h.create("claude", &[]).unwrap().secrets, ["anthropic"]);
        assert!(h.create("shell", &[]).unwrap().secrets.is_empty());
        h.write(
            "home/.claude/.credentials.json",
            r#"{"claudeAiOauth": {"accessToken": "a", "refreshToken": "r", "expiresAt": 1}}"#,
        );
        assert!(h.create("claude", &[]).unwrap().secrets.is_empty());
        assert_eq!(h.create("claude", &["--secret", "anthropic"]).unwrap().secrets, ["anthropic"]);
    }

    #[test]
    fn configuration_is_the_default() {
        let h = Home::new();
        h.store_secret("github");
        h.write(
            "data/config/config.toml",
            "cpus = 1\nmemory = \"2G\"\ndisk = \"7G\"\nidle_timeout = 5\nimage = \"mine\"\ndocker = true\n\
             network = \"balanced\"\nallow = [\"a.com\"]\ndeny = [\"b.com\"]\nhide = [\"*.db\"]\n\
             read_only = [\"/docs\"]\nprivate = [\"target\"]\nunprotected_git = true\nno_default_hide = true\n\
             secrets = [\"github\"]\nkeep_chats = false\n[env]\nA = \"1\"\nB = \"1\"\n",
        );
        let s = h.create("claude", &["-e", "B=2"]).unwrap();
        assert_eq!((s.cpus, s.memory, s.disk, s.idle_timeout), (1, 2 << 30, 7 << 30, 5));
        assert_eq!((s.image.reference.as_str(), s.docker), ("mine", true));
        assert_eq!(s.network.preset.to_string(), "balanced");
        assert_eq!(
            (text(&s.network.allow), text(&s.network.deny)),
            (vec!["a.com".to_owned()], vec!["b.com".to_owned()])
        );
        assert_eq!((access(&s, 0, "x.db"), access(&s, 0, "docs")), (Access::Hidden, Access::ReadOnly));
        assert_eq!((access(&s, 0, ".env"), access(&s, 0, ".git/config")), (Access::Full, Access::Full));
        assert_eq!((s.private, s.secrets), (vec!["target".to_owned()], vec!["github".to_owned()]));
        assert_eq!((s.env["A"].as_str(), s.env["B"].as_str()), ("1", "2"));
        assert_eq!(s.chats, None);
        assert_eq!(h.create("claude", &["--cpus", "2", "--image", "x"]).unwrap().cpus, 2);

        h.write("data/config/config.toml", "hyde = [\"*.db\"]\n");
        assert!(h.create("claude", &[]).is_err());
        h.write("data/config/config.toml", "hide = [\n");
        assert!(h.create("claude", &[]).is_err());
        let file = h.dir.join("data/config/config.toml");
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(h.create("claude", &[]).is_err());
    }

    #[test]
    fn a_project_cannot_get_more() {
        let h = Home::new();
        h.write("data/config/config.toml", "network = \"balanced\"\nimage = \"mine\"\n[env]\nA = \"1\"\n");
        h.write(
            "home/shop/banka.toml",
            "image = \"theirs\"\ncpus = 200\nmemory = \"9999G\"\nnetwork = \"open\"\nallow = [\"evil.com\"]\n\
             hide = [\"!.env\", \"*.key\"]\nread_only = [\"!/.git/config\", \"/ci\"]\nprivate = [\"target\"]\n\
             docker = true\n[env]\nB = \"2\"\n",
        );
        h.write("home/shop/.bankaignore", "!.env\nvault\n");
        let s = h.create("claude", &[]).unwrap();
        assert_eq!((s.network.preset.to_string(), s.network.allow.len()), ("balanced".into(), 0));
        assert!(s.cpus <= host_cpus() && s.memory <= (sys::host_memory() / 2).max(1 << 30));
        for hidden in [".env", "a.key", "vault"] {
            assert_eq!(access(&s, 0, hidden), Access::Hidden, "{hidden}");
        }
        for f in [".git/config", "ci", "banka.toml", ".bankaignore"] {
            assert_eq!(access(&s, 0, f), Access::ReadOnly, "{f}");
        }
        assert_eq!(
            (s.image.reference.as_str(), s.docker, s.private),
            ("theirs", true, vec!["target".into()])
        );
        assert_eq!((s.env["A"].as_str(), s.env["B"].as_str()), ("1", "2"));
        assert!(s.secrets.is_empty() && s.shares.len() == 1);
        assert_eq!(h.create("claude", &["--image", "x"]).unwrap().image.reference, "x");
        for greedy in ["secrets = [\"github\"]", "unprotected_git = true", "shares = [\"/\"]"] {
            h.write("home/shop/banka.toml", greedy);
            assert!(h.create("claude", &[]).is_err(), "{greedy}");
        }
    }

    #[test]
    fn names_do_not_mix_up_projects() {
        let h = Home::new();
        let (here, there) = (h.dir.join("home/shop"), h.dir.join("other/shop"));
        let name = |p: &Path| default_name(&h.paths, p, "claude");
        let first = h.create("claude", &[]).unwrap();
        h.save(&first);
        assert_eq!(name(&here), "shop-claude");
        let long = name(&there);
        assert!(long.starts_with("shop-claude-") && sandbox::check_name(&long).is_ok(), "{long}");

        let mut second = first.clone();
        second.name.clone_from(&long);
        second.shares[0].path.clone_from(&there);
        h.save(&second);
        fs::remove_dir_all(h.paths.sandbox("shop-claude")).unwrap();
        assert_eq!(name(&there), long);
        fs::remove_dir_all(h.paths.sandbox(&long)).unwrap();
        assert_eq!(name(&there), "shop-claude");
        fs::write(chats::disk(&h.paths, &chats::id(&long, "claude", Some(&there))), "").unwrap();
        assert_eq!(name(&there), long);
        assert_eq!(default_name(&h.paths, Path::new("/"), "claude"), "box-claude");
    }

    #[test]
    fn existing_sandboxes_change() {
        let h = Home::new();
        let s = h.create("claude", &["--image", "node:22", "--disk", "5G"]).unwrap();
        h.save(&s);
        let new = h.change(&s.name, &["--hide", "x", "--safe", "--cpus", "1"]).unwrap();
        assert_eq!((access(&new, 0, "x"), new.safe, new.cpus), (Access::Hidden, true, 1));
        assert_eq!(Spec::load(&h.paths, &s.name).unwrap(), new);
        h.change(&s.name, &["--image", "node:22", "--disk", "5G", "--safe"]).unwrap();
        for fixed in [["--image", "node:23"], ["--disk", "6G"], ["--docker", "--safe"], ["--hide", "\\"]] {
            assert!(h.change(&s.name, &fixed).is_err(), "{fixed:?}");
        }
        let other = parse(&["create", "codex"]);
        assert!(change_existing(&h.paths, &s.name, &other, vec![]).is_err());
        let lib = Share { path: h.dir.join("home/lib"), ..s.shares[0].clone() };
        let same = parse(&["create", "claude", "--safe"]);
        assert!(change_existing(&h.paths, &s.name, &same, vec![lib]).is_err());
        assert_eq!(Spec::load(&h.paths, &s.name).unwrap(), new);

        let _running = sandbox::try_lock(&h.paths, &s.name).unwrap().unwrap();
        let e = h.change(&s.name, &["--cpus", "2", "--safe"]).unwrap_err().to_string();
        assert!(e.contains("banka stop"), "{e}");
        assert!(h.change(&s.name, &["--hide", "y", "--safe"]).is_err());
        assert_eq!(Spec::load(&h.paths, &s.name).unwrap(), new);
    }

    #[test]
    fn worktrees_bring_their_repository() {
        let h = Home::new();
        let repo = h.dir.join("other/repo/.git");
        let project = h.dir.join("home/shop");
        for d in ["objects", "refs", "worktrees/shop"] {
            fs::create_dir_all(repo.join(d)).unwrap();
        }
        h.write("other/repo/.git/HEAD", "x");
        h.write("other/repo/.git/worktrees/shop/commondir", "../..\n");
        let back = |to: &Path| {
            h.write("other/repo/.git/worktrees/shop/gitdir", &format!("{}\n", to.join(".git").display()));
        };
        back(&project);
        h.write("home/shop/.git", &format!("gitdir: {}\n", repo.join("worktrees/shop").display()));
        let s = h.create("claude", &["--hide", "*.txt"]).unwrap();
        assert_eq!(s.shares.len(), 2);
        assert_eq!(s.shares[1].path, repo);
        for f in ["config", "worktrees/shop/gitdir", "modules/a/config"] {
            assert_eq!(access(&s, 1, f), Access::ReadOnly, "{f}");
        }
        for f in ["HEAD", "index", "worktrees/shop/HEAD", "a.txt"] {
            assert_eq!(access(&s, 1, f), Access::Full, "{f}");
        }
        let s = h.create("claude", &["--unprotected-git"]).unwrap();
        assert_eq!(access(&s, 1, "config"), Access::Full);

        let project_at = |target: &str| {
            let share = Share { target: target.into(), ..s.shares[0].clone() };
            shares::git_dir_share(&share, true).is_some()
        };
        assert!(project_at(&s.shares[0].target) && !project_at("/work"));

        back(&h.dir.join("other/shop"));
        assert_eq!(h.create("claude", &[]).unwrap().shares.len(), 1);
        back(&project);
        fs::remove_file(repo.join("HEAD")).unwrap();
        assert_eq!(h.create("claude", &[]).unwrap().shares.len(), 1);
    }
}
