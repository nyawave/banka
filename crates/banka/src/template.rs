use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use banka_image::{ImageStore, PullPolicy, ext4};
use banka_net::policy::{PolicyConfig, Preset};
use banka_os::patiently;
use banka_proto::Exec;
use serde::{Deserialize, Serialize};

use crate::agents::Agent;
use crate::client;
use crate::config::DEFAULT_IMAGE;
use crate::paths::{Paths, private_dir};
use crate::sandbox::{self, DATA_DISK, Image, Spec};
use crate::ui::{Task, printable};
use crate::util::{self, FileLock, hex, now, random, read_json_opt, sha256, write_json};

const BASE: &str = include_str!("../agents/base.sh");
const CUSTOM: &str = include_str!("../agents/custom.sh");
const DOCKER: &str = include_str!("../agents/docker.sh");
const LAYER_SIZE: u64 = 32 << 30;
const LOG: &str = "build.log";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub title: String,
    pub parent: String,
    pub layer: String,
    pub created: u64,
}

struct Step {
    title: String,
    root: bool,
    script: String,
}

pub fn layer_path(paths: &Paths, layer: &str) -> PathBuf {
    paths.templates.join(format!("{layer}.ext4"))
}

fn steps(standard_image: bool, agent: &Agent, docker: bool) -> Vec<Step> {
    let mut out = Vec::new();
    let (title, script) = if standard_image { ("base system", BASE) } else { ("prerequisites", CUSTOM) };
    out.push(Step { title: title.into(), root: true, script: script.into() });
    if docker {
        out.push(Step { title: "Docker".into(), root: true, script: DOCKER.into() });
    }
    if let Some(s) = &agent.setup {
        out.push(Step { title: agent.description.clone(), root: false, script: s.clone() });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    Nothing,
    Agent,
    Everything,
}

pub struct Template {
    pub image: Image,
    pub layers: Vec<String>,
    pub created: u64,
}

pub fn prepare(paths: &Paths, image: &str, agent: &Agent, docker: bool, update: Update) -> Result<Template> {
    let store = ImageStore::open(&paths.images)?;
    let policy = if update == Update::Everything { PullPolicy::Always } else { PullPolicy::Missing };
    let pulled = match store.get(image)? {
        Some(i) if policy == PullPolicy::Missing => i,
        _ => {
            let task = Task::new(format!("Downloading {image}"));
            let i = store.pull(image, policy, &task)?;
            task.finish();
            i
        }
    };
    let image = Image {
        reference: image.to_owned(),
        digest: pulled.digest.to_string(),
        rootfs: pulled.rootfs,
        env: pulled.config.env,
    };
    let steps = steps(image.reference == DEFAULT_IMAGE, agent, docker);
    let mut layers: Vec<String> = Vec::new();
    let mut created = now();
    let count = steps.len();
    for (i, step) in steps.iter().enumerate() {
        let parent = layers.last().unwrap_or(&image.digest).clone();
        let agent_step = i + 1 == count && !step.root;
        let rebuild = update == Update::Everything || (update == Update::Agent && agent_step);
        let r = layer(paths, &image, &layers, &parent, step, rebuild)?;
        layers.push(r.layer);
        created = r.created;
    }
    Ok(Template { image, layers, created })
}

fn layer(
    paths: &Paths,
    image: &Image,
    below: &[String],
    parent: &str,
    step: &Step,
    rebuild: bool,
) -> Result<Record> {
    let key = sha256(&[parent.as_bytes(), &[u8::from(step.root)], step.script.as_bytes()]);
    let path = paths.templates.join(format!("{}.json", &key[..32]));
    let current = || -> Result<Option<Record>> {
        let r = read_json_opt::<Record>(&path)?;
        Ok(r.filter(|r| layer_path(paths, &r.layer).exists()))
    };
    if !rebuild && let Some(r) = current()? {
        return Ok(r);
    }
    let _lock = util::lock(&paths.templates.join("build.lock"), true, "building templates")?;
    if !rebuild && let Some(r) = current()? {
        return Ok(r);
    }
    let layer = build(paths, image, below, step)?;
    let record = Record { title: step.title.clone(), parent: parent.to_owned(), layer, created: now() };
    write_json(&path, &record)?;
    Ok(record)
}

struct Temporary<'a>(&'a Paths, &'a str);

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        let _ = client::stop(self.0, self.1);
        let _ = sandbox::remove(self.0, self.1);
    }
}

fn build(paths: &Paths, image: &Image, below: &[String], step: &Step) -> Result<String> {
    let task = Task::new(format!("Installing {}", step.title));
    let id = hex(&random::<16>());
    let name = format!(".build-{}", &id[..8]);
    let config = crate::config::Config::load(paths)?;
    let spec = Spec {
        name: name.clone(),
        created: now(),
        agent: "shell".into(),
        placeholder: String::new(),
        image: image.clone(),
        layers: below.to_vec(),
        disk: LAYER_SIZE,
        cpus: config.cpus(),
        memory: config.memory(),
        shares: vec![],
        private: vec![],
        env: Default::default(),
        network: PolicyConfig { preset: Preset::Open, ..Default::default() },
        ports: vec![],
        credentials: vec![],
        secrets: vec![],
        chats: None,
        safe: false,
        docker: false,
        idle_timeout: 20,
        fresh_login: false,
        build: true,
    };
    create(paths, &spec)?;
    let _cleanup = Temporary(paths, &name);
    client::start(paths, &name)?;

    let log_path = paths.templates.join(LOG);
    let mut log = fs::File::create(&log_path).context("build log")?;
    let shell = if step.root { "sh" } else { "bash" };
    let options = if step.root { "-euc" } else { "-euo pipefail -c" };
    let mut argv = vec![shell.to_owned()];
    argv.extend(options.split(' ').map(str::to_owned));
    argv.push(step.script.clone());
    let user = if step.root { Some("root".to_owned()) } else { None };
    let exec = Exec { argv, user, cwd: step.root.then(|| "/".into()), ..Default::default() };
    let mut tail = String::new();
    let code = client::capture(paths, &name, exec, |data| {
        let _ = log.write_all(data);
        tail.push_str(&String::from_utf8_lossy(data));
        if let Some(line) = tail.split(['\n', '\r']).rev().find(|l| !l.trim().is_empty()) {
            task.detail(line);
        }
        if tail.len() > 8192 {
            let cut = tail.char_indices().map(|(i, _)| i).find(|i| *i >= tail.len() - 4096).unwrap_or(0);
            tail.drain(..cut);
        }
    })?;
    if code != 0 {
        drop(task);
        let lines: Vec<String> = tail.lines().rev().take(15).map(|l| format!("  {}", printable(l))).collect();
        let lines: Vec<String> = lines.into_iter().rev().collect();
        bail!(
            "installing {} failed ({code}); full log: {}\n{}",
            step.title,
            log_path.display(),
            lines.join("\n")
        );
    }
    task.detail("saving");
    client::stop(paths, &name)?;
    // Without its journal, which is never replayed in a layer, the disk would be incomplete.
    ensure!(!sandbox::needs_recovery(paths, &name)?, "{} could not be saved; try again", step.title);
    let disk = paths.sandbox(&name).join(DATA_DISK);
    fs::File::options()
        .write(true)
        .open(&disk)
        .and_then(|f| f.sync_all())
        .context("cannot save the template")?;
    patiently(|| fs::rename(&disk, layer_path(paths, &id))).context("cannot save the template")?;
    task.finish();
    Ok(id)
}

pub fn create(paths: &Paths, spec: &Spec) -> Result<()> {
    let dir = paths.sandbox(&spec.name);
    private_dir(&dir)?;
    let disk = dir.join(DATA_DISK);
    let run = || {
        crate::creds::store::forget_sandbox(paths, &spec.name)?;
        if disk.exists() {
            fs::remove_file(&disk)?;
        }
        ext4::format(&disk, spec.disk, &ext4::Options { label: "banka".into(), ..Default::default() })?;
        spec.save(paths)
    };
    run().inspect_err(|_| drop(fs::remove_dir_all(&dir)))
}

pub fn records(paths: &Paths) -> Result<Vec<(PathBuf, Record)>> {
    let mut out = Vec::new();
    for e in fs::read_dir(&paths.templates).context("templates")?.flatten() {
        if e.path().extension().is_some_and(|x| x == "json")
            && let Ok(Some(r)) = read_json_opt::<Record>(&e.path())
        {
            out.push((e.path(), r));
        }
    }
    out.sort_by_key(|(_, r)| r.created);
    Ok(out)
}

pub fn disk_usage(path: &Path) -> u64 {
    banka_os::allocated(path).unwrap_or(0)
}

pub fn hold(paths: &Paths) -> Result<FileLock> {
    util::lock(&paths.templates.join("use.lock"), false, "removing templates")
}

pub fn prune(paths: &Paths, all: bool) -> Result<u64> {
    let _use = util::lock(&paths.templates.join("use.lock"), true, "creating a sandbox")?;
    let _build = util::lock(&paths.templates.join("build.lock"), true, "building templates")?;
    let (mut layers, mut images) = (Vec::new(), Vec::new());
    for name in sandbox::names(paths)? {
        let s = Spec::load(paths, &name)?;
        layers.extend(s.layers);
        images.push(s.image.digest);
    }
    let used_by_sandboxes = layers.clone();
    let store = ImageStore::open(&paths.images)?;
    let current: Vec<String> = store.list()?.iter().map(|i| i.digest.to_string()).collect();
    let mut records = records(paths)?;
    loop {
        let known: Vec<String> =
            records.iter().map(|(_, r)| r.layer.clone()).chain(current.iter().cloned()).collect();
        let before = records.len();
        records.retain(|(path, r)| {
            let keep = known.contains(&r.parent) && (!all || used_by_sandboxes.contains(&r.layer));
            if !keep {
                let _ = fs::remove_file(path);
            }
            keep
        });
        if records.len() == before {
            break;
        }
    }
    layers.extend(records.into_iter().map(|(_, r)| r.layer));
    let mut freed = 0;
    for e in fs::read_dir(&paths.templates).context("templates")?.flatten() {
        let path = e.path();
        let Some(layer) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".ext4"))
        else {
            continue;
        };
        if !layers.iter().any(|l| l == layer) {
            freed += disk_usage(&path);
            fs::remove_file(&path).with_context(|| path.display().to_string())?;
        }
    }
    if all {
        for i in store.list()? {
            if !images.contains(&i.digest.to_string()) {
                freed += i.size;
                store.remove(&i.reference)?;
            }
        }
    }
    let keep: Vec<_> = images.iter().filter_map(|d| d.parse().ok()).collect();
    freed += store.gc(&keep)?.bytes;
    Ok(freed)
}

pub fn clean_up(paths: &Paths) {
    for e in fs::read_dir(&paths.sandboxes).into_iter().flatten().flatten() {
        if e.file_name().as_encoded_bytes().starts_with(sandbox::TRASH.as_bytes()) {
            let _ = fs::remove_dir_all(e.path());
        }
    }
    let lock = FileLock::try_acquire(&paths.templates.join("build.lock"), true);
    let Ok(Some(_lock)) = lock else { return };
    for name in sandbox::names(paths).unwrap_or_default() {
        if name.starts_with(".build-") && !sandbox::is_running(paths, &name) {
            let _ = sandbox::remove(paths, &name);
        }
    }
}
