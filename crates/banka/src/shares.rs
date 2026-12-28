use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use anyhow::{Context, Result, bail, ensure};
use banka_fs::{Access, DEFAULT_HIDDEN, RuleSet, Rules};

use crate::config::{self, IGNORE_FILE, PROJECT_FILE};
use crate::git;
use crate::paths::{Paths, resolve};
use crate::sandbox::{Share, ShareRules};
use crate::sys;

/// The host decides for each share on its own. If one contained another, files hidden in one could
/// be reached through the other.
pub fn check_overlap(shares: &[Share]) -> Result<()> {
    for (i, a) in shares.iter().enumerate() {
        for (j, b) in shares.iter().enumerate().filter(|(j, _)| *j != i) {
            let (inner, outer) = (b.path.display(), a.path.display());
            ensure!(!b.path.starts_with(&a.path), "{inner} is a part of {outer}; share only one of them");
            ensure!(j < i || a.target != b.target, "{inner} and {outer} cannot both be at {}", a.target);
        }
    }
    Ok(())
}

/// Git runs commands from these on the host the next time the user calls it, or, in the case of
/// `commondir` and `gitdir`, takes them from the place they point to. A lock file becomes the real
/// one when git on the host is done with it.
const GIT_PROTECTED: &[&str] =
    &["config", "config.lock", "config.worktree", "config.worktree.lock", "commondir", "gitdir", "hooks/"];
const SYSTEM_DIRS: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr",
    "/var",
];

const EXCEPT: &[&str] = &["/run/media", "/usr/src", "/var/home", "/var/www"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareArg {
    pub path: PathBuf,
    pub target: Option<String>,
    pub read_only: bool,
}

impl std::str::FromStr for ShareArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if Path::new(s).exists() {
            return Ok(Self { path: s.into(), target: None, read_only: false });
        }
        let (rest, read_only) = match s.strip_suffix(":ro") {
            Some(r) => (r, true),
            None => (s.strip_suffix(":rw").unwrap_or(s), false),
        };
        let (drive, rest) = sys::split_drive(rest);
        let (path, target) = match rest.split_once(':') {
            Some((p, t)) => (p, Some(t.to_owned())),
            None => (rest, None),
        };
        if target.as_ref().is_some_and(|t| !t.starts_with('/')) {
            return Err(format!("the target in {s:?} must be an absolute path"));
        }
        Ok(Self { path: format!("{drive}{path}").into(), target, read_only })
    }
}

fn check_target(target: &str) -> Result<()> {
    let below = |d: &str| target.strip_prefix(d).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    let plain = target.starts_with('/')
        && target.split('/').skip(1).all(|part| !matches!(part, "" | "." | ".."))
        && target != "/";
    let system = SYSTEM_DIRS.iter().any(|d| below(d) && !EXCEPT.iter().any(|e| below(e)));
    ensure!(
        plain && !system && target != "/home" && target != "/home/agent",
        "{target} is part of the sandbox's own system; choose another place with PATH:TARGET"
    );
    Ok(())
}

impl ShareArg {
    pub fn resolve(&self, rules: ShareRules, paths: &Paths) -> Result<Share> {
        let shown = self.path.display();
        let path = banka_os::canonicalize(&self.path).with_context(|| format!("cannot share {shown}"))?;
        let target = match &self.target {
            Some(t) => t.trim_end_matches('/').to_owned(),
            None => sys::guest_path(&path).with_context(|| {
                format!("cannot tell where to put {}; say so with PATH:TARGET", path.display())
            })?,
        };
        check_target(&target)?;
        let mut rules = rules;
        let home = resolve(&paths.home);
        if (home.starts_with(&path) || paths.home.starts_with(&path)) && rules.only.is_empty() {
            bail!(
                "{} contains your whole home directory. Share a project directory, or select \
                 what the sandbox may see with --only",
                path.display()
            );
        }
        for private in paths.off_limits() {
            ensure!(!path.starts_with(&private), "{} is off limits for sandboxes", path.display());
            let Ok(rest) = private.strip_prefix(&path) else { continue };
            // Including temporary files, whose names start like that of the file they replace.
            rules.never.push(format!("/{}*", escape(&slashed(rest))));
        }
        Ok(Share { path, target, read_only: self.read_only, rules })
    }
}

pub fn git_file(dir: &Path) -> Option<String> {
    let text = config::read_untrusted(&dir.join(".git")).ok()?;
    Some(text.strip_prefix("gitdir:")?.to_owned())
}

fn is_repository(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

fn linked_repository(dir: &Path) -> Option<PathBuf> {
    let git = dir.join(".git");
    let git = if git.is_symlink() { git } else { dir.join(git_file(dir)?.trim()) };
    let git = banka_os::canonicalize(&git).ok()?;
    match config::read_untrusted(&git.join("commondir")) {
        Ok(c) => banka_os::canonicalize(&git.join(c.trim())).ok(),
        Err(_) => Some(git),
    }
}

fn outside_git_dir(dir: &Path) -> Option<PathBuf> {
    git_file(dir)?;
    // The project could name any directory here; take only what looks like a repository.
    linked_repository(dir).filter(|r| is_repository(r) && !r.starts_with(dir))
}

fn unusual_repositories(dir: &Path) -> Vec<PathBuf> {
    let linked = linked_repository(dir).and_then(|r| Some(r.strip_prefix(dir).ok()?.to_owned()));
    let entries = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().into());
    let mut found: Vec<PathBuf> = [PathBuf::new()].into_iter().chain(entries).collect();
    found.retain(|p| p != Path::new(".git") && is_repository(&dir.join(p)));
    found.extend(linked.filter(|l| !l.starts_with(".git") && !found.contains(l)));
    found
}

pub fn git_dir_share(project: &Share, protect: bool) -> Option<Share> {
    let path = outside_git_dir(&project.path)?;
    let target = sys::guest_path(&path)?;
    // A worktree belongs to its repository only if that agrees.
    let known = fs::read_dir(path.join("worktrees")).into_iter().flatten().flatten().any(|e| {
        let back = config::read_untrusted(&e.path().join("gitdir")).unwrap_or_default();
        banka_os::canonicalize(&e.path().join(back.trim())).is_ok_and(|p| p == project.path.join(".git"))
    });
    if !known
        || check_target(&target).is_err()
        || Some(&project.target) != sys::guest_path(&project.path).as_ref()
    {
        return None;
    }
    let read_only = if protect { git_patterns("/") } else { Vec::new() };
    Some(Share {
        path,
        target,
        read_only: project.read_only,
        rules: ShareRules { read_only, ..Default::default() },
    })
}

pub fn translated_git_files(shares: &[Share]) -> Vec<(String, String)> {
    let run = || {
        let project = shares.first().filter(|_| cfg!(windows))?;
        let to_guest = |path: &Path| {
            let path = banka_os::canonicalize(path).ok()?;
            let share = shares.iter().find(|s| path.starts_with(&s.path))?;
            let rest = slashed(path.strip_prefix(&share.path).ok()?);
            Some(format!("{}/{rest}", share.target))
        };
        let dir = project.path.join(git_file(&project.path)?.trim());
        let git = to_guest(&dir)?;
        let file = format!("{}/.git", project.target);
        let mut out = vec![(file.clone(), format!("gitdir: {git}\n"))];
        if dir.join("gitdir").is_file() {
            out.push((format!("{git}/gitdir"), format!("{file}\n")));
        }
        Some(out)
    };
    run().unwrap_or_default()
}

fn git_patterns(prefix: &str) -> Vec<String> {
    let places = ["", "modules/**/", "worktrees/*/"];
    places.iter().flat_map(|d| GIT_PROTECTED.iter().map(move |p| format!("{prefix}{d}{p}"))).collect()
}

/// The supervisor loses access to files outside of the project before it has to do this again.
fn read_config(path: &Path, project: &Path) -> Option<String> {
    static OUTSIDE: Mutex<Option<HashMap<PathBuf, String>>> = Mutex::new(None);
    let text = config::read_untrusted(path).ok();
    if path.starts_with(project) {
        return text;
    }
    let mut seen = OUTSIDE.lock().unwrap_or_else(PoisonError::into_inner);
    let seen = seen.get_or_insert_default();
    if let Some(text) = &text {
        seen.insert(path.to_owned(), text.clone());
    }
    text.or_else(|| seen.get(path).cloned())
}

fn within(project: &Path, path: &Path) -> Option<Vec<String>> {
    let real = resolve(path);
    let path = real.strip_prefix(project).or(path.strip_prefix(project)).ok()?;
    let mut parts: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(c) => parts.push(c.to_str()?.to_owned()),
            Component::ParentDir => drop(parts.pop()?),
            _ => {}
        }
    }
    (!parts.is_empty()).then_some(parts)
}

fn configured_files(project: &Path, global: &[PathBuf]) -> Vec<String> {
    const MAX_FILES: usize = 100;
    let git = linked_repository(project).unwrap_or_else(|| project.join(".git"));
    let mut files = global.to_vec();
    files.extend(["config", "config.worktree"].map(|f| git.join(f)));
    let home = files.first().and_then(|f| f.parent()).unwrap_or(Path::new("")).to_owned();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(file) = files.get(at).filter(|_| at < MAX_FILES).map(|f| resolve(f)) {
        at += 1;
        let Some(text) = read_config(&file, project) else { continue };
        for (section, key, value) in git::parse_config(&text) {
            let relative_to = match (section.as_str(), key.as_str()) {
                ("include" | "includeif", "path") => file.parent().unwrap_or(project),
                ("core", "hookspath") => project,
                _ => continue,
            };
            let path = match value.strip_prefix("~/") {
                Some(rest) => home.join(rest),
                None => relative_to.join(sys::git_path(&value)),
            };
            let place = within(project, &path);
            if section == "core" {
                let Some(mut parts) = place else { continue };
                // Husky's own scripts are in `.husky/_` and call those in `.husky`.
                if let [.., husky, own] = &parts[..]
                    && (husky.as_str(), own.as_str()) == (".husky", "_")
                {
                    parts.pop();
                }
                out.push(format!("/{}/", escape(&parts.join("/"))));
                continue;
            }
            if let Some(parts) = place {
                out.push(format!("/{}", escape(&parts.join("/"))));
            }
            // It may be a link, which has to stay as well.
            if let Ok(rest) = path.strip_prefix(project)
                && rest.components().all(|c| matches!(c, Component::Normal(_)))
            {
                out.push(format!("/{}", escape(&slashed(rest))));
            }
            if !files.contains(&path) {
                files.push(path);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `--only src` means the one in the project's top directory. Taken as in `.gitignore`, all other
/// directories would have to stay visible, because there could be another `src` below.
fn anchor(pattern: &str) -> String {
    let (not, p) = pattern.strip_prefix('!').map_or(("", pattern), |p| ("!", p));
    let p = p.strip_prefix("./").unwrap_or(p);
    let anywhere = p.starts_with(['/', '*', '?', '[', '#', '\\']);
    if anywhere { pattern.to_owned() } else { format!("{not}/{p}") }
}

fn slashed(path: &Path) -> String {
    let parts: Vec<_> = path.components().map(|c| c.as_os_str().to_string_lossy()).collect();
    parts.join("/")
}

fn escape(path: &str) -> String {
    let mut out = String::new();
    for c in path.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\' | '!' | '#' | ' ' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn rule_set(share: &Share) -> Result<RuleSet> {
    let r = &share.rules;
    let mut set = RuleSet { also_hide: r.never.clone(), ..Default::default() };
    if r.defaults {
        set.hide.extend(DEFAULT_HIDDEN.iter().map(|s| s.to_string()));
    }
    set.hide.extend(r.hide.iter().cloned());
    set.read_only.clone_from(&r.read_only);
    set.only = r.only.iter().map(|p| anchor(p)).collect();
    if r.project_files && share.path.is_dir() {
        let project = config::Project::load(&share.path)?;
        // First, or negated patterns of the project would lift the ones that always apply.
        let hide = [config::ignore_file(&share.path)?, project.hide].concat();
        set.also_hide.splice(0..0, hide);
        // A negated pattern would lift protection the user asked for.
        set.read_only.extend(project.read_only.into_iter().filter(|p| !p.starts_with('!')));
        set.also_read_only.extend([format!("/{IGNORE_FILE}"), format!("/{PROJECT_FILE}")]);
    }
    if r.protect_git {
        // Where there is no valid `.git`, git takes any directory with such a file and two more for a
        // repository and does what its configuration says.
        set.also_read_only.extend(["HEAD".into(), "!**/.git/**/HEAD".into()]);
        // Everywhere, since git also visits repositories in subdirectories if the index says so.
        set.also_read_only.extend(git_patterns("**/.git/"));
        // Files and links of that name point to a repository. New ones are not allowed at all.
        set.also_read_only.extend(["**/.git".into(), "!**/.git/".into()]);
        for repository in unusual_repositories(&share.path) {
            let at = match escape(&slashed(&repository)) {
                p if p.is_empty() => "/".to_owned(),
                p => format!("/{p}/"),
            };
            set.also_read_only.push(format!("!{at}HEAD"));
            set.also_read_only
                .extend(["logs", "refs", "modules", "worktrees"].map(|d| format!("!{at}{d}/**/HEAD")));
            set.also_read_only.extend(git_patterns(&at));
        }
        set.also_read_only.extend(configured_files(&share.path, &git::global_files()));
    }
    Ok(set)
}

pub fn rules(share: &Share) -> Result<Rules> {
    Rules::new(&rule_set(share)?).with_context(|| format!("rules for {}", share.path.display()))
}

pub fn stamp(share: &Share) -> [Option<(SystemTime, u64)>; 3] {
    [IGNORE_FILE, PROJECT_FILE, ".git/config"].map(|f| {
        let m = fs::metadata(share.path.join(f)).ok().filter(|_| share.rules.project_files)?;
        Some((m.modified().ok()?, m.len()))
    })
}

#[derive(Default)]
pub struct Overview {
    pub hidden: Vec<PathBuf>,
    pub read_only: Vec<PathBuf>,
    pub visible: u64,
    pub truncated: bool,
}

pub fn overview(share: &Share, limit: u64) -> Result<Overview> {
    let rules = rules(share)?;
    let mut out = Overview::default();
    let mut dirs = vec![PathBuf::new()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = fs::read_dir(share.path.join(&dir)) else { continue };
        for e in entries.flatten() {
            let path = dir.join(e.file_name());
            let is_dir = e.file_type().is_ok_and(|t| t.is_dir());
            match rules.access(&path, is_dir) {
                Access::Hidden => out.hidden.push(path),
                Access::ReadOnly => out.read_only.push(path),
                Access::Full if is_dir => dirs.push(path),
                Access::Full => out.visible += 1,
            }
            if out.visible + out.hidden.len() as u64 > limit {
                out.truncated = true;
                dirs.clear();
                break;
            }
        }
    }
    out.hidden.sort();
    out.read_only.sort();
    Ok(out)
}

pub fn hidden_but_tracked(share: &Share) -> Vec<PathBuf> {
    if !share.path.join(".git").exists() {
        return Vec::new();
    }
    let (Ok(rules), Some(files)) = (rules(share), git::tracked_files(&share.path)) else { return Vec::new() };
    let mut known: BTreeMap<PathBuf, bool> = BTreeMap::new();
    files
        .into_iter()
        .filter(|f| {
            let mut dir = f.parent();
            while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
                let hidden =
                    *known.entry(d.to_owned()).or_insert_with(|| rules.access(d, true) == Access::Hidden);
                if hidden {
                    return true;
                }
                dir = d.parent();
            }
            rules.access(f, false) == Access::Hidden
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(path: &Path) -> Share {
        let rules =
            ShareRules { defaults: true, project_files: true, protect_git: true, ..Default::default() };
        Share { path: path.into(), target: "/w".into(), read_only: false, rules }
    }

    #[test]
    fn share_arguments() {
        let p = |s: &str| s.parse::<ShareArg>().unwrap();
        assert_eq!(p("/nope:ro"), ShareArg { path: "/nope".into(), target: None, read_only: true });
        assert_eq!(p("ab:/b"), ShareArg { path: "ab".into(), target: Some("/b".into()), read_only: false });
        assert_eq!(p("ab:/b:ro"), ShareArg { path: "ab".into(), target: Some("/b".into()), read_only: true });
        assert!("ab:c".parse::<ShareArg>().is_err());
        if cfg!(windows) {
            let share = p(r"C:\nope:/b");
            assert_eq!((share.path.to_str(), share.target.as_deref()), (Some(r"C:\nope"), Some("/b")));
            assert_eq!(p("c:/nope").target, None);
        }
    }

    #[test]
    fn only_patterns() {
        assert_eq!(anchor("src/"), "/src/");
        assert_eq!(anchor("./src"), "/src");
        assert_eq!(anchor("!src/x"), "!/src/x");
        assert_eq!(anchor("*.rs"), "*.rs");
        assert_eq!(anchor("**/src"), "**/src");
    }

    #[test]
    fn overlapping_shares() {
        let s = |path: &str, target: &str| Share { target: target.into(), ..share(Path::new(path)) };
        assert!(check_overlap(&[s("/a", "/a"), s("/ab", "/ab")]).is_ok());
        assert!(check_overlap(&[s("/a/b", "/x"), s("/a", "/y")]).is_err());
        assert!(check_overlap(&[s("/a", "/x"), s("/a", "/y")]).is_err());
        assert!(check_overlap(&[s("/a", "/x"), s("/b", "/x")]).is_err());
    }

    #[test]
    fn single_files() {
        let file = std::env::temp_dir().join(format!("banka-file-{}", std::process::id()));
        fs::write(&file, "x").unwrap();
        assert!(rules(&share(&file)).is_ok());
        fs::remove_file(file).unwrap();
    }

    #[test]
    fn targets() {
        for good in ["/home/me/project", "/work", "/srv/x", "/var/www/site"] {
            check_target(good).unwrap();
        }
        for bad in ["/", "/etc", "/usr/local", "/home/me/../../etc", "/home", "/run/banka", "x"] {
            assert!(check_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn credentials_stay_hidden() {
        let dir = std::env::temp_dir().join(format!("banka-off-limits-{}", std::process::id()));
        for d in ["real [x]/me/.claude", "real [x]/me/data/credentials"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        let dir = banka_os::canonicalize(&dir).unwrap();
        sys::link_dir(&dir.join("real [x]"), &dir.join("home"));
        let home = dir.join("home/me");
        let paths = Paths::in_dirs(&home, &home.join("data"));
        let arg = |p: &str| ShareArg { path: p.into(), target: Some("/w".into()), read_only: false };
        let home = home.to_str().unwrap();
        assert!(arg(home).resolve(ShareRules::default(), &paths).is_err());
        assert!(arg(&format!("{home}/data/credentials")).resolve(ShareRules::default(), &paths).is_err());
        let show = vec!["!*".into(), "!*.json".into()];
        let only = ShareRules { only: vec!["*".into()], hide: show, ..Default::default() };
        let r = rules(&arg(home).resolve(only, &paths).unwrap()).unwrap();
        for hidden in ["data/credentials", "data/ca"] {
            assert_eq!(r.access(Path::new(hidden), true), Access::Hidden, "{hidden}");
        }
        for hidden in [
            ".claude/.credentials.json",
            ".claude/.credentials.json.tmp-1-ab",
            ".codex/auth.json",
            ".claude/.oauth_refresh.lock",
        ] {
            assert_eq!(r.access(Path::new(hidden), false), Access::Hidden, "{hidden}");
        }
        assert_eq!(r.access(Path::new(".claude/settings.json"), false), Access::Full);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hooks_elsewhere() {
        let dir = std::env::temp_dir().join(format!("banka-hooks-{}", std::process::id()));
        fs::create_dir_all(dir.join("real.git")).unwrap();
        let dir = banka_os::canonicalize(&dir).unwrap();
        sys::link_dir(&dir.join("real.git"), &dir.join(".git"));
        let hooks = |path: &str| {
            let text = format!("[user]\n\thooksPath = no\n[Core]\n\tbare = false\n\thookspath = {path}\n");
            fs::write(dir.join("real.git/config"), text).unwrap();
            configured_files(&dir, &[])
        };
        assert_eq!(hooks(".husky/_"), ["/.husky/"]);
        assert_eq!(hooks("\"./tools/../git hooks\""), ["/git\\ hooks/"]);
        assert_eq!(hooks(&dir.join("h").to_str().unwrap().replace('\\', "/")), ["/h/"]);
        assert_eq!(hooks("../elsewhere"), [""; 0]);
        assert_eq!(hooks("/etc/hooks"), [""; 0]);
        hooks(".githooks");
        let r = rules(&share(&dir)).unwrap();
        for f in [".githooks/pre-commit", "real.git/config", ".git"] {
            assert_eq!(r.access(Path::new(f), false), Access::ReadOnly, "{f}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn included_configuration() {
        let base = std::env::temp_dir().join(format!("banka-include-{}", std::process::id()));
        fs::create_dir_all(base.join("p/.git")).unwrap();
        fs::create_dir_all(base.join("p/git")).unwrap();
        let base = banka_os::canonicalize(&base).unwrap();
        let dir = base.join("p");
        let write = |file: &str, text: &str| fs::write(base.join(file), text).unwrap();
        write(
            "p/.git/config",
            "[include] path = ../.gitconfig\n[includeIf \"gitdir:x\"]\n\tpath=\"../git/b\" ; no\n",
        );
        write("p/.gitconfig", "[INCLUDE]\nPath = git/more\n path = ../.gitconfig\n");
        write("p/git/more", "[core]\n\thooksPath = scripts/hooks # ours\n");
        write("global", "[include]\npath = global2\n");
        write("global2", "[core]\nhooksPath = .githooks\n");
        let global = [base.join("global")];
        let want = ["/.gitconfig", "/.githooks/", "/git/b", "/git/more", "/scripts/hooks/"];
        assert_eq!(configured_files(&dir, &global), want);
        for f in ["global", "global2"] {
            fs::remove_file(base.join(f)).unwrap();
        }
        assert_eq!(configured_files(&dir, &global), want, "after the supervisor has locked itself in");

        let r = rules(&share(&dir)).unwrap();
        for f in [".gitconfig", "git/more", "git/b", "scripts/hooks/pre-commit"] {
            assert_eq!(r.access(Path::new(f), false), Access::ReadOnly, "{f}");
        }
        assert_eq!(r.access(Path::new("git/other"), false), Access::Full);
        assert!(r.depends_on_location(Path::new("git")));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn unusual_layouts() {
        let dir = std::env::temp_dir().join(format!("banka-bare-{}", std::process::id()));
        let repository = |at: &str| {
            for d in ["objects", "refs", "worktrees/main"] {
                fs::create_dir_all(dir.join(at).join(d)).unwrap();
            }
            fs::write(dir.join(at).join("HEAD"), "x").unwrap();
        };
        repository("p/.bare");
        repository("p/deep/er");
        fs::create_dir_all(dir.join("p/main")).unwrap();
        fs::write(dir.join("p/.git"), "gitdir: ./deep/er\n").unwrap();
        repository("bare.git");
        let dir = banka_os::canonicalize(&dir).unwrap();
        let r = rules(&share(&dir.join("p"))).unwrap();
        for at in [".bare", "deep/er"] {
            for f in ["config", "hooks", "worktrees/main/gitdir"] {
                assert_eq!(r.access(&Path::new(at).join(f), f == "hooks"), Access::ReadOnly, "{at}/{f}");
            }
            for f in ["HEAD", "worktrees/main/HEAD", "refs/remotes/o/HEAD", "index"] {
                assert_eq!(r.access(&Path::new(at).join(f), false), Access::Full, "{at}/{f}");
            }
        }
        assert_eq!(r.access(Path::new("deep/HEAD"), false), Access::ReadOnly);
        let r = rules(&share(&dir.join("bare.git"))).unwrap();
        assert_eq!(r.access(Path::new("config"), false), Access::ReadOnly);
        assert_eq!(r.access(Path::new("HEAD"), false), Access::Full);
        assert_eq!(r.access(Path::new("src/HEAD"), false), Access::ReadOnly);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn project_files_only_restrict() {
        let dir = std::env::temp_dir().join(format!("banka-shares-{}", std::process::id()));
        fs::create_dir_all(dir.join(".git/hooks")).unwrap();
        fs::create_dir_all(dir.join("vault")).unwrap();
        for f in [".env", ".git/config", ".git/HEAD", "main.rs", "vault/key"] {
            fs::write(dir.join(f), "x").unwrap();
        }
        fs::write(dir.join(IGNORE_FILE), "vault/\n!.env\n").unwrap();
        fs::write(dir.join(PROJECT_FILE), "read_only = [\"!/.git/config\", \"!/banka.toml\"]\n").unwrap();
        let s = share(&dir);
        let r = rules(&s).unwrap();
        let access = |p: &str, d| r.access(Path::new(p), d);
        assert_eq!(access(".env", false), Access::Hidden);
        assert_eq!(access("vault", true), Access::Hidden);
        assert_eq!(access(".git/config", false), Access::ReadOnly);
        assert_eq!(access(".git/hooks", true), Access::ReadOnly);
        assert_eq!(access(".git/modules/a/b/hooks", true), Access::ReadOnly);
        for f in ["config.lock", "commondir", "worktrees/x/gitdir", "modules/a/commondir"] {
            assert_eq!(access(&format!(".git/{f}"), false), Access::ReadOnly, "{f}");
        }
        assert_eq!(access(PROJECT_FILE, false), Access::ReadOnly);
        for f in [".git/HEAD", ".git/logs/HEAD", ".git/refs/remotes/o/HEAD", ".git/modules/a/HEAD"] {
            assert_eq!(access(f, false), Access::Full, "{f}");
        }
        for f in ["HEAD", "src/HEAD", "head"] {
            assert_eq!(access(f, false), Access::ReadOnly, "{f}");
        }
        assert!(r.depends_on_location(Path::new(".git/modules/a")));
        assert_eq!(access("sub/.git", false), Access::ReadOnly);
        assert_eq!(access("sub/.git/hooks", true), Access::ReadOnly);
        assert_eq!(access("sub/.git/index", false), Access::Full);
        assert_eq!(access("main.rs", false), Access::Full);

        let o = overview(&s, 1000).unwrap();
        assert_eq!(o.hidden, [Path::new(".env"), Path::new("vault")]);
        assert!(o.read_only.contains(&".git/hooks".into()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tracked_files_that_are_hidden() {
        let dir = std::env::temp_dir().join(format!("banka-tracked-{}", std::process::id()));
        fs::create_dir_all(dir.join("vault/deep")).unwrap();
        for f in [".env", "main.rs", "vault/deep/key", "untracked.pem"] {
            fs::write(dir.join(f), "x").unwrap();
        }
        assert!(hidden_but_tracked(&share(&dir)).is_empty());
        let git = |args: &[&str]| {
            let mut c = std::process::Command::new("git");
            c.args(args).current_dir(&dir).env_remove("GIT_DIR").status().is_ok_and(|s| s.success())
        };
        if git(&["init", "-q"]) {
            assert!(git(&["add", ".env", "main.rs", "vault"]));
            assert_eq!(hidden_but_tracked(&share(&dir)), [Path::new(".env")]);
            fs::write(dir.join(IGNORE_FILE), "vault\n").unwrap();
            assert_eq!(hidden_but_tracked(&share(&dir)), [Path::new(".env"), Path::new("vault/deep/key")]);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn changed_rules_are_noticed() {
        let dir = std::env::temp_dir().join(format!("banka-stamp-{}", std::process::id()));
        fs::create_dir_all(dir.join(".git")).unwrap();
        let s = share(&dir);
        let mut seen = vec![stamp(&s)];
        for (file, text) in [
            (IGNORE_FILE, "a\n"),
            (IGNORE_FILE, "a\nb\n"),
            (PROJECT_FILE, "hide = []\n"),
            (".git/config", "[core]\n"),
        ] {
            fs::write(dir.join(file), text).unwrap();
            seen.push(stamp(&s));
        }
        for (i, a) in seen.iter().enumerate() {
            assert!(!seen[i + 1..].contains(a), "{i}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
