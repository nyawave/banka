use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use ignore::gitignore::{Gitignore, GitignoreBuilder};

use crate::host;

pub const DEFAULT_HIDDEN: &[&str] = &[
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.sample",
    "!.env.template",
    "!.env.dist",
    "!.env.defaults",
    ".envrc",
    ".netrc",
    #[cfg(windows)]
    "_netrc",
    ".git-credentials",
    ".pypirc",
    ".ssh/",
    ".gnupg/",
    ".aws/",
    ".azure/",
    ".kube/",
    ".config/gcloud/",
    #[cfg(windows)]
    "AppData/Roaming/gcloud/",
    ".docker/config.json",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "*.ppk",
];

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub hide: Vec<String>,
    /// From a source that is trusted less, such as a file in the project itself. Negated patterns here
    /// cannot reveal what `hide` covers.
    pub also_hide: Vec<String>,
    pub read_only: Vec<String>,
    pub also_read_only: Vec<String>,
    pub only: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Hidden,
    ReadOnly,
    Full,
}

#[derive(Debug)]
struct Prefix {
    path: PathBuf,
    open: bool,
    floating: bool,
}

#[derive(Debug)]
pub struct Rules {
    hide: [Gitignore; 2],
    read_only: [Gitignore; 2],
    only: Option<(Gitignore, Vec<Prefix>)>,
    anchored: Vec<Prefix>,
}

/// Patterns that restrict (`strict`: plain ones, otherwise negated ones) ignore case. On some
/// filesystems `.ENV` opens `.env`, and hiding a file too many is the safe mistake.
/// Patterns that permit are taken literally for the same reason. This is about ASCII letters;
/// where others have two cases as well, [`host::fold`] and [`host::fold_pattern`] have made them one.
fn compile(patterns: &[String], strict: bool) -> Result<Gitignore> {
    let mut b = GitignoreBuilder::new("");
    for p in patterns {
        b.case_insensitive(p.starts_with('!') != strict)
            .and_then(|b| b.add_line(None, p))
            .with_context(|| format!("bad pattern {p:?}"))?;
    }
    b.build().context("cannot compile patterns")
}

fn fold(patterns: &[String]) -> Result<Vec<String>> {
    let fold = |p: &String| {
        if p.starts_with('#') {
            return Ok(String::new());
        }
        let folded = host::fold_pattern(p);
        ensure!(
            folded.is_some(),
            "bad pattern {p:?}: `\\` does not separate directories here, write `/` as in `infra/prod`"
        );
        Ok(folded.unwrap_or_default().into_owned())
    };
    patterns.iter().map(fold).collect()
}

fn prefix(pattern: &str) -> Option<Prefix> {
    let p = pattern.trim_end_matches(' ');
    if p.is_empty() || p.starts_with('#') {
        return None;
    }
    let p = p.strip_prefix('!').unwrap_or(p);
    let body = p.strip_suffix('/').unwrap_or(p);
    let rooted = body.strip_prefix('/');
    if rooted.is_none() && !body.contains('/') {
        return None;
    }
    let body = rooted.unwrap_or(body);
    let (floating, body) = match body.strip_prefix("**/") {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let mut path = PathBuf::new();
    for part in body.split('/').filter(|c| !c.is_empty()) {
        if part.contains(['*', '?', '[', '{', '\\']) {
            return Some(Prefix { path, open: true, floating });
        }
        path.push(part);
    }
    Some(Prefix { path, open: false, floating })
}

fn lower(path: &Path) -> PathBuf {
    host::fold(path).as_os_str().to_ascii_lowercase().into()
}

impl Prefix {
    fn may_match_below(&self, path: &Path) -> bool {
        self.floating || self.path.starts_with(path) || self.open && path.starts_with(&self.path)
    }

    fn depends_on(&self, path: &Path) -> bool {
        if !self.floating {
            return self.may_match_below(path);
        }
        let (literal, path) = (self.path.iter().collect::<Vec<_>>(), path.iter().collect::<Vec<_>>());
        literal.is_empty()
            || path.windows(literal.len()).any(|w| w == literal)
            || (1..literal.len()).any(|n| path.ends_with(&literal[..n]))
    }
}

impl Rules {
    pub fn new(set: &RuleSet) -> Result<Self> {
        let set = &RuleSet {
            hide: fold(&set.hide)?,
            also_hide: fold(&set.also_hide)?,
            read_only: fold(&set.read_only)?,
            also_read_only: fold(&set.also_read_only)?,
            only: fold(&set.only)?,
        };
        let only = if set.only.iter().any(|p| !p.trim().is_empty() && !p.starts_with('#')) {
            let prefixes = set
                .only
                .iter()
                .filter(|p| !p.trim().is_empty() && !p.starts_with(['#', '!']))
                .map(|p| prefix(p).unwrap_or(Prefix { path: PathBuf::new(), open: true, floating: true }))
                .collect();
            Some((compile(&set.only, false)?, prefixes))
        } else {
            None
        };
        let all = [&set.hide, &set.also_hide, &set.read_only, &set.also_read_only, &set.only];
        let all = all.into_iter().flatten();
        let anchored = all.filter_map(|p| prefix(p)).map(|p| Prefix { path: lower(&p.path), ..p });
        Ok(Self {
            hide: [compile(&set.hide, true)?, compile(&set.also_hide, true)?],
            read_only: [compile(&set.read_only, true)?, compile(&set.also_read_only, true)?],
            only,
            anchored: anchored.collect(),
        })
    }

    pub fn access(&self, path: &Path, is_dir: bool) -> Access {
        if path.as_os_str().is_empty() {
            return Access::Full;
        }
        let path = &*host::fold(path);
        if self.hidden(path, is_dir) {
            return Access::Hidden;
        }
        if let Some((only, prefixes)) = &self.only
            && !only.matched_path_or_any_parents(path, is_dir).is_ignore()
        {
            let leads_to_match = is_dir && prefixes.iter().any(|p| p.may_match_below(path));
            if !leads_to_match {
                return Access::Hidden;
            }
        }
        if self.read_only(path, is_dir) { Access::ReadOnly } else { Access::Full }
    }

    fn hidden(&self, path: &Path, is_dir: bool) -> bool {
        self.hide.iter().any(|h| h.matched(path, is_dir).is_ignore())
    }

    fn read_only(&self, path: &Path, is_dir: bool) -> bool {
        self.read_only.iter().any(|r| r.matched_path_or_any_parents(path, is_dir).is_ignore())
    }

    /// What applies to creating or replacing `path`. A rule for directories only (`vault/`)
    /// reserves the name for files too, or the error for creating a file there would tell that
    /// the directory exists.
    pub fn access_new(&self, path: &Path, is_dir: bool) -> Access {
        let path = &*host::fold(path);
        match self.access(path, is_dir) {
            Access::Full if self.hidden(path, !is_dir) => Access::Hidden,
            Access::Full if self.read_only(path, !is_dir) => Access::ReadOnly,
            access => access,
        }
    }

    pub fn access_deep(&self, path: &Path, is_dir: bool) -> Access {
        let mut at = PathBuf::new();
        let mut parts = path.components().peekable();
        while let Some(c) = parts.next() {
            let Component::Normal(c) = c else {
                return Access::Hidden;
            };
            at.push(c);
            let last = parts.peek().is_none();
            match self.access(&at, !last || is_dir) {
                Access::Hidden => return Access::Hidden,
                access if last => return access,
                _ => {}
            }
        }
        Access::Full
    }

    pub fn depends_on_location(&self, path: &Path) -> bool {
        if self.only.as_ref().is_some_and(|(_, prefixes)| prefixes.iter().any(|p| p.floating)) {
            return true;
        }
        let path = lower(path);
        self.anchored.iter().any(|p| p.depends_on(&path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(hide: &[&str], read_only: &[&str], only: &[&str]) -> Rules {
        let v = |s: &[&str]| s.iter().map(|s| s.to_string()).collect();
        Rules::new(&RuleSet { hide: v(hide), read_only: v(read_only), only: v(only), ..Default::default() })
            .unwrap()
    }

    #[test]
    fn defaults() {
        let r = rules(DEFAULT_HIDDEN, &[], &[]);
        let hidden = |p: &str| r.access_deep(Path::new(p), false) == Access::Hidden;
        for p in [".env", "apps/web/.env.local", ".env.production", "a/.ssh/config", "k/id_rsa"] {
            assert!(hidden(p), "{p}");
        }
        for p in [".env.example", "env", "src/main.rs", "id_rsa.pub", ".environment", "x/.env.sample"] {
            assert!(!hidden(p), "{p}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn letters_have_two_cases() {
        let r = rules(&["größe", "a:b"], &["/ÄB/x"], &[]);
        assert_eq!(r.access(Path::new("GRÖßE"), false), Access::Hidden);
        assert_eq!(r.access(Path::new("a\u{f03a}b"), false), Access::Hidden);
        assert_eq!(r.access(Path::new(r"äb\X"), false), Access::ReadOnly);
        assert!(r.depends_on_location(Path::new("äb")));
    }

    #[cfg(windows)]
    #[test]
    fn patterns_are_about_names_in_the_guest() {
        for (pattern, name) in [
            (r"dot.", "dot\u{f02e}"),
            (r"dot.", "dot."),
            (r".env.*", ".env\u{f02e}"),
            (r"what[?]", "what\u{f03f}"),
            (r"*[[:alpha:]]:", "x\u{f03a}"),
            (r"space\ ", "space\u{f020}"),
            (r"a\[1\]", "a[1]"),
        ] {
            let r = rules(&[pattern], &[], &[]);
            assert_eq!(r.access(Path::new(name), false), Access::Hidden, "{pattern}");
        }
        assert_eq!(rules(&["a/b"], &[], &[]).access(Path::new("a\u{f05c}b"), false), Access::Full);
        for bad in [r"infra\prod", r"infra\.env", r"infra\*", r"a\\b"] {
            let e = Rules::new(&RuleSet { hide: vec![bad.into()], ..Default::default() }).unwrap_err();
            assert!(e.to_string().contains("write `/`"), "{e}");
        }
        rules(&[r"# C:\infra"], &[], &[]);
    }

    #[test]
    fn project_rules_cannot_reveal() {
        let set = RuleSet {
            hide: vec![".env".into()],
            also_hide: vec!["*.txt".into(), "!.env".into(), "!ok.txt".into()],
            ..Default::default()
        };
        let r = Rules::new(&set).unwrap();
        assert_eq!(r.access(Path::new(".env"), false), Access::Hidden);
        assert_eq!(r.access(Path::new("a.txt"), false), Access::Hidden);
        assert_eq!(r.access(Path::new("ok.txt"), false), Access::Full);
    }

    #[test]
    fn additional_read_only_patterns() {
        let set = RuleSet {
            read_only: vec!["vendor/".into(), "!.git/config".into()],
            also_read_only: vec!["**/.git".into(), "!**/.git/".into(), "**/.git/config".into()],
            ..Default::default()
        };
        let r = Rules::new(&set).unwrap();
        let a = |p: &str, d| r.access(Path::new(p), d);
        assert_eq!(a(".git", true), Access::Full);
        assert_eq!(a(".git", false), Access::ReadOnly);
        assert_eq!(a("sub/.git/HEAD", false), Access::Full);
        assert_eq!(a("sub/.git/config", false), Access::ReadOnly);
        assert_eq!(a("vendor/x/.git/HEAD", false), Access::ReadOnly);
        assert_eq!(r.access_new(Path::new("new/.git"), true), Access::ReadOnly);
        assert!(r.depends_on_location(Path::new("sub/.git")));
    }

    #[test]
    fn only_by_name_depends_on_directories() {
        let r = rules(&[], &[], &["*.rs"]);
        assert_eq!(r.access(Path::new("src/secret.txt"), false), Access::Hidden);
        assert_eq!(r.access(Path::new("x.rs/secret.txt"), false), Access::Full);
        assert!(r.depends_on_location(Path::new("src")));
        assert!(!rules(&[], &[], &["/src/"]).depends_on_location(Path::new("docs")));
    }

    #[test]
    fn negation_and_anchors() {
        let r = rules(&["/config/*", "!/config/public.yml", "secret/"], &["/.git/config"], &[]);
        let a = |p: &str| r.access(Path::new(p), false);
        assert_eq!(a("config/db.yml"), Access::Hidden);
        assert_eq!(a("config/public.yml"), Access::Full);
        assert_eq!(a("sub/config/db.yml"), Access::Full);
        assert_eq!(a("secret"), Access::Full);
        assert_eq!(r.access(Path::new("x/secret"), true), Access::Hidden);
        assert_eq!(a(".git/config"), Access::ReadOnly);
        assert_eq!(a("sub/.git/config"), Access::Full);
    }

    #[test]
    fn only_keeps_the_way_open() {
        let r = rules(&["*.key"], &[], &["/src/app/", "/docs/*.md", "Cargo.toml"]);
        let a = |p: &str, d| r.access_deep(Path::new(p), d);
        assert_eq!(a("src", true), Access::Full);
        assert_eq!(a("src/lib.rs", false), Access::Hidden);
        assert_eq!(a("src/app/deep/main.rs", false), Access::Full);
        assert_eq!(a("src/app/tls.key", false), Access::Hidden);
        assert_eq!(a("docs/a.md", false), Access::Full);
        assert_eq!(a("docs/a.txt", false), Access::Hidden);
        assert_eq!(a("README.md", false), Access::Hidden);
        assert_eq!(a("Cargo.toml", false), Access::Full);
    }

    #[test]
    fn location_dependence() {
        let r = rules(&[".env", "/config/secrets/*.yml"], &["/.git/hooks/"], &[]);
        let d = |p: &str| r.depends_on_location(Path::new(p));
        assert!(d("config"));
        assert!(d("config/secrets"));
        assert!(d("config/secrets/deep"));
        assert!(d(".git"));
        assert!(!d("node_modules"));
        assert!(!d("src/config"));
        assert!(d("Config"));
    }

    #[test]
    fn patterns_for_any_depth_depend_on_the_seam_only() {
        let r = rules(&["**/.aws/sso/token"], &["**/.git/hooks/"], &[]);
        let d = |p: &str| r.depends_on_location(Path::new(p));
        for p in [".git", "a/.git", "a/.GIT", "x/.aws", "x/.aws/sso", "a/.git/hooks/b", "a/.aws/sso/token/c"]
        {
            assert!(d(p), "{p}");
        }
        for p in ["repo", "a/node_modules/x", "sso", ".git/objects", "a/hooks"] {
            assert!(!d(p), "{p}");
        }
        assert!(rules(&["**/x*/y"], &[], &[]).depends_on_location(Path::new("any")));
    }

    #[test]
    fn all_that_is_not_literal_depends_on_location() {
        for p in ["/{a,b}/c", "/{a/c,d}", "/[ab]/c", "/a?/c", r"/\{a/c", "**/{a,b}/c"] {
            assert!(rules(&[p], &[], &[]).depends_on_location(Path::new("a")), "{p}");
        }
    }

    #[test]
    fn restricting_ignores_case_and_permitting_does_not() {
        let r = rules(&[".env", ".env.*", "!.env.example"], &["/.git/config", "!/.git/config.d"], &[]);
        let a = |p: &str| r.access(Path::new(p), false);
        assert_eq!(a(".ENV"), Access::Hidden);
        assert_eq!(a("x/.Env.local"), Access::Hidden);
        assert_eq!(a(".env.example"), Access::Full);
        assert_eq!(a(".env.EXAMPLE"), Access::Hidden);
        assert_eq!(a(".GIT/Config"), Access::ReadOnly);
        let r = rules(&[], &[], &["/src/", "!/src/keys"]);
        let a = |p: &str| r.access(Path::new(p), false);
        assert_eq!(a("src/a"), Access::Full);
        assert_eq!(a("SRC/a"), Access::Hidden);
        assert_eq!(a("src/KEYS"), Access::Hidden);
    }

    #[test]
    fn names_for_new_files() {
        let r = rules(&["vault/"], &["hooks/"], &["*.rs", "vault"]);
        let a = |p: &str, d| r.access_new(Path::new(p), d);
        assert_eq!(a("vault", false), Access::Hidden);
        assert_eq!(a("sub", true), Access::Full);
        assert_eq!(a("sub", false), Access::Hidden);
        assert_eq!(rules(&[], &["hooks/"], &[]).access_new(Path::new("hooks"), false), Access::ReadOnly);
    }
}
