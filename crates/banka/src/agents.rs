use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context, Result, bail};
use banka_proto::{FileAction, FileSpec};
use serde::Deserialize;

use crate::creds::Provider;
use crate::paths::Paths;

const BUILT_IN: &[(&str, &str)] = &[
    ("antigravity", include_str!("../agents/antigravity.toml")),
    ("claude", include_str!("../agents/claude.toml")),
    ("codex", include_str!("../agents/codex.toml")),
    ("copilot", include_str!("../agents/copilot.toml")),
    ("opencode", include_str!("../agents/opencode.toml")),
    ("shell", include_str!("../agents/shell.toml")),
];
const NOTES: &str = include_str!("../agents/notes.md");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    #[serde(skip)]
    pub name: String,
    pub description: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub unattended: Vec<String>,
    #[serde(default)]
    pub setup: Option<String>,
    #[serde(default)]
    pub login: Vec<String>,
    #[serde(default)]
    pub credentials: Vec<Provider>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub unattended_env: BTreeMap<String, String>,
    #[serde(default)]
    pub files: Vec<File>,
    #[serde(default)]
    pub chats: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub path: String,
    pub content: String,
    pub action: FileAction,
}

fn parse(name: &str, text: &str) -> Result<Agent> {
    let mut a: Agent = toml::from_str(text)?;
    a.name = name.to_owned();
    Ok(a)
}

pub fn names(paths: &Paths) -> Vec<String> {
    let mut names: Vec<String> = BUILT_IN.iter().map(|(n, _)| n.to_string()).collect();
    for e in fs::read_dir(paths.config.join("agents")).into_iter().flatten().flatten() {
        if let Some(n) = e.file_name().to_str().and_then(|n| n.strip_suffix(".toml")) {
            names.push(n.to_owned());
        }
    }
    names.sort();
    names.dedup();
    names
}

pub fn exists(paths: &Paths, name: &str) -> bool {
    names(paths).iter().any(|n| n == name)
}

pub fn load(paths: &Paths, name: &str) -> Result<Agent> {
    let names = names(paths);
    if !names.iter().any(|n| n == name) {
        bail!("unknown agent {name:?}. Known: {}", names.join(", "));
    }
    let path = paths.config.join("agents").join(format!("{name}.toml"));
    if path.exists() {
        let text = fs::read_to_string(&path).with_context(|| path.display().to_string())?;
        return parse(name, &text).with_context(|| path.display().to_string());
    }
    let (_, text) = BUILT_IN.iter().find(|(n, _)| *n == name).context("no such agent")?;
    parse(name, text)
}

fn escape(s: &str) -> String {
    let quoted = serde_json::to_string(s).expect("strings serialize");
    quoted[1..quoted.len() - 1].to_owned()
}

impl Agent {
    pub fn file_specs(&self, sandbox: &str, workspace: &str) -> Vec<FileSpec> {
        let mut out: Vec<FileSpec> = Vec::new();
        for f in &self.files {
            out.push(FileSpec {
                path: f.path.clone(),
                content: f.content.replace("${WORKSPACE}", &escape(workspace)),
                mode: 0o600,
                user: true,
                action: f.action,
            });
        }
        if let Some(path) = &self.notes {
            out.push(FileSpec {
                path: path.clone(),
                content: NOTES.replace("${NAME}", sandbox),
                mode: 0o644,
                user: path.starts_with('~'),
                action: FileAction::Create,
            });
        }
        out
    }

    pub fn argv(&self, safe: bool, extra: &[String]) -> Vec<String> {
        let mut argv = self.command.clone();
        if !safe {
            argv.extend(self.unattended.iter().cloned());
        }
        argv.extend(extra.iter().cloned());
        argv
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_agents_are_valid() {
        for (name, text) in BUILT_IN {
            let a = parse(name, text).unwrap();
            for f in a.file_specs("box", "/home/me/a \"b\"\\c") {
                if f.action == FileAction::MergeJson {
                    serde_json::from_str::<serde_json::Value>(&f.content).unwrap();
                } else if f.path.ends_with(".toml") {
                    toml::from_str::<toml::Table>(&f.content).unwrap();
                }
                assert!(!f.content.contains("${"));
            }
        }
    }

    #[test]
    fn safe_mode_keeps_prompts() {
        let agent = |name: &str| {
            let (_, text) = BUILT_IN.iter().find(|(n, _)| *n == name).unwrap();
            parse(name, text).unwrap()
        };
        let a = agent("claude");
        assert_eq!(a.argv(true, &["-c".into()]), ["claude", "-c"]);
        assert_eq!(a.argv(false, &[]), ["claude", "--dangerously-skip-permissions"]);
        let a = agent("opencode");
        assert!(a.unattended_env.contains_key("OPENCODE_PERMISSION"));
        assert!(a.env.contains_key("OPENCODE_DISABLE_AUTOUPDATE"));
    }

    #[cfg(unix)]
    #[test]
    fn antigravity_uses_a_key_only_if_there_is_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("banka-agy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("agy"), "#!/bin/sh\nprintf '%s|' \"$@\"\n").unwrap();
        fs::set_permissions(dir.join("agy"), fs::Permissions::from_mode(0o755)).unwrap();
        let (_, text) = BUILT_IN.iter().find(|(n, _)| *n == "antigravity").unwrap();
        let argv = parse("antigravity", text).unwrap().argv(false, &["-p".into(), "a b".into()]);
        let run = |key: &str| {
            let mut c = std::process::Command::new(&argv[0]);
            c.args(&argv[1..]).env("PATH", format!("{}:/usr/bin:/bin", dir.display()));
            String::from_utf8(c.env("GEMINI_API_KEY", key).output().unwrap().stdout).unwrap()
        };
        assert_eq!(run(""), "--dangerously-skip-permissions|-p|a b|");
        let settings = r#"--settings|{"modelProvider":"gemini"}|"#;
        assert_eq!(run("AIza"), format!("{settings}--dangerously-skip-permissions|-p|a b|"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
