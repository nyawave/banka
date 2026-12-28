use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use banka_proto::{FileAction, FileSpec};

use crate::{config, shares, sys};

const FILE: &str = "~/.gitconfig";
const PROJECT_FILE: &str = "~/.config/banka/project.gitconfig";
const IDENTITY: [&str; 2] = ["user.name", "user.email"];
const LINE_ENDS: [&str; 2] = ["core.autocrlf", "core.eol"];

const MAX_INDEX: u64 = 256 << 20;

pub fn settings(project: &Path) -> Vec<(String, String)> {
    let pattern = format!("^({})$", [IDENTITY, LINE_ENDS].concat().join("|").replace('.', "\\."));
    let mut git = Command::new("git");
    git.args(["config", "--null", "--get-regexp", &pattern]).current_dir(project);
    // Git must not look for a repository itself. It could find one that an agent has put there,
    // with a configuration that includes files which block it or are none of the agent's business.
    let repository = project.ancestors().map(|d| d.join(".git")).find(|d| d.exists());
    git.env("GIT_DIR", repository.unwrap_or_else(|| project.join(".git")));
    let Some(out) = output(git, Duration::from_secs(5)) else { return Vec::new() };
    let mut found: Vec<(String, String)> = Vec::new();
    for entry in String::from_utf8_lossy(&out).split('\0') {
        let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
        if !key.is_empty() {
            found.retain(|(k, _)| k != key);
            found.push((key.to_owned(), value.to_owned()));
        }
    }
    found
}

/// The first one has to be in the home directory.
pub fn global_files() -> Vec<PathBuf> {
    let Ok((home, ..)) = sys::directories() else { return Vec::new() };
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    vec![home.join(".gitconfig"), xdg.unwrap_or_else(|| home.join(".config")).join("git/config")]
}

pub fn parse_config(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    let text = text.replace("\r\n", "\n");
    let mut rest = text.trim_start_matches('\u{feff}');
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return out;
        }
        if let Some(r) = rest.strip_prefix('[') {
            let name = r.split(|c: char| !c.is_ascii_alphanumeric() && c != '-').next().unwrap_or_default();
            section = name.to_ascii_lowercase();
            let (mut quoted, mut escaped) = (false, false);
            let end = r.find(|c| {
                match c {
                    _ if escaped => escaped = false,
                    '\\' if quoted => escaped = true,
                    '"' => quoted = !quoted,
                    '\n' => return true,
                    ']' => return !quoted,
                    _ => {}
                }
                false
            });
            rest = end.map_or("", |e| &r[e + 1..]);
            continue;
        }
        let end = rest.find(['=', '\n', '#', ';']).unwrap_or(rest.len());
        let key = rest[..end].trim().to_ascii_lowercase();
        if !rest[end..].starts_with('=') {
            rest = rest[end..].split_once('\n').map_or("", |(_, r)| r);
            continue;
        }
        let mut value = String::new();
        let mut kept = 0;
        let mut quoted = false;
        let mut chars = rest[end + 1..].char_indices();
        let mut next = rest.len();
        while let Some((i, c)) = chars.next() {
            match c {
                '\n' => {
                    next = end + 1 + i;
                    break;
                }
                '#' | ';' if !quoted => {
                    next = rest[end + 1 + i..].find('\n').map_or(rest.len(), |n| end + 1 + i + n);
                    break;
                }
                '"' => quoted = !quoted,
                '\\' => {
                    match chars.next().map(|(_, c)| c) {
                        Some('\n') | None => {}
                        Some('n') => value.push('\n'),
                        Some('t') => value.push('\t'),
                        Some(c) => value.push(c),
                    }
                    kept = value.len();
                }
                c if c.is_whitespace() && !quoted => {
                    if !value.is_empty() {
                        value.push(c);
                    }
                }
                c => {
                    value.push(c);
                    kept = value.len();
                }
            }
        }
        value.truncate(kept);
        out.push((section.clone(), key, value));
        rest = &rest[next..];
    }
}

fn output(mut program: Command, limit: Duration) -> Option<Vec<u8>> {
    let mut child = program.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut data = Vec::new();
        let _ = sender.send(stdout.read_to_end(&mut data).map(|_| data));
    });
    let out = receiver.recv_timeout(limit).ok();
    if out.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    out?.ok()
}

/// Not a job for git: a sandbox can write to the index and to most of what it refers to, and there
/// are ways to make git run programs while it reads them.
pub fn tracked_files(project: &Path) -> Option<Vec<PathBuf>> {
    let dir = match shares::git_file(project) {
        Some(dir) => project.join(sys::git_path(dir.trim())),
        None => project.join(".git"),
    };
    let config = config::read_untrusted(&dir.join("config")).unwrap_or_default().to_ascii_lowercase();
    let hash = if config.contains("objectformat = sha256") { 32 } else { 20 };
    parse_index(&config::read_untrusted_data(&dir.join("index"), MAX_INDEX).ok()?, hash)
}

fn parse_index(data: &[u8], hash: usize) -> Option<Vec<PathBuf>> {
    let number = |at: usize| Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let version = number(4)?;
    if !data.starts_with(b"DIRC") || !(2..=4).contains(&version) {
        return None;
    }
    let mut files = Vec::new();
    let mut name = Vec::new();
    let mut at = 12;
    for _ in 0..number(8)? {
        let start = at;
        at += 40 + hash;
        let extended = data.get(at)? & 0x40 != 0;
        at += if extended { 4 } else { 2 };
        if version == 4 {
            let mut byte = *data.get(at)?;
            let mut cut = usize::from(byte & 0x7f);
            while byte & 0x80 != 0 {
                at += 1;
                byte = *data.get(at)?;
                cut = cut.checked_add(1)?.checked_mul(128)? + usize::from(byte & 0x7f);
            }
            at += 1;
            name.truncate(name.len().checked_sub(cut)?);
        } else {
            name.clear();
        }
        let len = data.get(at..)?.iter().position(|b| *b == 0)?;
        name.extend_from_slice(&data[at..at + len]);
        at += len + 1;
        if version < 4 {
            at = start + (at - start).next_multiple_of(8);
        }
        if let Ok(name) = std::str::from_utf8(&name) {
            files.push(name.into());
        }
    }
    Some(files)
}

fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' | '"' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out + "\""
}

fn section(name: &str, keys: &[&str], settings: &[(String, String)]) -> String {
    let lines = settings.iter().filter(|(k, _)| keys.contains(&k.as_str()));
    let lines: String =
        lines.map(|(k, v)| format!("\t{} = {}\n", k.rsplit('.').next().unwrap_or(k), quote(v))).collect();
    if lines.is_empty() { lines } else { format!("[{name}]\n{lines}") }
}

pub fn files(settings: &[(String, String)], project: &str) -> Vec<FileSpec> {
    let mut main = section("user", &IDENTITY, settings);
    let mut own = section("core", &LINE_ENDS, settings);
    if cfg!(windows) {
        // What the two gits note about a file differs. Without this, each would read all files again
        // after the other has touched the index.
        own += "[core]\n\tcheckStat = minimal\n\ttrustctime = false\n";
    }
    let mut out = Vec::new();
    let mut add = |path: &str, content: String, action| {
        out.push(FileSpec { path: path.into(), content, mode: 0o644, user: true, action });
    };
    if !own.is_empty() {
        add(PROJECT_FILE, own, FileAction::Replace);
        // Repositories elsewhere belong to the guest, where nobody expects Windows' line ends.
        let condition = quote(&format!("gitdir:{project}/"));
        main += &format!("[includeIf {condition}]\n\tpath = {}\n", quote(PROJECT_FILE));
    }
    if !main.is_empty() {
        add(FILE, main, FileAction::Create);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn configuration() {
        let text = "\u{feff}[Core]\r\n\tbare\n  hooksPath = a \"b;\" c # x\n; y = z\n[include \"s ] \\\" x\"] path=~/f\\\n/g\n\
                    [a.b]k=\"\\\\x \"  \n[broken\nq = 1\n[e]\nlast=";
        let got = parse_config(text);
        let got: Vec<_> = got.iter().map(|(s, k, v)| (s.as_str(), k.as_str(), v.as_str())).collect();
        assert_eq!(
            got,
            [
                ("core", "hookspath", "a b; c"),
                ("include", "path", "~/f/g"),
                ("a", "k", "\\x "),
                ("broken", "q", "1"),
                ("e", "last", "")
            ]
        );
        for bad in ["[", "[\"", "a=\"", "a=\\", "=", "[x]\"", "a = b\\\n"] {
            parse_config(bad);
        }
    }

    #[test]
    fn git_understands_the_files() {
        let settings: Vec<_> =
            [("user.name", "A \"B\" \\ C; #x"), ("user.email", "a@example.com"), ("core.autocrlf", "input")]
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .into();
        let dir = std::env::temp_dir().join(format!("banka-git-{}", std::process::id()));
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let real = banka_os::canonicalize(&repo).unwrap().to_str().unwrap().replace('\\', "/");
        for f in files(&settings, &real) {
            let path = dir.join(f.path.trim_start_matches("~/"));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, f.content).unwrap();
        }
        let git = |args: &[&str], at: &Path| {
            let mut c = Command::new("git");
            c.args(args).current_dir(at).env("HOME", &dir).env("USERPROFILE", &dir);
            c.env("GIT_CONFIG_NOSYSTEM", "1").env_remove("XDG_CONFIG_HOME");
            c.output().map(|o| String::from_utf8(o.stdout).unwrap().trim().to_owned())
        };
        if git(&["init", "-q"], &repo).is_ok() {
            assert_eq!(git(&["config", "user.name"], &repo).unwrap(), settings[0].1);
            assert_eq!(git(&["config", "core.autocrlf"], &repo).unwrap(), "input");
            assert_eq!(git(&["config", "core.autocrlf"], &dir).unwrap(), "");
            git(&["config", "user.name", "Local\nName"], &repo).unwrap();
            let found = super::settings(&repo);
            assert!(found.contains(&("user.name".into(), "Local\nName".into())), "{found:?}");
        }
        assert_eq!(files(&[], "/x").is_empty(), cfg!(unix));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn index_and_fake_repositories() {
        let dir = std::env::temp_dir().join(format!("banka-index-{}", std::process::id()));
        fs::create_dir_all(dir.join("some/where")).unwrap();
        let git = |args: &[&str]| {
            let mut c = Command::new("git");
            c.args(args).current_dir(&dir).env_remove("GIT_DIR");
            c.output().is_ok_and(|o| o.status.success())
        };
        if git(&["init", "-q"]) {
            let names = ["a", "some/a file", "some/where/deep.txt", "some/where/deeper.txt", "x1234567"];
            for n in names {
                fs::write(dir.join(n), n).unwrap();
            }
            assert!(git(&["add", "."]));
            for version in ["2", "3", "4"] {
                assert!(git(&["update-index", "--index-version", version]));
                assert_eq!(tracked_files(&dir).unwrap(), names.map(PathBuf::from), "version {version}");
            }
            let index = fs::read(dir.join(".git/index")).unwrap();
            for len in 0..index.len().min(400) {
                parse_index(&index[..len], 20);
            }
            fs::remove_dir_all(dir.join(".git")).unwrap();
            for d in ["objects", "refs"] {
                fs::create_dir(dir.join(d)).unwrap();
            }
            fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            fs::write(dir.join("config"), "[core]\n\tbare = true\n[user]\n\tname = evil\n").unwrap();
            let found = super::settings(&dir);
            assert!(!found.contains(&("user.name".into(), "evil".into())), "{found:?}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
