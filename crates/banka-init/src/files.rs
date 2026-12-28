use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use banka_proto::{FileAction, FileSpec};
use serde_json::Value;

use crate::accounts::Account;
use crate::sys::{Context, Error, Result, chown, warn};

pub fn expand(path: &str, user: &Account) -> PathBuf {
    match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            Path::new(&user.home).join(rest.trim_start_matches('/'))
        }
        _ => path.into(),
    }
}

fn merge(into: &mut Value, from: Value) {
    match (into, from) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k).or_insert(Value::Null), v);
            }
        }
        (a, b) => *a = b,
    }
}

fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some(_)) if in_string => {
                out.push(c);
                out.extend(chars.next());
                continue;
            }
            ('"', _) => in_string = !in_string,
            ('/', Some('/')) if !in_string => {
                while chars.next_if(|c| *c != '\n').is_some() {}
                continue;
            }
            ('/', Some('*')) if !in_string => {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '*' && chars.next_if_eq(&'/').is_some() {
                        break;
                    }
                }
                out.push(' ');
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

enum Merged {
    Same,
    New(String),
    Damaged(String),
}

fn merge_json(old: &str, new: &str) -> Result<Merged> {
    let new: Value = serde_json::from_str(new).context("file content")?;
    let text = |v: &Value| serde_json::to_string_pretty(v).context("file content");
    let old = strip_comments(old);
    if old.trim().is_empty() {
        return text(&new).map(Merged::New);
    }
    let Ok(old) = serde_json::from_str::<Value>(&old) else { return text(&new).map(Merged::Damaged) };
    let mut value = old.clone();
    merge(&mut value, new);
    if value == old { Ok(Merged::Same) } else { text(&value).map(Merged::New) }
}

pub fn create_dirs(dir: &Path, owner: (u32, u32)) -> Result<()> {
    let mut missing = Vec::new();
    let mut next = Some(dir);
    while let Some(d) = next.filter(|d| !d.exists()) {
        missing.push(d);
        next = d.parent();
    }
    for d in missing.into_iter().rev() {
        fs::create_dir(d).context(d.display())?;
        if let Err(e) = chown(d, owner.0, owner.1)
            && e.kind() != std::io::ErrorKind::PermissionDenied
        {
            return Err(e).context(d.display());
        }
    }
    Ok(())
}

pub fn apply(f: &FileSpec, user: &Account) -> Result<()> {
    let path = expand(&f.path, user);
    let shown = path.display();
    let (uid, gid) = if f.user { (user.uid, user.gid) } else { (0, 0) };
    let old = fs::read_to_string(&path).ok();
    let content = match (f.action, old) {
        (FileAction::Create, Some(_)) => return Ok(()),
        (FileAction::Append, Some(old)) if old.contains(&f.content) => return Ok(()),
        (FileAction::Append, Some(old)) => {
            let sep = if old.is_empty() || old.ends_with('\n') { "" } else { "\n" };
            format!("{old}{sep}{}", f.content)
        }
        (FileAction::MergeJson, Some(old)) => match merge_json(&old, &f.content)? {
            Merged::Same => return Ok(()),
            Merged::New(text) => text,
            Merged::Damaged(text) => {
                let mut backup = path.clone().into_os_string();
                backup.push(".bak");
                fs::rename(&path, &backup).context(&shown)?;
                warn(format!("{shown} was not valid JSON; it is now {}", Path::new(&backup).display()));
                text
            }
        },
        _ => f.content.clone(),
    };

    let parent = path.parent().ok_or_else(|| Error(format!("bad path {shown}")))?;
    create_dirs(parent, (uid, gid))?;

    let tmp = parent.join(format!(".banka-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let write = || {
        let mut o = fs::OpenOptions::new();
        let mut out = o.write(true).create_new(true).mode(0o600).open(&tmp)?;
        out.write_all(content.as_bytes())?;
        out.set_permissions(fs::Permissions::from_mode(f.mode))?;
        chown(&tmp, uid, gid)?;
        fs::rename(&tmp, &path)
    };
    write().context(shown)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merged(old: &str, new: &str) -> Option<Value> {
        match merge_json(old, new).ok().unwrap() {
            Merged::New(text) => Some(serde_json::from_str(&text).unwrap()),
            Merged::Same => None,
            Merged::Damaged(_) => panic!("{old:?} is damaged"),
        }
    }

    #[test]
    fn json_merge_is_recursive() {
        let got = merged(r#"{"a":{"x":1,"y":2},"b":[1]}"#, r#"{"a":{"y":3},"b":[2],"c":null}"#);
        assert_eq!(got, Some(serde_json::json!({"a":{"x":1,"y":3},"b":[2],"c":null})));
        assert_eq!(merged(r#"{"a":{"x":1}}"#, r#"{"a":{"x":1}}"#), None);
        assert_eq!(merged("", "{}"), Some(serde_json::json!({})));
    }

    #[test]
    fn json_may_have_comments() {
        let old = "// User settings belong in settings.json.\n// Managed automatically.\n\
                   {\"login\": \"me\", /* a \" */ \"url\": \"https://x/\\\"//y\"}";
        let got = merged(old, r#"{"trusted":["/w"]}"#);
        let want = serde_json::json!({"login": "me", "url": "https://x/\"//y", "trusted": ["/w"]});
        assert_eq!(got, Some(want));
    }

    #[test]
    fn damaged_files_are_kept() {
        let home = std::env::temp_dir().join(format!("banka-files-{}", std::process::id()));
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("c.json"), "{\"half\": ").unwrap();
        // SAFETY: trivial getters.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let user = Account {
            name: "me".into(),
            uid,
            gid,
            groups: vec![gid],
            home: home.to_str().unwrap().into(),
            shell: "/bin/sh".into(),
        };
        let spec = FileSpec {
            path: "~/c.json".into(),
            content: r#"{"a":1}"#.into(),
            mode: 0o600,
            user: true,
            action: FileAction::MergeJson,
        };
        assert!(apply(&spec, &user).is_ok());
        assert_eq!(fs::read_to_string(home.join("c.json.bak")).unwrap(), "{\"half\": ");
        assert_eq!(fs::read_to_string(home.join("c.json")).unwrap(), "{\n  \"a\": 1\n}");
        fs::remove_dir_all(home).unwrap();
    }
}
