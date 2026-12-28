use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use banka_proto::User;

use crate::sys::{Context, Error, Result, chown};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub home: String,
    pub shell: String,
}

fn parse_passwd(passwd: &str) -> impl Iterator<Item = Account> + '_ {
    passwd.lines().filter_map(|l| {
        let mut f = l.split(':');
        let (name, _, uid, gid, _) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
        let (home, shell) = (f.next()?, f.next().unwrap_or(""));
        Some(Account {
            name: name.into(),
            uid: uid.parse().ok()?,
            gid: gid.parse().ok()?,
            groups: Vec::new(),
            home: if home.is_empty() { "/".into() } else { home.into() },
            shell: if shell.is_empty() { "/bin/sh".into() } else { shell.into() },
        })
    })
}

fn parse_group(group: &str) -> impl Iterator<Item = (&str, u32, &str)> {
    group.lines().filter_map(|l| {
        let mut f = l.split(':');
        let (name, _, gid) = (f.next()?, f.next()?, f.next()?);
        Some((name, gid.parse().ok()?, f.next().unwrap_or("")))
    })
}

fn find(passwd: &str, group: &str, who: &str) -> Option<Account> {
    let uid = who.parse::<u32>().ok();
    let mut a = parse_passwd(passwd).find(|a| a.name == who || Some(a.uid) == uid)?;
    a.groups = parse_group(group)
        .filter(|(_, gid, members)| *gid == a.gid || members.split(',').any(|m| m == a.name))
        .map(|(_, gid, _)| gid)
        .collect();
    if !a.groups.contains(&a.gid) {
        a.groups.push(a.gid);
    }
    Some(a)
}

pub fn lookup(who: &str) -> Result<Account> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    if let Some(a) = find(&passwd, &group, who) {
        return Ok(a);
    }
    let id: u32 = match who {
        "root" => 0,
        _ => who.parse().map_err(|_| Error(format!("no user {who:?} in the sandbox")))?,
    };
    Ok(Account {
        name: who.into(),
        uid: id,
        gid: id,
        groups: vec![id],
        home: if id == 0 { "/root".into() } else { "/".into() },
        shell: "/bin/sh".into(),
    })
}

fn append(path: &str, line: &str) -> Result<()> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let sep = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .and_then(|mut f| writeln!(f, "{sep}{line}"))
        .context(path)
}

pub fn ensure_user(user: &User) -> Result<Account> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    if !parse_passwd(&passwd).any(|a| a.uid == user.uid) {
        let taken = parse_passwd(&passwd).any(|a| a.name == user.name);
        let name = if taken { format!("{}{}", user.name, user.uid) } else { user.name.clone() };
        let shell = if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
        if !parse_group(&group).any(|(_, gid, _)| gid == user.gid) {
            append("/etc/group", &format!("{name}:x:{}:", user.gid))?;
        }
        append("/etc/passwd", &format!("{name}:x:{}:{}::/home/{name}:{shell}", user.uid, user.gid))?;
        if Path::new("/etc/shadow").exists() {
            append("/etc/shadow", &format!("{name}:*:20000:0:99999:7:::"))?;
        }
    }
    let account = lookup(&user.uid.to_string())?;
    let home = Path::new(&account.home);
    if !home.exists() {
        fs::create_dir_all(home).context(&account.home)?;
        chown(home, account.uid, account.gid).context(&account.home)?;
    }
    let sudoers = Path::new("/etc/sudoers.d");
    if sudoers.is_dir() && !sudoers.join("banka").exists() {
        let rule = format!("{} ALL=(ALL) NOPASSWD:ALL\n", account.name);
        fs::write(sudoers.join("banka"), rule).context("/etc/sudoers.d/banka")?;
        let mode = fs::Permissions::from_mode(0o440);
        fs::set_permissions(sudoers.join("banka"), mode).context("/etc/sudoers.d/banka")?;
    }
    Ok(account)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_accounts_and_groups() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nbad line\nnode:x:1000:1000::/home/node:\n";
        let group = "root:x:0:\nnode:x:1000:\ndocker:x:999:bob,node\nnodes:x:5:nodejs\n";
        let a = find(passwd, group, "1000").unwrap();
        assert_eq!((a.name.as_str(), a.shell.as_str()), ("node", "/bin/sh"));
        assert_eq!(a.groups, [1000, 999]);
        assert_eq!(find(passwd, group, "root").unwrap().uid, 0);
        assert!(find(passwd, group, "bob").is_none());
    }
}
