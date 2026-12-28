use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use banka_proto::{CONFIG_PATH, FS_TAG, GuestConfig, LAYER_DIR, Mount, Root};

use crate::accounts::{self, Account};
use crate::sys::{self, Context, Error, Result, check, mount};
use crate::{files, net};

const NEW_ROOT: &str = "/root";
const SHARES: &str = "/run/banka/shares";
pub const DATA: &str = "/run/banka/data";
pub const CHATS: &str = "/run/banka/chats";
const REPLACED: &str = "/run/banka/replaced";

pub struct System {
    pub config: GuestConfig,
    pub user: Account,
    pub logs: PathBuf,
}

const NOSUID: libc::c_ulong = libc::MS_NOSUID;
const NODEV: libc::c_ulong = libc::MS_NODEV;
const NOEXEC: libc::c_ulong = libc::MS_NOEXEC;

fn mkdir(path: &str) -> Result<()> {
    fs::create_dir_all(path).context(path)
}

fn mkdir_mode(path: &str, mode: u32) -> Result<()> {
    mkdir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).context(path)
}

fn mount_root(root: &Root) -> Result<()> {
    mkdir("/disks/base")?;
    mount(&root.base, "/disks/base", "erofs", libc::MS_RDONLY | libc::MS_NOATIME, "")?;
    let mut lower = vec!["/disks/base".to_owned()];
    for (i, dev) in root.layers.iter().enumerate() {
        let at = format!("/disks/{i}");
        mkdir(&at)?;
        mount(dev, &at, "ext4", libc::MS_RDONLY | libc::MS_NOATIME, "noload")?;
        lower.push(format!("{at}/{LAYER_DIR}"));
    }
    lower.reverse(); // topmost first
    mkdir("/disks/data")?;
    mount(&root.data, "/disks/data", "ext4", libc::MS_NOATIME, "discard,noinit_itable")?;
    let upper = format!("/disks/data/{LAYER_DIR}");
    mkdir_mode(&upper, 0o755)?;
    mkdir("/disks/data/work")?;
    let options = format!(
        "lowerdir={},upperdir={upper},workdir=/disks/data/work,redirect_dir=on,metacopy=on,xino=auto",
        lower.join(":")
    );
    mkdir(NEW_ROOT)?;
    mount("root", NEW_ROOT, "overlay", libc::MS_NOATIME, &options)
}

fn switch_root() -> Result<()> {
    // The initramfs is a ramfs: what we do not delete stays in memory. The running init
    // keeps its own pages.
    for f in ["/init", CONFIG_PATH] {
        let _ = fs::remove_file(f);
    }
    std::env::set_current_dir(NEW_ROOT).context("chdir to the new root")?;
    mount(".", "/", "", libc::MS_MOVE, "")?;
    // SAFETY: valid C string.
    check(unsafe { libc::chroot(c".".as_ptr()) }).context("chroot")?;
    std::env::set_current_dir("/").context("chdir")
}

fn make_reachable(target: &Path, root: &Path) -> Result<()> {
    let Some(parent) = target.parent() else { return Ok(()) };
    let parent = fs::canonicalize(parent).context(parent.display())?;
    let device = fs::metadata(root).context(root.display())?.dev();
    for dir in parent.ancestors().take_while(|d| d.starts_with(root)) {
        let meta = fs::metadata(dir).context(dir.display())?;
        if meta.dev() == device && meta.mode() & 0o001 == 0 {
            let mode = fs::Permissions::from_mode(meta.mode() & 0o7777 | 0o111);
            fs::set_permissions(dir, mode).context(dir.display())?;
        }
    }
    Ok(())
}

fn make_target(target: &str, is_dir: bool, user: &Account) -> Result<()> {
    let path = Path::new(target);
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(Error(format!("bad mount target {target:?}")));
    }
    let owner = (user.uid, user.gid);
    if is_dir {
        files::create_dirs(path, owner)?;
    } else {
        path.parent().map_or(Ok(()), |p| files::create_dirs(p, owner))?;
        if !path.exists() {
            fs::write(path, b"").context(target)?;
        }
    }
    make_reachable(path, Path::new("/"))
}

fn mount_share(m: &Mount, user: &Account) -> Result<()> {
    let source = format!("{SHARES}/{}", m.share);
    let is_dir = fs::symlink_metadata(&source).context(&source)?.is_dir();
    make_target(&m.target, is_dir, user)?;
    mount(&source, &m.target, "", libc::MS_BIND, "")?;
    if m.read_only {
        let flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | NOSUID | NODEV;
        mount("", &m.target, "", flags, "")?;
    }
    Ok(())
}

fn mount_shares(config: &GuestConfig, user: &Account) {
    if config.mounts.is_empty() {
        return;
    }
    let all =
        mkdir(SHARES).and_then(|()| mount(FS_TAG, SHARES, "virtiofs", NOSUID | NODEV | libc::MS_NOATIME, ""));
    if let Err(e) = all {
        return sys::warn(format!("shared directories are not available: {e}"));
    }
    for m in &config.mounts {
        if let Err(e) = mount_share(m, user) {
            sys::warn(format!("{} is not shared with the sandbox: {e}", m.target));
        }
    }
}

fn mount_private(target: &str, user: &Account) -> Result<()> {
    let name: String = target.trim_matches('/').replace('%', "%25").replace('/', "%2F");
    let source = format!("{DATA}/private/{name}");
    if !Path::new(&source).exists() {
        mkdir(&source)?;
        sys::chown(Path::new(&source), user.uid, user.gid).context(&source)?;
    }
    make_target(target, true, user)?;
    mount(&source, target, "", libc::MS_BIND, "")
}

fn mount_chats(device: &str, dirs: &[String], user: &Account) -> Result<()> {
    mkdir(CHATS)?;
    let flags = NOSUID | NODEV | libc::MS_NOATIME;
    mount(device, CHATS, "ext4", flags, "discard,noinit_itable").inspect_err(|_| {
        let _ = fs::remove_dir(CHATS);
    })?;
    for dir in dirs {
        let source = format!("{CHATS}/{}", dir.trim_matches(['~', '/']).replace('/', "%2F"));
        if !Path::new(&source).exists() {
            mkdir_mode(&source, 0o700)?;
            sys::chown(Path::new(&source), user.uid, user.gid).context(&source)?;
        }
        let target = files::expand(dir, user);
        let target = target.to_str().ok_or_else(|| Error(format!("bad directory {dir:?}")))?;
        make_target(target, true, user)?;
        mount(&source, target, "", libc::MS_BIND, "")?;
    }
    Ok(())
}

fn mount_replaced(files: &[(String, String)]) -> Result<()> {
    for (i, (target, content)) in files.iter().enumerate() {
        let source = format!("{REPLACED}/{i}");
        mkdir(REPLACED)?;
        fs::write(&source, content).context(&source)?;
        mount(&source, target, "", libc::MS_BIND, "")?;
        mount("", target, "", libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | NOSUID | NODEV, "")?;
    }
    Ok(())
}

fn mount_docker(dir: &str) -> Result<()> {
    let (source, target) = (format!("{DATA}/{dir}"), format!("/var/lib/{dir}"));
    mkdir_mode(&source, 0o711)?;
    mkdir(&target)?;
    mount(&source, &target, "", libc::MS_BIND, "")
}

fn mount_system() {
    for (source, target, kind, flags, data) in [
        ("tmpfs", "/dev/shm", "tmpfs", NOSUID | NODEV, "mode=1777"),
        ("devpts", "/dev/pts", "devpts", NOSUID | NOEXEC, "mode=620,gid=5,ptmxmode=666"),
        ("mqueue", "/dev/mqueue", "mqueue", NOSUID | NODEV | NOEXEC, ""),
        ("cgroup2", "/sys/fs/cgroup", "cgroup2", NOSUID | NODEV | NOEXEC, "nsdelegate"),
    ] {
        warn_about(mkdir(target).and_then(|()| mount(source, target, kind, flags, data)));
    }
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        let _ = symlink(target, link);
    }
    let _ = fs::set_permissions("/dev/ptmx", fs::Permissions::from_mode(0o666));
    let _ = fs::set_permissions("/dev/fuse", fs::Permissions::from_mode(0o666));
    // Docker keeps its data on overlayfs of its own, which cannot be stacked on ours.
    for dir in ["docker", "containerd"] {
        warn_about(mount_docker(dir));
    }
    for (key, value) in [
        ("kernel/printk", "3 4 1 3"),
        ("fs/inotify/max_user_watches", "1048576"),
        ("fs/inotify/max_user_instances", "8192"),
        ("fs/file-max", "1048576"),
        ("vm/max_map_count", "1048576"),
        ("net/ipv4/ping_group_range", "0 2147483647"),
        ("net/ipv4/ip_unprivileged_port_start", "0"),
        ("kernel/unprivileged_bpf_disabled", "2"),
        ("kernel/core_pattern", "core"),
    ] {
        let _ = fs::write(format!("/proc/sys/{key}"), value);
    }
}

fn warn_about(result: Result<()>) {
    if let Err(e) = result {
        sys::warn(e);
    }
}

pub fn boot() -> Result<System> {
    for (source, target, kind, flags) in [
        ("proc", "/proc", "proc", NOSUID | NODEV | NOEXEC),
        ("sysfs", "/sys", "sysfs", NOSUID | NODEV | NOEXEC),
        ("devtmpfs", "/dev", "devtmpfs", NOSUID),
    ] {
        mkdir(target)?;
        mount(source, target, kind, flags, "")?;
    }
    let text = fs::read_to_string(CONFIG_PATH).context(CONFIG_PATH)?;
    let config: GuestConfig = serde_json::from_str(&text).context(CONFIG_PATH)?;
    if config.time_ns != 0 {
        warn_about(sys::set_time(config.time_ns).context("set clock"));
    }

    mount_root(&config.root)?;
    for dir in ["proc", "sys", "dev", "run"] {
        mkdir(&format!("{NEW_ROOT}/{dir}"))?;
    }
    let run = format!("{NEW_ROOT}/run");
    mount("tmpfs", &run, "tmpfs", NOSUID | NODEV, "mode=755")?;
    mkdir_mode(&format!("{NEW_ROOT}/run/banka"), 0o700)?;
    let data = format!("{NEW_ROOT}{DATA}");
    mkdir(&data)?;
    mount("/disks/data", &data, "", libc::MS_BIND, "")?;
    for dir in ["proc", "sys", "dev"] {
        mount(&format!("/{dir}"), &format!("{NEW_ROOT}/{dir}"), "", libc::MS_MOVE, "")?;
    }
    switch_root()?;
    mount_system();

    // SAFETY: valid pointer and length.
    let r = unsafe {
        libc::umask(0o022);
        libc::sethostname(config.hostname.as_ptr().cast(), config.hostname.len())
    };
    warn_about(check(r).map(drop).context("sethostname"));
    raise_limits();
    net::setup(&config)?;
    let user = accounts::ensure_user(&config.user).or_else(|e| {
        sys::warn(e);
        accounts::lookup(&config.user.uid.to_string())
    })?;
    mount_shares(&config, &user);
    for dir in &config.private_dirs {
        if let Err(e) = mount_private(dir, &user) {
            sys::warn(format!("{dir} is not kept private: {e}"));
        }
    }
    if let Some(device) = &config.root.chats {
        warn_about(mount_chats(device, &config.chat_dirs, &user).context("chats are not kept"));
    }
    warn_about(mount_replaced(&config.replaced));
    for f in &config.files {
        if let Err(e) = files::apply(f, &user) {
            sys::warn(format!("cannot write {}: {e}", f.path));
        }
    }
    Ok(System { config, user, logs: "/var/log/banka".into() })
}

fn raise_limits() {
    let l = libc::rlimit { rlim_cur: 1 << 20, rlim_max: 1 << 20 };
    let unlimited = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    // SAFETY: valid structs.
    unsafe {
        libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        libc::setrlimit(libc::RLIMIT_NPROC, &unlimited);
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_points_can_be_reached() {
        let dir = std::env::temp_dir().join(format!("banka-boot-{}", std::process::id()));
        fs::create_dir_all(dir.join("root/a/b")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        let mode = |p: &str| fs::metadata(dir.join(p)).unwrap().mode() & 0o7777;
        for (p, m) in [("root/a/b", 0o700), ("root/a", 0o1750), ("root", 0o700), ("", 0o700)] {
            fs::set_permissions(dir.join(p), fs::Permissions::from_mode(m)).unwrap();
        }
        symlink("root/a", dir.join("link")).unwrap();
        make_reachable(&dir.join("link/b"), &dir.join("root")).ok().unwrap();
        assert_eq!((mode("root"), mode("root/a")), (0o711, 0o1751));
        assert_eq!((mode("root/a/b"), mode("")), (0o700, 0o700));
        fs::remove_dir_all(dir).unwrap();
    }
}
