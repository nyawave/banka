use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    TargetArch, sock_filter,
};

use super::Allowed;

const LANDLOCK: ABI = ABI::V6;

const SYSTEM: &[&str] = &[
    "/etc",
    "/usr",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/systemd/resolve",
    "/run/resolvconf",
    "/run/NetworkManager",
    "/run/nscd",
    "/var/lib/sss",
    "/var/lib/ca-certificates",
    "/proc/self",
    "/sys/devices/system/cpu",
    "/mnt/wsl",
    "/dev/urandom",
    "/dev/null",
];

fn restrict_files(allowed: &Allowed) -> Result<RulesetStatus> {
    let read = AccessFs::from_read(LANDLOCK);
    let all = AccessFs::from_all(LANDLOCK);
    let mut rules = Ruleset::default().handle_access(all)?.scope(Scope::from_all(LANDLOCK))?.create()?;
    let system = SYSTEM.iter().map(Path::new);
    let entries = system.chain(allowed.read.iter().map(PathBuf::as_path)).map(|p| (p, read));
    let devices = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev;
    let entries = entries.chain(allowed.write.iter().map(|p| (p.as_path(), all)));
    for (path, access) in entries.chain([(Path::new("/dev/kvm"), devices)]) {
        let Ok(fd) = PathFd::new(path) else { continue };
        let access = if path.is_dir() { access } else { access & AccessFs::from_file(LANDLOCK) };
        rules = rules.add_rule(PathBeneath::new(fd, access))?;
    }
    Ok(rules.restrict_self()?.ruleset)
}

#[rustfmt::skip]
const DENIED: &[libc::c_long] = &[
    libc::SYS_execve, libc::SYS_execveat, libc::SYS_fork, libc::SYS_vfork,
    libc::SYS_ptrace, libc::SYS_process_vm_readv, libc::SYS_process_vm_writev, libc::SYS_pidfd_getfd, libc::SYS_kcmp,
    libc::SYS_mount, libc::SYS_umount2, libc::SYS_move_mount, libc::SYS_open_tree, libc::SYS_fsopen, libc::SYS_fsmount,
    libc::SYS_fsconfig, libc::SYS_fspick, libc::SYS_mount_setattr, libc::SYS_pivot_root, libc::SYS_chroot,
    libc::SYS_setns, 
    libc::SYS_init_module, libc::SYS_finit_module, libc::SYS_delete_module, libc::SYS_kexec_load, libc::SYS_kexec_file_load,
    libc::SYS_bpf, libc::SYS_perf_event_open, libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup, libc::SYS_io_uring_enter, libc::SYS_io_uring_register,
    libc::SYS_add_key, libc::SYS_request_key, libc::SYS_keyctl,
    libc::SYS_open_by_handle_at, libc::SYS_name_to_handle_at,
    libc::SYS_swapon, libc::SYS_swapoff, libc::SYS_reboot, libc::SYS_acct, libc::SYS_quotactl,
    libc::SYS_iopl, libc::SYS_ioperm, libc::SYS_personality, libc::SYS_settimeofday, libc::SYS_clock_settime,
];

fn filter(rules: BTreeMap<i64, Vec<SeccompRule>>, errno: i32) -> Result<BpfProgram> {
    let action = SeccompAction::Errno(errno as u32);
    let f = SeccompFilter::new(rules, SeccompAction::Allow, action, TargetArch::x86_64)?;
    Ok(f.try_into()?)
}

/// Denies system calls of the x32 ABI. They have numbers of their own, which the other filters
/// would let pass.
fn no_x32() -> [sock_filter; 4] {
    const X32: u32 = 0x4000_0000;
    let op = |code: u32, jt, jf, k| sock_filter { code: code as u16, jt, jf, k };
    [
        op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
        op(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, 0, 1, X32),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]
}

fn restrict_syscalls() -> Result<()> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = DENIED.iter().map(|n| (*n, vec![])).collect();
    let thread = libc::CLONE_THREAD as u64;
    let not_thread = SeccompCondition::new(0, SeccompCmpArgLen::Qword, SeccompCmpOp::MaskedEq(thread), 0)?;
    rules.insert(libc::SYS_clone, vec![SeccompRule::new(vec![not_thread])?]);
    // The file server's threads each need a umask of their own.
    let not_fs = SeccompCondition::new(0, SeccompCmpArgLen::Qword, SeccompCmpOp::Ne, libc::CLONE_FS as u64)?;
    rules.insert(libc::SYS_unshare, vec![SeccompRule::new(vec![not_fs])?]);
    // Landlock does not cover connections to the sockets of other programs, such as the desktop's
    // message bus or an SSH agent.
    let dword = SeccompCmpArgLen::Dword;
    let unix = SeccompCondition::new(0, dword.clone(), SeccompCmpOp::Eq, libc::AF_UNIX as u64)?;
    rules.insert(libc::SYS_socket, vec![SeccompRule::new(vec![unix])?]);
    // tokio needs a pair of streams for signals. Datagram sockets could be connected again.
    let mut not_stream = Vec::new();
    for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW, libc::SOCK_SEQPACKET] {
        let c = SeccompCondition::new(1, dword.clone(), SeccompCmpOp::MaskedEq(0xf), kind as u64)?;
        not_stream.push(SeccompRule::new(vec![c])?);
    }
    rules.insert(libc::SYS_socketpair, not_stream);
    seccompiler::apply_filter(&filter(rules, libc::EPERM)?)?;
    // Its flags are out of a filter's reach. libc falls back to clone.
    let clone3 = BTreeMap::from([(libc::SYS_clone3, vec![])]);
    seccompiler::apply_filter(&filter(clone3, libc::ENOSYS)?)?;
    seccompiler::apply_filter(&no_x32())?;
    Ok(())
}

/// Must be called while the process has only one thread.
pub fn apply(allowed: &Allowed) -> Result<()> {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: valid struct.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    if landlock_version() == 1 {
        tracing::warn!("this kernel's Landlock is too old; files are not protected twice");
        return restrict_syscalls().context("seccomp");
    }
    match restrict_files(allowed).context("landlock")? {
        RulesetStatus::NotEnforced => {
            tracing::warn!("this kernel has no Landlock; files are not protected twice")
        }
        status => tracing::debug!("landlock: {status:?}"),
    }
    restrict_syscalls().context("seccomp")
}

fn landlock_version() -> i64 {
    // SAFETY: asks for the version, no pointers involved.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<u8>(), 0usize, 1u32) }
}

pub fn seal() {}

pub fn report() -> (Option<bool>, &'static str, String) {
    match landlock_version() {
        1 => (None, "Landlock", "too old, needs Linux 5.19; sandboxes have one wall less".into()),
        v if v > 0 => (Some(true), "Landlock", format!("version {v}")),
        _ => (None, "Landlock", "not available; sandboxes have one wall less".into()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

    use super::*;

    #[test]
    fn walls_hold() {
        let dir = std::env::temp_dir().join(format!("banka-confine-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("in")).unwrap();
        std::fs::create_dir_all(dir.join("read")).unwrap();
        std::fs::write(dir.join("read/file"), "x").unwrap();
        std::fs::write(dir.join("out"), "x").unwrap();
        std::fs::write(dir.join("log"), "x").unwrap();
        let listener = UnixListener::bind(dir.join("socket")).unwrap();
        // SAFETY: the child only runs the checks below and leaves without unwinding.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let run = || {
                let write = vec![dir.join("in"), dir.join("log")];
                apply(&Allowed { write, read: vec![dir.join("read")] }).ok()?;
                std::thread::spawn(|| ()).join().ok()?;
                std::fs::write(dir.join("in/file"), "x").ok()?;
                std::fs::rename(dir.join("in/file"), dir.join("in/new")).ok()?;
                let blocked = landlock_version() <= 0 || {
                    std::fs::write(dir.join("log"), "").ok()?;
                    std::fs::read(dir.join("read/file")).ok()?;
                    std::fs::read(dir.join("out")).is_err()
                        && std::fs::write(dir.join("read/file"), "").is_err()
                        && std::fs::rename(dir.join("log"), dir.join("in/log")).is_err()
                };
                let denied = |r: std::io::Result<()>| r.is_err_and(|e| e.raw_os_error() == Some(libc::EPERM));
                let connected = UnixStream::connect(dir.join("socket")).map(drop);
                let pair = UnixDatagram::pair().map(drop);
                // SAFETY: getpid as x32 has it, without arguments.
                let x32 = match unsafe { libc::syscall(0x4000_0000 | libc::SYS_getpid) } {
                    -1 => Err(std::io::Error::last_os_error()),
                    _ => Ok(()),
                };
                if !denied(connected) || !denied(pair) || !denied(x32) {
                    return None;
                }
                listener.set_nonblocking(true).ok()?;
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
                rt.block_on(async {
                    tokio::net::UnixListener::from_std(listener.try_clone()?)?;
                    let _signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.map(drop)
                })
                .ok()?;
                // SAFETY: plain syscall, denied before it reads its arguments.
                let exec = unsafe { libc::execv(c"/bin/true".as_ptr(), std::ptr::null()) };
                let child = std::process::Command::new("/bin/true").status().is_err();
                (blocked && exec == -1 && child).then_some(())
            };
            // SAFETY: ends the child.
            unsafe { libc::_exit(if run().is_some() { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: valid pointer.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(status, 0);
    }
}
