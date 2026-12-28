use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;

use banka_proto::GuestConfig;

use crate::sys::{Context, Result, check, socket, warn};

fn sockaddr(ip: [u8; 4]) -> libc::sockaddr {
    let a = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: 0,
        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
        sin_zero: [0; 8],
    };
    // SAFETY: both are plain 16-byte structs; this is how the C API works.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(a) }
}

fn ifreq(name: &str) -> libc::ifreq {
    // SAFETY: all-zero is a valid ifreq.
    let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, s) in r.ifr_name.iter_mut().zip(name.bytes()) {
        *d = s as _;
    }
    r
}

pub fn setup(config: &GuestConfig) -> Result<()> {
    let sock = socket(libc::AF_INET, libc::SOCK_DGRAM).context("socket")?;
    let ioctl = |what: &str, req: libc::c_ulong, arg: *const libc::c_void| {
        // SAFETY: every request below gets a pointer to the struct it expects.
        check(unsafe { libc::ioctl(sock.as_raw_fd(), req as _, arg) }).map(drop).context(what)
    };
    let up = |name: &str| {
        let mut r = ifreq(name);
        r.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as i16;
        ioctl(name, libc::SIOCSIFFLAGS as _, (&raw const r).cast())
    };
    up("lo")?;

    let _ = fs::create_dir_all("/etc");
    let _ = fs::remove_file("/etc/resolv.conf");
    let write = |path: &str, text: &str| {
        if let Err(e) = fs::write(path, text) {
            warn(format!("cannot write {path}: {e}"));
        }
    };
    let host = &config.hostname;
    let mut hosts = format!("127.0.0.1 localhost {host}\n::1 localhost ip6-localhost\n");
    if let Some(net) = &config.net {
        let mut r = ifreq("eth0");
        r.ifr_ifru.ifru_addr = sockaddr(net.address);
        ioctl("set address", libc::SIOCSIFADDR as _, (&raw const r).cast())?;
        let mask = u32::MAX.checked_shl(32 - u32::from(net.prefix)).unwrap_or(0);
        r.ifr_ifru.ifru_netmask = sockaddr(mask.to_be_bytes());
        ioctl("set netmask", libc::SIOCSIFNETMASK as _, (&raw const r).cast())?;
        up("eth0")?;
        // SAFETY: all-zero is a valid rtentry.
        let mut route: libc::rtentry = unsafe { std::mem::zeroed() };
        route.rt_dst = sockaddr([0; 4]);
        route.rt_genmask = sockaddr([0; 4]);
        route.rt_gateway = sockaddr(net.gateway);
        route.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
        ioctl("set default route", libc::SIOCADDRT as _, (&raw const route).cast())?;
        let [a, b, c, d] = net.gateway;
        let text = format!("nameserver {a}.{b}.{c}.{d}\noptions timeout:5 attempts:2\n");
        write("/etc/resolv.conf", &text);
        for (ip, name) in &net.hosts {
            hosts.push_str(&format!("{ip} {name}\n"));
        }
    }
    write("/etc/hosts", &hosts);
    write("/etc/hostname", &format!("{host}\n"));
    if !Path::new("/etc/nsswitch.conf").exists() {
        write("/etc/nsswitch.conf", "hosts: files dns\n");
    }
    Ok(())
}
