use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use banka_net::http::{PlaceholderInterceptor, Secret};
use banka_net::{Ca, GatewayConfig, Link, PolicyConfig, PolicyEvent, PolicyHandle, ProxyConfig};
use tokio::io::unix::AsyncFd;

const VNET_HDR: usize = 10;
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

struct Tap {
    fd: AsyncFd<File>,
    buf: Vec<u8>,
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

impl Tap {
    fn open(name: &str) -> io::Result<Self> {
        let file =
            OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open("/dev/net/tun")?;
        // SAFETY: `ifreq` is plain data, all-zero is a valid value.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (d, s) in req.ifr_name.iter_mut().zip(name.bytes().take(libc::IFNAMSIZ - 1)) {
            *d = s as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as i16;
        // SAFETY: the descriptor is open and `req` outlives the call.
        check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) })?;
        let offload = libc::TUN_F_CSUM | libc::TUN_F_TSO4;
        // SAFETY: TUNSETOFFLOAD takes its argument by value.
        check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETOFFLOAD, offload as libc::c_ulong) })?;
        // SAFETY: `file` owns its descriptor and is not replaced while registered.
        let fd = unsafe { AsyncFd::register(file) }?;
        Ok(Self { fd, buf: vec![0; VNET_HDR + 14 + 65536] })
    }
}

impl Link for Tap {
    fn poll_recv(&mut self, cx: &mut Context<'_>, f: &mut dyn FnMut(&[u8])) -> Poll<()> {
        loop {
            let Ok(mut guard) = ready!(self.fd.poll_read_ready(cx)) else {
                return Poll::Pending;
            };
            match guard.try_io(|fd| fd.get_ref().read(&mut self.buf)) {
                Ok(Ok(n)) if n > VNET_HDR => {
                    f(&self.buf[VNET_HDR..n]);
                    return Poll::Ready(());
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    eprintln!("tap: {e}");
                    return Poll::Pending;
                }
                Err(_would_block) => {}
            }
        }
    }

    fn try_send(&mut self, frame: &[u8]) -> bool {
        let mut hdr = [0u8; VNET_HDR];
        if frame[12..14] == [8, 0] && frame[23] == 6 {
            hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            hdr[6..8].copy_from_slice(&34u16.to_le_bytes());
            hdr[8..10].copy_from_slice(&16u16.to_le_bytes());
        }
        let iov = [
            libc::iovec { iov_base: hdr.as_mut_ptr().cast(), iov_len: hdr.len() },
            libc::iovec { iov_base: frame.as_ptr().cast_mut().cast(), iov_len: frame.len() },
        ];
        // SAFETY: both buffers are valid for the duration of the call and only read from.
        let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
        n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match ready!(self.fd.poll_write_ready(cx)) {
            Ok(mut g) => g.clear_ready(),
            Err(e) => eprintln!("tap: {e}"),
        }
        Poll::Ready(())
    }

    fn flush(&mut self) {}
}

fn ip(args: &str) -> io::Result<()> {
    let status = Command::new("ip").args(args.split_whitespace()).status()?;
    if status.success() { Ok(()) } else { Err(io::Error::other(format!("ip {args}: {status}"))) }
}

struct Stderr;

impl tracing::Subscriber for Stderr {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        m.target().starts_with("banka_net")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        struct V(String);
        impl tracing::field::Visit for V {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                self.0.push_str(&format!(" {}={v:?}", f.name()));
            }
        }
        let mut v = V(String::new());
        e.record(&mut v);
        eprintln!("{} {}{}", e.metadata().level(), e.metadata().target(), v.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

pub fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut netns = None;
    let mut policy = PolicyConfig::default();
    let mut cfg = GatewayConfig::default();
    let mut secrets = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--verbose" {
            tracing::subscriber::set_global_default(Stderr)?;
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
        match arg.as_str() {
            "--netns" => netns = Some(value),
            "--preset" => policy.preset = value.parse()?,
            "--allow" => policy.allow.push(value.parse()?),
            "--deny" => policy.deny.push(value.parse()?),
            "--mtu" => cfg.mtu = value.parse()?,
            "--dns" => cfg.dns.servers.get_or_insert_default().push(value.parse()?),
            "--proxy" if value == "env" => cfg.proxy = ProxyConfig::from_env(),
            "--proxy" => cfg.proxy.all = Some(value.parse()?),
            "--http-proxy" => cfg.proxy.http = Some(value.parse()?),
            "--sniff" => cfg.sniff_ports.push(value.parse()?),
            "--ca-dir" => cfg.ca = Some(Arc::new(Ca::load_or_create(value.as_ref())?)),
            "--secret" => {
                let mut p = value.splitn(3, '=');
                let (Some(host), Some(mark), Some(real)) = (p.next(), p.next(), p.next()) else {
                    return Err("--secret host=placeholder=value".into());
                };
                secrets.push(Secret::fixed(host, mark, vec![host.parse()?], real.into())?);
            }
            _ => return Err(format!("unknown option {arg}").into()),
        }
    }
    let netns = netns.ok_or("--netns is required")?;
    if !secrets.is_empty() {
        cfg.interceptor =
            Some(Rc::new(PlaceholderInterceptor::new(secrets).with_ports(cfg.sniff_ports.clone())));
    }
    cfg.policy = PolicyHandle::new(policy);
    cfg.events = Some(Rc::new(|e: &PolicyEvent| {
        let verdict = if e.allow { "allow" } else { "DENY " };
        eprintln!("{verdict} {:?} {}:{} x{} - {}", e.protocol, e.host, e.port, e.count, e.reason);
    }));

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let name = format!("tap{}", std::process::id() % 100_000);
        let tap = Tap::open(&name)?;
        ip(&format!("link set {name} netns {netns}"))?;
        ip(&format!("-n {netns} link set {name} name eth0 mtu {} up", cfg.mtu))?;
        ip(&format!("-n {netns} link set lo up"))?;
        ip(&format!("-n {netns} addr add {}/30 dev eth0", cfg.guest_ip))?;
        ip(&format!("-n {netns} route add default via {}", cfg.gateway_ip))?;
        eprintln!("ready");
        let stats = cfg.stats.clone();
        let stop = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        banka_net::run(tap, cfg, stop).await?;
        eprintln!("{:#?}", stats.snapshot());
        Ok(())
    })
}
