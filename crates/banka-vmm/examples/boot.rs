use std::fs::File;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use banka_fs::{DEFAULT_HIDDEN, RuleSet, Rules, Server, ServerConfig, Share};
use banka_proto::{
    CONFIG_PATH, CONTROL_PORT, Exec, FS_TAG, Frame, GuestConfig, Mount, Request, Response, Root,
};
use banka_vmm::{Disk, Vm, VmConfig, VsockHandle, VsockStream, initrd};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn stderr() -> Result<File> {
    #[cfg(unix)]
    let own = std::os::fd::AsFd::as_fd(&std::io::stderr()).try_clone_to_owned()?;
    #[cfg(windows)]
    let own = std::os::windows::io::AsHandle::as_handle(&std::io::stderr()).try_clone_to_owned()?;
    Ok(own.into())
}

async fn request(vsock: &VsockHandle, r: &Request) -> Result<(VsockStream, Response)> {
    let mut s = vsock.connect(CONTROL_PORT).await?;
    s.write_all(&banka_proto::encode(r)?).await?;
    let len = s.read_u32_le().await?;
    let mut buf = vec![0; len as usize];
    s.read_exact(&mut buf).await?;
    Ok((s, serde_json::from_slice(&buf)?))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, init, base, data, share, cpus, memory, command @ ..] = &args[..] else {
        bail!("see the comment at the top of this example");
    };
    let started = Instant::now();
    let kernel = std::fs::read(kernel).context("kernel")?;
    let init = std::fs::read(init).context("init")?;
    let share = PathBuf::from(share).canonicalize()?;
    let config = GuestConfig {
        hostname: "test".into(),
        root: Root { base: "/dev/vda".into(), layers: vec![], data: "/dev/vdb".into(), ..Default::default() },
        mounts: vec![Mount {
            share: "0".into(),
            target: share.to_str().context("path")?.into(),
            read_only: false,
        }],
        ..Default::default()
    };
    let config = serde_json::to_vec(&config)?;
    let initrd = initrd::build(&[("/init", 0o755, &init), (CONFIG_PATH, 0o600, &config)]);
    let hide = DEFAULT_HIDDEN.iter().map(|s| s.to_string()).collect();
    let server = Server::new(ServerConfig {
        shares: vec![Share {
            name: "0".into(),
            path: share.clone(),
            read_only: false,
            rules: Rules::new(&RuleSet { hide, ..Default::default() })?,
        }],
        guest_uid: 1000,
        guest_gid: 1000,
        cache_ttl: Duration::from_secs(1),
    })?;
    let disk = |path: &str, read_only: bool| -> Result<Disk> {
        let file = File::options().read(true).write(!read_only).open(path).context("disk")?;
        Ok(Disk { file, read_only, ignore_flush: true })
    };
    let vm = Vm::start(VmConfig {
        kernel: &kernel,
        initrd: &initrd,
        cmdline: "",
        vcpus: cpus.parse()?,
        memory: memory.parse::<u64>()? << 20,
        disks: vec![disk(base, true)?, disk(data, false)?],
        fs: Some((server, FS_TAG)),
        net: None,
        console: stderr()?,
        verbose_boot: std::env::var_os("VERBOSE").is_some(),
    })?;
    eprintln!("[{:?}] vCPUs running", started.elapsed());
    let mut exit = vm.exit;
    let vsock = VsockHandle::new();
    let driver = vsock.clone().run(vm.vsock);
    let session = async {
        while request(&vsock, &Request::Ping).await.is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        eprintln!("[{:?}] guest is up", started.elapsed());
        let exec = Exec {
            argv: command.to_vec(),
            cwd: Some(share.to_str().context("path")?.into()),
            ..Default::default()
        };
        let (mut s, r) = request(&vsock, &Request::Exec(exec)).await?;
        if let Response::Error { message } = r {
            bail!(message);
        }
        let code = loop {
            let mut h = [0; Frame::HEADER];
            s.read_exact(&mut h).await?;
            let (kind, len) = Frame::parse_header(h)?;
            let mut buf = vec![0; len];
            s.read_exact(&mut buf).await?;
            match kind {
                Frame::STDOUT => std::io::Write::write_all(&mut std::io::stdout(), &buf)?,
                Frame::STDERR => std::io::Write::write_all(&mut std::io::stderr(), &buf)?,
                _ => break i32::from_le_bytes(buf[..].try_into()?),
            }
        };
        drop(s);
        eprintln!("[{:?}] command exited with {code}", started.elapsed());
        request(&vsock, &Request::Shutdown).await?;
        anyhow::Ok(code)
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let code = tokio::task::LocalSet::new().block_on(&rt, async {
        tokio::pin!(session, driver);
        let mut code = None;
        loop {
            tokio::select! {
                c = &mut session, if code.is_none() => code = Some(c?),
                e = exit.recv() => {
                    eprintln!("[{:?}] VM stopped: {e:?}", started.elapsed());
                    return Ok(code.unwrap_or(1));
                }
                r = &mut driver => r?,
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(1)
    })?;
    std::process::exit(code);
}
