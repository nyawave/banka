use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use banka_vmm::{Disk, Exit, Vm, VmConfig, VsockHandle, VsockStream, initrd};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::{sleep, timeout};

mod usage;

const PORT: u32 = 1;
const DISK: u64 = 256 << 20;

struct Case {
    name: &'static str,
    cpus: u8,
    memory_mib: u64,
    all: bool,
    env: Option<(&'static str, &'static str)>,
    host: Option<u64>,
}

fn cases() -> Vec<Case> {
    let case = |name, cpus, memory_mib, all| Case { name, cpus, memory_mib, all, env: None, host: None };
    let mut cases = vec![
        case("one CPU", 1, 512, true),
        case("two CPUs", 2, 2048, true),
        case("many CPUs and much memory", 8, 6144, true),
        case("very many CPUs", 40, 1024, false),
    ];
    if cfg!(windows) {
        let env = Some(("BANKA_WHP_PLAIN", "1"));
        cases.push(Case { env, ..case("one CPU without Hyper-V interfaces", 1, 512, true) });
        cases.push(Case { env, ..case("several CPUs without Hyper-V interfaces", 4, 4096, true) });
        cases.push(Case { host: Some(600), ..case("host without memory", 2, 2048, false) });
    }
    cases
}

fn kernel() -> PathBuf {
    let default = || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/vmlinux");
    std::env::var_os("BANKA_KERNEL").map_or_else(default, PathBuf::from)
}

fn main() -> Result<()> {
    if let Some(case) = std::env::var_os("BANKA_VM_CASE") {
        let case = case.to_str().and_then(|c| c.parse::<usize>().ok()).context("BANKA_VM_CASE")?;
        return run(&cases()[case]);
    }
    let kernel_there = || kernel().metadata().map(drop).with_context(|| format!("{}", kernel().display()));
    if let Err(e) = banka_vmm::check_hypervisor().and_then(|()| kernel_there()) {
        ensure!(std::env::var_os("BANKA_REQUIRE_VM").is_none(), "{e:#}");
        println!("skipped, since there can be no virtual machines: {e:#}");
        return Ok(());
    }
    let dir = std::env::temp_dir().join(format!("banka-vm-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let result = all(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn all(dir: &Path) -> Result<()> {
    let guest = dir.join("guest");
    let ok = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args([
            "--edition=2024",
            "--target=x86_64-unknown-linux-musl",
            "-O",
            "-Cpanic=abort",
            "-Cstrip=symbols",
        ])
        .args(["-Clinker=rust-lld", "-Clinker-flavor=ld.lld", "-Clink-self-contained=yes", "-o"])
        .args([&guest, &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vm/guest.rs")])
        .status()?
        .success();
    ensure!(ok, "cannot compile the guest's program");

    let only: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    let boots = std::env::var("BANKA_VM_BOOTS").ok().map_or(Ok(3), |n| n.parse())?;
    let mut failed = Vec::new();
    for (i, case) in cases().iter().enumerate() {
        if !only.is_empty() && !only.iter().any(|o| case.name.contains(&**o)) {
            continue;
        }
        println!("\n{}", case.name);
        for boot in 0..=boots {
            let mut command = Command::new(std::env::current_exe()?);
            command.env("BANKA_VM_CASE", i.to_string()).env("BANKA_VM_DIR", dir);
            command.env("BANKA_VM_BOOT", boot.to_string());
            command.envs(case.env);
            if !succeeds(&mut command)? {
                failed.push(case.name);
                println!("FAILED in boot {boot}. Console:\n{}", console(dir));
                break;
            }
        }
    }
    ensure!(failed.is_empty(), "failed: {}", failed.join(", "));
    Ok(())
}

fn succeeds(command: &mut Command) -> Result<bool> {
    let (mut child, started) = (command.spawn()?, Instant::now());
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if started.elapsed() > Duration::from_secs(240) {
            println!("error: it hangs");
            child.kill()?;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn console(dir: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(dir.join("console")).unwrap_or_default()).into_owned()
}

fn run(case: &Case) -> Result<()> {
    let dir = PathBuf::from(std::env::var_os("BANKA_VM_DIR").context("BANKA_VM_DIR")?);
    let boot: u32 = std::env::var("BANKA_VM_BOOT")?.parse()?;
    let kernel = std::fs::read(kernel())?;
    let guest = std::fs::read(dir.join("guest"))?;
    let initrd = initrd::build(&[("/init", 0o755, &guest)]);
    let disk = dir.join("disk");
    let file = File::options().read(true).write(true).create(true).truncate(true).open(&disk)?;
    file.set_len(DISK)?;

    #[cfg(windows)]
    case.host.map_or(Ok(()), |mib| usage::limit_memory(mib << 20))?;
    let started = Instant::now();
    let vm = Vm::start(VmConfig {
        kernel: &kernel,
        initrd: &initrd,
        cmdline: "",
        vcpus: case.cpus,
        memory: case.memory_mib << 20,
        disks: vec![Disk { file, read_only: false, ignore_flush: false }],
        fs: None,
        net: None,
        console: File::create(dir.join("console"))?,
        verbose_boot: std::env::var_os("BANKA_VERBOSE_BOOT").is_some(),
    })?;
    let created = started.elapsed();
    let mut exit = vm.exit;
    let vsock = VsockHandle::new();
    let mut hello = vsock.listen(PORT);
    let driver = vsock.clone().run(vm.vsock);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let result = tokio::task::LocalSet::new().block_on(&rt, async {
        let test = async {
            timeout(Duration::from_secs(60), hello.recv()).await.context("the guest does not boot")?;
            let booted = started.elapsed();
            let g = Guest(vsock);
            if case.host.is_some() {
                timeout(Duration::from_secs(20), g.ask("memory 1500")).await??;
                bail!("more memory than there can be");
            }
            if boot > 0 {
                print!("{} ", booted.as_millis());
                std::io::Write::flush(&mut std::io::stdout())?;
            } else {
                report("created and booted after", format!("{created:.1?}, {booted:.1?}"));
                let check = timeout(Duration::from_secs(180), g.check(case, booted)).await;
                if let Err(e) = check.unwrap_or_else(|e| Err(e.into())) {
                    let log = timeout(Duration::from_secs(5), g.ask("log 7")).await??.join(" ");
                    println!("the kernel's log:\n{}", log.replace(" | ", "\n"));
                    return Err(e);
                }
            }
            let stop = async {
                let _ = g.ask("stop").await;
                std::future::pending().await
            };
            timeout(Duration::from_secs(20), stop).await.context("the guest does not stop")?
        };
        tokio::select! {
            r = test => r,
            e = exit.recv() => match e {
                Some(Exit::Shutdown) if case.host.is_none() => Ok(()),
                Some(Exit::Error(e)) if case.host.is_some() && e.contains("no memory left") => {
                    report("the virtual machine ends with", e);
                    Ok(())
                }
                e => Err(anyhow!("the guest stopped with {e:?}")),
            },
            r = driver => r.and(Err(anyhow!("vsock ended"))),
        }
    });
    if let Err(e) = result {
        println!("error: {e:#}");
        std::process::exit(1);
    }
    std::process::exit(0);
}

fn report(what: &str, value: impl std::fmt::Display) {
    println!("  {what:<44}{value}");
}

struct Guest(VsockHandle);

impl Guest {
    async fn open(&self, command: &str) -> Result<BufReader<VsockStream>> {
        let mut s = self.0.connect(PORT).await?;
        s.write_all(format!("{command}\n").as_bytes()).await?;
        Ok(BufReader::with_capacity(1 << 18, s))
    }

    async fn ask(&self, command: &str) -> Result<Vec<String>> {
        let mut line = String::new();
        self.open(command).await?.read_line(&mut line).await?;
        ensure!(line.ends_with('\n'), "no answer to {command:?}");
        Ok(line.split_whitespace().map(str::to_owned).collect())
    }

    async fn check(&self, case: &Case, booted: Duration) -> Result<()> {
        let info = self.ask("info").await?;
        report("CPUs, KiB of memory, clock, uptime", info.join(" "));
        ensure!(info[0] == case.cpus.to_string(), "only {} CPUs", info[0]);
        let memory = info[1].parse::<u64>()? >> 10;
        ensure!(memory > case.memory_mib * 9 / 10 - 40, "only {memory} MiB of memory");

        self.clocks(case, booted).await?;
        if case.all {
            self.vsock().await?;
            self.disk().await?;
            let kinds: u32 = self.ask("random").await?[0].parse()?;
            ensure!(kinds > 200, "random numbers have only {kinds} values");
            self.memory(case).await?;
            self.idle().await?;
        }
        let complaints = self.ask("log 4").await?.join(" ");
        report("warnings of the kernel", &complaints);
        for bad in
            ["clocksource", "unstable", "calibrat", "stall", "lockup", "WARNING", "BUG", "hung", "refined"]
        {
            ensure!(!complaints.contains(bad), "the kernel has a problem");
        }
        Ok(())
    }

    async fn clocks(&self, case: &Case, booted: Duration) -> Result<()> {
        let (host_then, guest_then) = self.instant().await?;
        let since = Instant::now();
        let slept: f64 = self.ask("sleep 1000").await?[0].parse()?;
        let host = since.elapsed().as_secs_f64() * 1e6;
        report("microseconds that a second takes, host's view", format!("{slept} {host:.0}"));
        ensure!(
            slept >= 1e6 && host >= slept - 1000. && host < 1.2e6,
            "a second takes {slept} us, {host} us"
        );

        let (host_now, guest_now) = self.instant().await?;
        let drift = (guest_now - guest_then) / (host_now - host_then).as_secs_f64() / 1e9 - 1.;
        report("clock runs faster by", format!("{:.0} ppm", drift * 1e6));
        ensure!(drift.abs() < 0.02, "the clock is wrong by {drift}");

        let since = Instant::now();
        let time: f64 = self.ask("time").await?[0].parse()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)? - since.elapsed() / 2;
        let off = time - now.as_secs_f64() * 1e3;
        report("time of day is off by", format!("{off:.0} ms"));
        ensure!(
            off < 1500. && off > -1500. - booted.as_secs_f64() * 1e3,
            "the time of day is off by {off} ms"
        );

        let clocks = self.ask(&format!("clocks {}", case.cpus)).await?;
        report("nanoseconds back between CPUs, to read", clocks.join(" "));
        ensure!(clocks[0].parse::<u64>()? < 1000, "the clocks of the CPUs differ");
        Ok(())
    }

    async fn instant(&self) -> Result<(Instant, f64)> {
        let mut best = (Duration::MAX, Instant::now(), 0.);
        for _ in 0..50 {
            let since = Instant::now();
            let guest = self.ask("monotonic").await?[0].parse()?;
            let took = since.elapsed();
            if took < best.0 {
                best = (took, since + took / 2, guest);
            }
        }
        Ok((best.1, best.2))
    }

    async fn vsock(&self) -> Result<()> {
        const N: u32 = 5000;
        const BULK: usize = 512 << 20;
        let mut s = self.open("echo").await?;
        let mut times = Vec::new();
        for _ in 0..N {
            let since = Instant::now();
            s.write_all(&[1]).await?;
            s.read_u8().await?;
            times.push(since.elapsed());
        }
        times.sort();
        let at = |part: f64| times[(f64::from(N) * part) as usize];
        report("vsock round trip, median and 99 %", format!("{:.1?} {:.1?}", at(0.5), at(0.99)));

        let rate = |since: Instant| BULK as f64 / since.elapsed().as_secs_f64() / f64::from(1 << 20);
        let buf: Vec<u8> = (0..1u32 << 18).map(|i| (i * 7) as u8).collect();
        let sum = buf.iter().map(|b| u64::from(*b)).sum::<u64>() * (BULK / buf.len()) as u64;
        let since = Instant::now();
        let mut s = self.open(&format!("sink {BULK}")).await?;
        for _ in 0..BULK / buf.len() {
            s.write_all(&buf).await?;
        }
        let mut line = String::new();
        s.read_line(&mut line).await?;
        let to = rate(since);
        ensure!(line.trim() == sum.to_string(), "data to the guest arrived damaged");
        let since = Instant::now();
        let mut s = self.open(&format!("source {BULK}")).await?;
        let (mut first, mut buf) = (vec![0; buf.len()], buf);
        for i in 0..BULK / buf.len() {
            s.read_exact(&mut buf).await?;
            if i == 0 {
                first.copy_from_slice(&buf);
            }
            ensure!(first == buf, "data from the guest arrived damaged");
        }
        report("vsock MiB/s to and from the guest", format!("{to:.0} {:.0}", rate(since)));
        Ok(())
    }

    async fn disk(&self) -> Result<()> {
        let r = timeout(Duration::from_secs(120), self.ask("disk")).await??;
        let [wrong, discard, write, read, rewrite, sync, one, many] = &r[..] else { bail!("{r:?}") };
        ensure!(wrong == "0", "{wrong} MiB of the disk have wrong contents");
        report("disk MiB/s to write, read, rewrite in cache", format!("{write} {read} {rewrite}"));
        report("disk 4 KiB reads/s with 1 and 16 threads", format!("{one} {many}"));
        report("disk microseconds to flush, can discard", format!("{sync} {discard}"));
        Ok(())
    }

    async fn memory(&self, case: &Case) -> Result<()> {
        let amount = (case.memory_mib / 2).min(1024);
        let before = usage::memory();
        let r = self.ask(&format!("memory {amount}")).await?;
        ensure!(r[1] == "true", "memory has wrong contents");
        let used = usage::memory();
        let since = Instant::now();
        let mut now = used;
        while now > before + (used - before) / 4 && since.elapsed() < Duration::from_secs(30) {
            sleep(Duration::from_millis(100)).await;
            now = usage::memory();
        }
        let text = format!("{} {} {} {:.1?}", before >> 20, used >> 20, now >> 20, since.elapsed());
        report("host MiB before, in use, after; time for that", text);
        report("microseconds per MiB to use memory at first", r[0].parse::<u64>()? / amount);
        ensure!(now <= before + (used - before) / 4, "freed memory does not come back");
        let r = self.ask(&format!("memory {amount}")).await?;
        ensure!(r[1] == "true", "memory has wrong contents");
        Ok(())
    }

    async fn idle(&self) -> Result<()> {
        sleep(Duration::from_secs(1)).await;
        let interrupts = async || anyhow::Ok(self.ask("interrupts").await?[0].parse::<u64>()?);
        let (count, cpu, since) = (interrupts().await?, usage::cpu(), Instant::now());
        sleep(Duration::from_secs(3)).await;
        let share = (usage::cpu() - cpu).as_secs_f64() / since.elapsed().as_secs_f64() * 100.;
        let count = (interrupts().await? - count) / 3;
        report("idle: % of a CPU, interrupts/s", format!("{share:.1} {count}"));
        ensure!(share < 20., "an idle guest uses {share} % of a CPU");
        Ok(())
    }
}
