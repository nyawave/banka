use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const PORT: u32 = 1;
const HOST: u32 = 2;
const ANY: u32 = u32::MAX;
const O_DIRECT: i32 = 0o40000;

#[repr(C)]
struct SockAddr {
    family: u16,
    reserved: u16,
    port: u32,
    cid: u32,
    zero: [u8; 4],
}

#[repr(C, align(4096))]
struct Aligned([u8; 1 << 20]);

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockAddr, len: u32) -> i32;
    fn connect(fd: i32, addr: *const SockAddr, len: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept(fd: i32, addr: *mut SockAddr, len: *mut u32) -> i32;
    fn mount(src: *const u8, target: *const u8, kind: *const u8, flags: u64, data: *const u8) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn reboot(how: i32) -> i32;
    fn dup2(from: i32, to: i32) -> i32;
    fn sched_setaffinity(pid: i32, len: usize, mask: *const u64) -> i32;
}

fn check(r: i32) -> io::Result<i32> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn vsock(cid: u32) -> io::Result<(i32, SockAddr)> {
    let fd = check(unsafe { socket(40, 1, 0) })?;
    Ok((fd, SockAddr { family: 40, reserved: 0, port: PORT, cid, zero: [0; 4] }))
}

fn block(seed: u64, out: &mut [u8]) {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for w in out.chunks_exact_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        w.copy_from_slice(&x.to_le_bytes());
    }
}

fn buffer() -> Box<Aligned> {
    Box::new(Aligned([0; 1 << 20]))
}

fn rate(bytes: u64, since: Instant) -> u64 {
    (bytes as f64 / since.elapsed().as_secs_f64() / f64::from(1 << 20)) as u64
}

fn log(level: u64) -> Result<String> {
    let mut log = OpenOptions::new().read(true).custom_flags(0o4000).open("/dev/kmsg")?;
    let (mut out, mut buf) = (Vec::new(), [0; 8192]);
    while let Ok(n) = log.read(&mut buf) {
        let line = String::from_utf8_lossy(&buf[..n]).into_owned();
        let (head, text) = line.split_once(';').unwrap_or_default();
        let head: Vec<u64> = head.split(',').map_while(|f| f.parse().ok()).collect();
        if let [priority, _, time, ..] = head[..]
            && priority & 7 <= level
        {
            out.push(format!("[{:.3}] {}", time as f64 / 1e6, text.lines().next().unwrap_or_default()));
        }
    }
    Ok(out.join(" | "))
}

fn clocks(cpus: usize) -> Result<String> {
    let (start, latest, worst) = (Instant::now(), AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|s| {
        for cpu in 0..cpus {
            let (latest, worst) = (&latest, &worst);
            s.spawn(move || {
                let mut mask = [0u64; 2];
                mask[cpu / 64] = 1 << (cpu % 64);
                unsafe { sched_setaffinity(0, 16, mask.as_ptr()) };
                while start.elapsed() < Duration::from_millis(300) {
                    let before = latest.load(Ordering::SeqCst);
                    let now = start.elapsed().as_nanos() as u64;
                    worst.fetch_max(before.saturating_sub(now), Ordering::Relaxed);
                    latest.fetch_max(now, Ordering::SeqCst);
                }
            });
        }
    });
    let read = Instant::now();
    for _ in 0..1000 {
        std::hint::black_box(Instant::now());
    }
    Ok(format!("{} {}", worst.into_inner(), read.elapsed().as_nanos() / 1000))
}

fn disk() -> Result<String> {
    const THREADS: u64 = 4;
    let open = |flags| OpenOptions::new().read(true).write(true).custom_flags(flags).open("/dev/vda");
    let file = open(O_DIRECT)?;
    let mut size = 0u64;
    check(unsafe { ioctl(file.as_raw_fd(), 0x8008_1272, &mut size) })?; // BLKGETSIZE64
    let blocks = size >> 20;
    let each = |work: &(dyn Fn(u64, &mut [u8]) -> io::Result<()> + Sync)| -> io::Result<u64> {
        let since = Instant::now();
        std::thread::scope(|s| {
            let threads = (0..THREADS).map(|t| {
                s.spawn(move || {
                    let mut buf = buffer();
                    (t..blocks).step_by(THREADS as usize).try_for_each(|b| work(b, &mut buf.0))
                })
            });
            threads.collect::<Vec<_>>().into_iter().try_for_each(|t| t.join().unwrap())
        })?;
        Ok(rate(size, since))
    };
    let write = each(&|b, buf| {
        block(b, buf);
        file.write_all_at(buf, b << 20)
    })?;
    let since = Instant::now();
    file.sync_all()?;
    let sync = since.elapsed().as_micros();
    let wrong = AtomicU64::new(0);
    let verify = |b: u64, zero: bool, buf: &mut [u8]| {
        let mut want = buffer();
        if !zero {
            block(b, &mut want.0);
        }
        wrong.fetch_add(u64::from(want.0 != buf), Ordering::Relaxed);
    };
    let read = each(&|b, buf| file.read_exact_at(buf, b << 20))?;
    each(&|b, buf| {
        file.read_exact_at(buf, b << 20)?;
        verify(b, false, buf);
        Ok(())
    })?;
    let half = [size / 2, size / 2];
    let discard = check(unsafe { ioctl(file.as_raw_fd(), 0x1277, half.as_ptr()) }).is_ok(); // BLKDISCARD
    each(&|b, buf| {
        file.read_exact_at(buf, b << 20)?;
        verify(b, discard && b >= blocks / 2, buf);
        Ok(())
    })?;
    let cached = open(0)?;
    let mut buf = buffer();
    let since = Instant::now();
    for b in 0..blocks {
        cached.read_exact_at(&mut buf.0, b << 20)?;
        verify(b, discard && b >= blocks / 2, &mut buf.0);
        block(b + 1000, &mut buf.0);
        cached.write_all_at(&buf.0, b << 20)?;
    }
    cached.sync_all()?;
    let rewrite = rate(2 * size, since);
    each(&|b, buf| {
        file.read_exact_at(buf, b << 20)?;
        verify(b + 1000, false, buf);
        Ok(())
    })?;
    let small = |threads: u64| -> io::Result<u64> {
        let (since, done) = (Instant::now(), AtomicU64::new(0));
        let (file, done) = (&file, &done);
        std::thread::scope(|s| {
            for t in 0..threads {
                s.spawn(move || {
                    let mut buf = buffer();
                    let mut x = t + 1;
                    while since.elapsed() < Duration::from_millis(500) {
                        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                        file.read_exact_at(&mut buf.0[..4096], (x >> 20) % (size / 4096) * 4096).unwrap();
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });
        Ok(done.load(Ordering::Relaxed) * 2)
    };
    let (one, many) = (small(1)?, small(16)?);
    let wrong = wrong.into_inner();
    Ok(format!("{wrong} {discard} {write} {read} {rewrite} {sync} {one} {many}"))
}

fn serve(mut s: File) -> Result<()> {
    let mut input = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    input.read_line(&mut line)?;
    let (command, arg) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
    let number = arg.parse::<u64>().unwrap_or(0);
    let answer = match command {
        "info" => {
            let read = |p: &str| fs::read_to_string(p).unwrap_or_default().trim().to_owned();
            let clock = read("/sys/devices/system/clocksource/clocksource0/current_clocksource");
            let memory = read("/proc/meminfo").split_whitespace().nth(1).unwrap_or_default().to_owned();
            let uptime = read("/proc/uptime").split(' ').next().unwrap_or_default().to_owned();
            format!("{} {memory} {clock} {uptime}", std::thread::available_parallelism()?)
        }
        "log" => log(number)?,
        "interrupts" => {
            let table = fs::read_to_string("/proc/interrupts")?;
            let fields = table.lines().skip(1).flat_map(|l| l.split_whitespace().skip(1));
            fields.map_while(|f| f.parse::<u64>().ok().or(Some(0))).sum::<u64>().to_string()
        }
        "clocks" => clocks(number as usize)?,
        "monotonic" => {
            static START: OnceLock<Instant> = OnceLock::new();
            START.get_or_init(Instant::now).elapsed().as_nanos().to_string()
        }
        "time" => SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis().to_string(),
        "sleep" => {
            let since = Instant::now();
            std::thread::sleep(Duration::from_millis(number));
            since.elapsed().as_micros().to_string()
        }
        "echo" => {
            let mut b = [0];
            while input.read(&mut b)? == 1 {
                s.write_all(&b)?;
            }
            return Ok(());
        }
        "sink" => {
            let (mut buf, mut left, mut sum) = (vec![0; 1 << 18], number, 0u64);
            while left > 0 {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    return Err("too short".into());
                }
                sum = buf[..n].iter().fold(sum, |s, b| s.wrapping_add(u64::from(*b)));
                left -= n as u64;
            }
            sum.to_string()
        }
        "source" => {
            let mut buf = vec![0; 1 << 18];
            block(number, &mut buf);
            for _ in 0..number / buf.len() as u64 {
                s.write_all(&buf)?;
            }
            return Ok(());
        }
        "random" => {
            let mut b = [0; 1024];
            File::open("/dev/hwrng")?.read_exact(&mut b)?;
            let mut seen = [false; 256];
            b.iter().for_each(|b| seen[usize::from(*b)] = true);
            seen.iter().filter(|s| **s).count().to_string()
        }
        "memory" => {
            let since = Instant::now();
            let mut v = vec![0u8; (number << 20) as usize];
            v.iter_mut().step_by(4096).for_each(|b| *b = 1);
            let took = since.elapsed().as_micros();
            let ok = v.iter().step_by(4096).all(|b| *b == 1);
            format!("{took} {ok}")
        }
        "disk" => disk()?,
        "stop" => {
            unsafe { reboot(0x0123_4567) };
            return Err(io::Error::last_os_error().into());
        }
        _ => return Err("unknown command".into()),
    };
    s.write_all(format!("{answer}\n").as_bytes())?;
    Ok(())
}

fn run() -> Result<()> {
    for (kind, dir) in [("proc\0", "/proc\0"), ("sysfs\0", "/sys\0"), ("devtmpfs\0", "/dev\0")] {
        fs::create_dir_all(dir.trim_end_matches('\0'))?;
        check(unsafe { mount(kind.as_ptr(), dir.as_ptr(), kind.as_ptr(), 0, std::ptr::null()) })?;
    }
    let console = OpenOptions::new().read(true).write(true).open("/dev/console")?;
    (0..3).try_for_each(|fd| check(unsafe { dup2(console.as_raw_fd(), fd) }).map(drop))?;

    let (server, any) = vsock(ANY)?;
    check(unsafe { bind(server, &any, 16) })?;
    check(unsafe { listen(server, 16) })?;
    let (hello, host) = vsock(HOST)?;
    check(unsafe { connect(hello, &host, 16) })?;
    drop(unsafe { File::from_raw_fd(hello) });
    loop {
        let fd = check(unsafe { accept(server, std::ptr::null_mut(), std::ptr::null_mut()) })?;
        let stream = unsafe { File::from_raw_fd(fd) };
        std::thread::spawn(move || {
            if let Err(e) = serve(stream) {
                println!("guest: {e}");
            }
        });
    }
}

fn main() {
    let e = run();
    println!("guest: {e:?}");
}
