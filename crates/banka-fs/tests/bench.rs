mod common;

use std::fs::{self, File};
use std::io::Read;
use std::time::{Duration, Instant};

use banka_fs::DEFAULT_HIDDEN;
use common::*;

const FILES: usize = 2000;

fn time(what: &str, n: usize, mut f: impl FnMut(usize)) {
    let start = Instant::now();
    (0..n).for_each(&mut f);
    println!("{:9.1} us  {what}", start.elapsed().as_secs_f64() * 1e6 / n as f64);
}

#[test]
#[ignore = "a benchmark"]
fn requests() {
    let dir = Dir::new();
    println!("in {}", dir.display());
    for i in 0..FILES {
        fs::write(dir.join(format!("f{i}.js")), vec![b'x'; 3000]).unwrap();
    }
    fs::write(dir.join("big"), vec![1; 64 << 20]).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    let (mut g, root) = Guest::new(&serve(&dir, rules(DEFAULT_HIDDEN, &["/.git/config"], &[]), false));
    let name = |i: usize| format!("f{i}.js");

    let mut nodes = vec![0; FILES];
    time("first lookup", FILES, |i| nodes[i] = g.lookup(root, &name(i)).unwrap());
    time("lookup", FILES, |i| assert_eq!(g.lookup(root, &name(i)).unwrap(), nodes[i]));
    time("lookup of nothing", FILES, |i| assert!(g.lookup(root, &format!("g{i}")).is_err()));
    time("getattr", FILES, |i| assert_eq!(g.stat(nodes[i]).unwrap().size, 3000));
    time("  host: metadata", FILES, |i| assert_eq!(fs::metadata(dir.join(name(i))).unwrap().len(), 3000));
    time("open, read, close", FILES, |i| {
        let fh = g.open(nodes[i], 0).unwrap();
        assert_eq!(g.read_at(nodes[i], fh, 0, 4096).unwrap().len(), 3000);
        g.release(nodes[i], fh);
    });
    let mut buf = vec![0; 1 << 20];
    time("  host: open, read, close", FILES, |i| {
        assert_eq!(File::open(dir.join(name(i))).unwrap().read(&mut buf).unwrap(), 3000);
    });

    time("create, write, close", FILES, |i| {
        let (node, fh) = g.create_new(root, &format!("n{i}.js"), 0o644).unwrap();
        g.write_at(node, fh, 0, 0, &[b'y'; 3000]).unwrap();
        g.release(node, fh);
    });
    time("  host: create, write, close", FILES, |i| {
        fs::write(dir.join(format!("h{i}.js")), [b'y'; 3000]).unwrap()
    });
    time("rename", FILES, |i| g.rename(root, &format!("n{i}.js"), root, &format!("m{i}.js")).unwrap());
    time("  host: rename", FILES, |i| {
        fs::rename(dir.join(format!("h{i}.js")), dir.join(format!("i{i}.js"))).unwrap();
    });
    time("unlink", FILES, |i| g.name(UNLINK, root, &format!("m{i}.js")).unwrap());
    time("  host: unlink", FILES, |i| fs::remove_file(dir.join(format!("i{i}.js"))).unwrap());
    time("mkdir", FILES, |i| assert!(g.mkdir(root, &format!("d{i}")).is_ok()));
    time("rmdir", FILES, |i| g.name(RMDIR, root, &format!("d{i}")).unwrap());

    let big = g.lookup(root, "big").unwrap();
    let fh = g.open(big, 0).unwrap();
    time("read 1 MiB", 64, |i| {
        assert_eq!(g.read_at(big, fh, (i as u64) << 20, 1 << 20).unwrap().len(), 1 << 20);
    });
    time("read 1 MiB into pages", 64, |_| assert_eq!(g.read_in_pieces(big, fh, 1 << 20).len(), 1 << 20));
    let mut file = File::open(dir.join("big")).unwrap();
    time("  host: read 1 MiB", 64, |_| file.read_exact(&mut buf).unwrap());
    let (new, fh) = g.create_new(root, "new", 0o644).unwrap();
    time("write 1 MiB", 64, |i| g.write_at(new, fh, (i as u64) << 20, 0, &buf).unwrap());
}

#[test]
#[ignore = "a benchmark"]
fn listing() {
    let dir = Dir::new();
    for i in 0..10_000 {
        fs::write(dir.join(format!("module {i}.js")), "").unwrap();
    }
    let server = serve(&dir, rules(DEFAULT_HIDDEN, &["/.git/config"], &[]), false);
    let (mut g, root) = Guest::new(&server);
    for round in ["first", "second"] {
        time(&format!("{round} list of 10000 files"), 1, |_| {
            assert_eq!(g.list(root, 32 << 10).len(), 10_002)
        });
    }
    time("  host: list", 1, |_| assert_eq!(fs::read_dir(&*dir).unwrap().count(), 10_000));
    time("  host: list with metadata", 1, |_| {
        let all = fs::read_dir(&*dir).unwrap().map(|e| fs::metadata(e.unwrap().path()).unwrap().len());
        assert_eq!(all.sum::<u64>(), 0);
    });
    let name = |i: usize| format!("module {i}.js");
    for threads in [1, 4] {
        in_threads(threads, "lookups", |all| {
            let (mut g, root) = Guest::new(&server);
            all.for_each(|i| assert!(g.lookup(root, &name(i)).is_ok()));
        });
        in_threads(threads, "  host: metadata", |all| {
            all.for_each(|i| assert!(fs::metadata(dir.join(name(i))).is_ok()));
        });
    }
}

fn in_threads(threads: usize, what: &str, f: impl Fn(std::iter::StepBy<std::ops::Range<usize>>) + Sync) {
    let f = &f;
    time(&format!("{what}, 10000 in {threads} threads"), 1, |_| {
        std::thread::scope(|s| {
            for t in 0..threads {
                s.spawn(move || f((t..10_000).step_by(threads)));
            }
        });
    });
}
