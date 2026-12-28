use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
};

use super::*;
use crate::tar::testing::Builder;

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{Mount, tool};

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        out.extend_from_slice(&(seed ^ seed >> 31).to_le_bytes());
    }
    out.truncate(len);
    out
}

struct Fixture {
    dir: tempfile::TempDir,
    image: PathBuf,
}

impl Fixture {
    fn new(layers: Vec<Vec<u8>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image");
        let summary = build(&image, layers.into_iter().map(Cursor::new), &Options::default()).unwrap();
        assert_eq!(image.metadata().unwrap().len(), summary.size);
        let f = Self { dir, image };
        if let Some((ok, text)) = tool("fsck.erofs", &[&f.image]) {
            assert!(ok && !text.contains("<E>"), "{text}");
        }
        f
    }

    fn mount(&self) -> Option<Mount> {
        Mount::new(&self.image, &self.dir.path().join("mnt"), "ro")
    }

    fn extract(&self) -> Option<PathBuf> {
        let out = self.dir.path().join("out");
        let arg = format!("--extract={}", out.display());
        let (ok, text) = tool("fsck.erofs", &[&arg, &"--no-preserve", &self.image])?;
        assert!(ok, "{text}");
        Some(out)
    }
}

fn xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
    let c = |s: &std::ffi::OsStr| std::ffi::CString::new(s.as_encoded_bytes()).unwrap();
    let mut buf = vec![0u8; 1 << 16];
    // SAFETY: both strings are NUL-terminated and the buffer has the given length.
    let n = unsafe {
        libc::lgetxattr(
            c(path.as_os_str()).as_ptr(),
            c(name.as_ref()).as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    buf.truncate(usize::try_from(n).ok()?);
    Some(buf)
}

#[test]
fn merged_layers_as_seen_by_the_kernel() {
    let big = noise(3 << 20, 1);
    let mut b = Builder::default();
    b.dir("./", 0o755)
        .dir("etc", 0o755)
        .file("etc/passwd", b"root:x:0:0\n")
        .file("etc/gone", b"x")
        .file("empty", b"")
        .file("page", &noise(4096, 2))
        .file("big", &big)
        .hardlink("etc/big2", "big")
        .symlink("lib", "usr/lib")
        .dir("usr", 0o755)
        .dir("usr/lib", 0o711)
        .dir("replaced", 0o755)
        .file("replaced/inner", b"x")
        .dir("tmp", 0o1777);
    b.raw(b"fifo", b'6', 0o600, b"", b"");
    let mut dev = |name: &[u8], kind, major: &[u8; 8], minor: &[u8; 8]| {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000666\0");
        h[156] = kind;
        h[257..265].copy_from_slice(b"ustar\x0000");
        h[329..337].copy_from_slice(major);
        h[337..345].copy_from_slice(minor);
        b.sealed(h, b"");
    };
    dev(b"null", b'3', b"0000001\0", b"0000003\0");
    dev(b"disk", b'4', b"0000403\0", b"0111111\0");
    let cap = b"\x01\0\0\x02\0\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    b.pax(&[
        ("uid", b"3000000000"),
        ("gid", b"70000"),
        ("mtime", b"5000000000.123456789"),
        ("SCHILY.xattr.security.capability", cap),
        ("SCHILY.xattr.user.big", &noise(5000, 3)),
        ("SCHILY.xattr.user.none", b""),
        ("SCHILY.xattr.trusted.overlay.opaque", b"y"),
        ("SCHILY.xattr.com.apple.provenance", b"y"),
    ])
    .file("caps", b"#!");
    b.pax(&[("SCHILY.xattr.user.dir", b"1"), ("mtime", b"-5")]).dir("withattr", 0o700);
    let lower = b.finish();

    let mut b = Builder::default();
    b.file("etc/.wh.gone", b"")
        .file("lib/through-link", b"ok")
        .file("replaced", b"now a file")
        .hardlink("late-link", "etc/passwd")
        .file("../../escape", b"contained")
        .dir("etc", 0o750);
    let upper = b.finish();

    let f = Fixture::new(vec![gzip(&lower), gzip(&upper)]);
    if let Some(out) = f.extract() {
        assert_eq!(fs::read(out.join("etc/big2")).unwrap(), big);
        assert_eq!(fs::read(out.join("escape")).unwrap(), b"contained");
        assert_eq!(fs::read(out.join("lib/through-link")).unwrap(), b"ok");
        assert!(!out.join("etc/gone").exists());
    }
    let Some(mount) = f.mount() else { return };
    let root = mount.path();
    let stat = |p: &str| root.join(p).symlink_metadata().unwrap();
    let mut names: Vec<_> =
        fs::read_dir(root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "big",
            "caps",
            "disk",
            "empty",
            "escape",
            "etc",
            "fifo",
            "late-link",
            "lib",
            "null",
            "page",
            "replaced",
            "tmp",
            "usr",
            "withattr"
        ]
    );
    assert_eq!(fs::read(root.join("big")).unwrap(), big);
    assert_eq!(fs::read(root.join("page")).unwrap(), noise(4096, 2));
    assert_eq!(fs::read(root.join("empty")).unwrap(), b"");
    assert_eq!(fs::read(root.join("replaced")).unwrap(), b"now a file");
    assert_eq!(fs::read(root.join("usr/lib/through-link")).unwrap(), b"ok");
    assert_eq!(stat("big").nlink(), 2);
    assert_eq!(stat("big").ino(), stat("etc/big2").ino());
    assert_eq!(stat("late-link").ino(), stat("etc/passwd").ino());
    assert_eq!(stat("etc").permissions().mode(), 0o40750);
    assert_eq!(stat("usr/lib").permissions().mode(), 0o40711);
    assert_eq!(stat("tmp").permissions().mode(), 0o41777);
    assert_eq!(stat("usr").nlink(), 3);
    assert_eq!(root.metadata().unwrap().nlink(), 6);
    assert_eq!((stat("big").uid(), stat("big").gid()), (1, 2));
    assert_eq!(stat("big").mtime(), 0o144);
    assert_eq!(fs::read_link(root.join("lib")).unwrap(), Path::new("usr/lib"));
    assert!(stat("fifo").file_type().is_fifo());
    assert!(stat("null").file_type().is_char_device());
    assert_eq!(stat("null").rdev(), libc::makedev(1, 3));
    assert!(stat("disk").file_type().is_block_device());
    assert_eq!(stat("disk").rdev(), libc::makedev(0o403, 0o111_111));
    let caps = stat("caps");
    assert_eq!((caps.uid(), caps.gid()), (3_000_000_000, 70_000));
    assert_eq!((caps.mtime(), caps.mtime_nsec()), (5_000_000_000, 123_456_789));
    assert_eq!(stat("withattr").mtime(), -5);
    let get = |p: &str, n: &str| xattr(&root.join(p), n);
    assert_eq!(get("caps", "security.capability").unwrap(), cap);
    assert_eq!(get("caps", "user.big").unwrap(), noise(5000, 3));
    assert_eq!(get("caps", "user.none").unwrap(), b"");
    assert_eq!(get("caps", "trusted.overlay.opaque"), None);
    assert_eq!(get("withattr", "user.dir").unwrap(), b"1");
    assert_eq!(get("big", "user.dir"), None);
}

#[test]
fn directories_and_links_of_every_size() {
    let mut b = Builder::default();
    let mut expected = BTreeMap::new();
    for i in 0..4000 {
        let name = format!("{}{i:0>width$}", ["-", "a", "~", ".x"][i % 4], width = 1 + i % 60);
        b.file(&format!("many/{name}"), name.as_bytes());
        expected.insert(name.clone(), name);
    }
    for i in 0..60 {
        for j in 0..(300 + i) {
            b.file(&format!("d{i}/{j:03}"), b"");
        }
    }
    for len in (1..4096).step_by(5).chain([4095]) {
        let target = "t".repeat(len);
        b.pax(&[("linkpath", target.as_bytes())]).symlink(&format!("links/{len}"), "x");
    }
    for len in (0..9000).step_by(37).chain([65535]) {
        b.pax(&[("SCHILY.xattr.trusted.a", &noise(len, 9)), ("SCHILY.xattr.trusted.b", b"end")])
            .symlink(&format!("xattrs/{len}"), &"y".repeat(len % 90 + 1));
    }
    let f = Fixture::new(vec![b.finish()]);
    let Some(mount) = f.mount() else { return };
    let root = mount.path();
    let listed: BTreeMap<String, String> = fs::read_dir(root.join("many"))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            assert!(e.file_type().unwrap().is_file());
            let content = fs::read_to_string(e.path()).unwrap();
            (e.file_name().into_string().unwrap(), content)
        })
        .collect();
    assert!(listed == expected);
    assert!(!root.join("many/missing").exists());
    for i in 0..60 {
        let dir = root.join(format!("d{i}"));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 300 + i);
        assert!((0..300 + i).all(|j| dir.join(format!("{j:03}")).is_file()));
        assert!(!dir.join("999").exists());
        assert_eq!(dir.join("..").metadata().unwrap().ino(), root.metadata().unwrap().ino());
    }
    for len in (1..4096).step_by(5).chain([4095]) {
        let target = fs::read_link(root.join(format!("links/{len}"))).unwrap();
        assert_eq!(target.as_os_str().len(), len);
    }
    for len in (0..9000).step_by(37).chain([65535]) {
        let path = root.join(format!("xattrs/{len}"));
        assert_eq!(xattr(&path, "trusted.a").unwrap(), noise(len, 9));
        assert_eq!(xattr(&path, "trusted.b").unwrap(), b"end");
        let target = fs::read_link(&path).unwrap();
        assert_eq!(target.as_os_str().len(), len % 90 + 1);
    }
}

#[test]
fn large_sparse_files() {
    let size = (5u64 << 30) + 3;
    let map = format!("0,5,{},3", size - 3);
    let mut b = Builder::default();
    b.file("before", b"1");
    b.pax(&[("GNU.sparse.size", size.to_string().as_bytes()), ("GNU.sparse.map", map.as_bytes())])
        .file("sparse", b"startend");
    b.file("zeros", &vec![0; 6 << 20]).file("after", b"2");
    let f = Fixture::new(vec![b.finish()]);
    let meta = f.image.metadata().unwrap();
    assert!(meta.len() > size);
    assert!(meta.blocks() * 512 < 1 << 20, "{} blocks", meta.blocks());
    let Some(mount) = f.mount() else { return };
    let read = |name: &str, at: u64, len: usize| {
        let mut buf = vec![1; len];
        let file = File::open(mount.path().join(name)).unwrap();
        file.read_exact_at(&mut buf, at).unwrap();
        buf
    };
    assert_eq!(mount.path().join("sparse").metadata().unwrap().len(), size);
    assert_eq!(read("sparse", 0, 7), b"start\0\0");
    assert_eq!(read("sparse", size - 5, 5), b"\0\0end");
    assert_eq!(read("zeros", 0, 6 << 20), vec![0; 6 << 20]);
    assert_eq!(read("after", 0, 1), b"2");
}

#[test]
fn compression_does_not_matter_and_output_is_reproducible() {
    let mut b = Builder::default();
    for i in 0..200 {
        b.file(&format!("d{}/f{i}", i % 7), &noise(i * 531, i as u64));
    }
    let tar = b.finish();
    let half = tar.len() / 2;
    let variants = [
        tar.clone(),
        tar.clone(),
        gzip(&tar),
        [gzip(&tar[..half]), gzip(&tar[half..])].concat(),
        [
            b"\x50\x2a\x4d\x18\x03\0\0\0abc".to_vec(),
            zstd::encode_all(&tar[..half], 1).unwrap(),
            zstd::encode_all(&tar[half..], 1).unwrap(),
        ]
        .concat(),
    ];
    let images: Vec<Vec<u8>> =
        variants.into_iter().map(|v| fs::read(Fixture::new(vec![v]).image).unwrap()).collect();
    assert!(images.iter().all(|i| *i == images[0]));
}

#[test]
fn replaced_data_is_released() {
    let mut lower = Builder::default();
    lower.file("a", &noise(8 << 20, 1)).file("b", &noise(4 << 20, 2)).file("keep", &noise(1 << 20, 3));
    let mut upper = Builder::default();
    upper.file("a", b"small").file(".wh.b", b"");
    let f = Fixture::new(vec![lower.finish(), upper.finish()]);
    let used = f.image.metadata().unwrap().blocks() * 512;
    assert!((1 << 20..2 << 20).contains(&used), "{used} bytes used");
    if let Some(out) = f.extract() {
        assert_eq!(fs::read(out.join("keep")).unwrap(), noise(1 << 20, 3));
        assert_eq!(fs::read(out.join("a")).unwrap(), b"small");
    }
}

#[test]
fn concurrent_streams_do_not_overlap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let writer = ImageWriter::create(&path).unwrap();
    let sizes = [1, 4096, 5000, 100_000, 1 << 20, 3 << 20, 9 << 20, 0, 12_345];
    let files: Vec<(u32, Vec<u8>)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4u64)
            .map(|t| {
                let writer = &writer;
                scope.spawn(move || {
                    let mut stream = writer.stream();
                    let mut out = Vec::new();
                    for i in 0..60 {
                        let data = noise(sizes[(i + t as usize) % sizes.len()], t << 32 | i as u64);
                        let start = stream.begin(data.len() as u64).unwrap();
                        for chunk in data.chunks(70_001) {
                            stream.write(chunk).unwrap();
                        }
                        stream.end();
                        out.push((start, data));
                    }
                    stream.finish().unwrap();
                    out
                })
            })
            .collect();
        threads.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    for (start, data) in files {
        let mut back = vec![0; data.len()];
        writer.file.read_exact_at(&mut back, u64::from(start) * BLOCK64).unwrap();
        assert!(back == data);
    }
}

#[test]
fn broken_input_is_reported() {
    let mut b = Builder::default();
    b.file("f", &noise(3 << 20, 5));
    let tar = b.finish();
    let packed = gzip(&tar);
    let dir = tempfile::tempdir().unwrap();
    let mut bad_crc = packed.clone();
    let end = bad_crc.len() - 6;
    bad_crc[end] ^= 1;
    for (i, (input, message)) in [
        (packed[..packed.len() / 2].to_vec(), "gzip"),
        (bad_crc, "gzip"),
        (tar[..1 << 20].to_vec(), "truncated"),
        (noise(4096, 1), "archive"),
        (zstd::encode_all(&tar[..], 1).unwrap()[..1 << 20].to_vec(), "zstd"),
    ]
    .into_iter()
    .enumerate()
    {
        let e =
            build(&dir.path().join(i.to_string()), [Cursor::new(input)], &Options::default()).unwrap_err();
        assert!(format!("{e:#}").contains(message), "{i}: {e:#}");
    }
    let f = Fixture::new(Vec::new());
    if let Some(mount) = f.mount() {
        assert_eq!(fs::read_dir(mount.path()).unwrap().count(), 0);
    }
}

#[test]
fn mutated_archives_do_not_panic() {
    let mut b = Builder::default();
    b.dir("d", 0o755).symlink("d/l", "../d").file("d/l/f", b"data").hardlink("h", "d/f").file("d/.wh.x", b"");
    b.pax(&[
        ("path", b"d/long"),
        ("mtime", b"1.5"),
        ("SCHILY.xattr.user.a", b"b"),
        ("GNU.sparse.major", b"1"),
        ("GNU.sparse.realsize", b"9000"),
    ])
    .file("s", &[&b"1\n5000\n4\n"[..], &[0; 503], b"tail"].concat());
    let tar = b.finish();
    let random = noise(8 * 8_000, 77);
    let dir = tempfile::tempdir().unwrap();
    let writer = ImageWriter::create(&dir.path().join("image")).unwrap();
    let (mut good, mut bad) = (0, 0);
    for r in random.as_chunks::<8>().0 {
        let mut tar = tar.clone();
        let at = usize::from(u16::from_le_bytes([r[0], r[1]])) % tar.len();
        let digits = b"0123456789/.\0\x80\xff\n= SLKxg";
        tar[at] = if r[2] & 1 == 0 { r[3] } else { digits[usize::from(r[3]) % digits.len()] };
        let header = at / 512 * 512;
        if r[2] & 2 == 0 && tar[header + 257..].starts_with(b"ustar") {
            let block = &mut tar[header..header + 512];
            block[148..156].fill(b' ');
            let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
            block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        }
        let result = layer::unpack_tar(&tar[..], &writer).and_then(|changes| Tree::new().apply(changes));
        *if result.is_ok() { &mut good } else { &mut bad } += 1;
    }
    assert!(good > 1000 && bad > 1000, "{good} good, {bad} bad");
}
