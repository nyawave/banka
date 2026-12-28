pub fn build(files: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let size: usize = files.iter().map(|f| f.2.len() + f.0.len() + 128).sum();
    let mut out = Vec::with_capacity(size + 512);
    // The kernel wants a console before devtmpfs exists; without it init has no stderr.
    entry(&mut out, 1, "dev", 0o040_755, (0, 0), b"");
    entry(&mut out, 2, "dev/console", 0o020_600, (5, 1), b"");
    for (i, (path, mode, data)) in files.iter().enumerate() {
        let name = path.trim_start_matches('/');
        entry(&mut out, i as u32 + 3, name, 0o100_000 | mode, (0, 0), data);
    }
    entry(&mut out, 0, "TRAILER!!!", 0, (0, 0), b"");
    out
}

fn entry(out: &mut Vec<u8>, ino: u32, name: &str, mode: u32, dev: (u32, u32), data: &[u8]) {
    let (len, namelen) = (data.len() as u32, name.len() as u32 + 1);
    out.extend_from_slice(b"070701");
    // ino mode uid gid nlink mtime filesize devmajor devminor rdevmajor rdevminor namesize check
    for v in [ino, mode, 0, 0, 1, 0, len, 0, 0, dev.0, dev.1, namelen, 0] {
        out.extend_from_slice(format!("{v:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

#[cfg(test)]
mod tests {
    #[test]
    fn layout() {
        let a = super::build(&[("/init", 0o755, b"abc")]);
        assert_eq!(a.len() % 4, 0);
        let at = a.windows(5).position(|w| w == b"init\0").unwrap();
        assert_eq!(&a[at - 110..at - 104], b"070701");
        let data = (at + 5).next_multiple_of(4);
        assert_eq!(&a[data..data + 3], b"abc");
    }
}
