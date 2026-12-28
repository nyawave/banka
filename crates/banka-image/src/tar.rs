use std::io::{self, BufRead};

use anyhow::{Context, Result, anyhow, bail, ensure};

const BLOCK: usize = 512;
const MAX_META: u64 = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    HardLink,
    Symlink,
    CharDevice { major: u32, minor: u32 },
    BlockDevice { major: u32, minor: u32 },
    Dir,
    Fifo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Time {
    pub(crate) sec: i64,
    pub(crate) nsec: u32,
}

pub(crate) type SparseMap = Vec<(u64, u64)>;

/// One archive member. The path is raw: it may be absolute or contain `..`.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) path: Vec<u8>,
    pub(crate) kind: EntryKind,
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: Time,
    pub(crate) link: Vec<u8>,
    pub(crate) xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) size: u64,
    pub(crate) sparse: Option<SparseMap>,
}

pub(crate) struct TarReader<R> {
    input: R,
    remaining: u64,
    padding: u64,
    done: bool,
}

#[derive(Default)]
struct Pax {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<Time>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    sparse_version: (u32, u32),
    sparse_name: Option<Vec<u8>>,
    sparse_size: Option<u64>,
    sparse_map: Option<SparseMap>,
    sparse_pending: Option<u64>,
}

impl<R: BufRead> TarReader<R> {
    pub(crate) fn new(input: R) -> Self {
        Self { input, remaining: 0, padding: 0, done: false }
    }

    pub(crate) fn next_entry(&mut self) -> Result<Option<Entry>> {
        self.skip_rest()?;
        let mut pax = None::<Pax>;
        let mut long_name = None;
        let mut long_link = None;
        loop {
            let Some(header) = self.header()? else {
                ensure!(
                    pax.is_none() && long_name.is_none() && long_link.is_none(),
                    "tar archive ends after an extension header"
                );
                self.done = true;
                return Ok(None);
            };
            let size = number(&header[124..136]).context("invalid size field")?;
            let size = u64::try_from(size).context("negative member size")?;
            match header[156] {
                b'x' => {
                    let mut p = Pax::default();
                    p.parse(&self.metadata(size)?)?;
                    pax = Some(p);
                }
                b'g' => drop(self.metadata(size)?),
                b'L' => long_name = Some(until_nul(&self.metadata(size)?).to_vec()),
                b'K' => long_link = Some(until_nul(&self.metadata(size)?).to_vec()),
                b'V' => self.skip_member(size)?,
                _ => {
                    return self
                        .member(&header, size, pax.unwrap_or_default(), long_name, long_link)
                        .map(Some);
                }
            }
        }
    }

    pub(crate) fn data(&mut self) -> io::Result<&[u8]> {
        if self.remaining == 0 {
            return Ok(&[]);
        }
        let buf = self.input.fill_buf()?;
        if buf.is_empty() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tar archive is truncated"));
        }
        let n = buf.len().min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        Ok(&buf[..n])
    }

    pub(crate) fn consume(&mut self, n: usize) {
        self.input.consume(n);
        self.remaining -= n as u64;
    }

    fn skip_rest(&mut self) -> Result<()> {
        self.remaining += std::mem::take(&mut self.padding);
        loop {
            let n = self.data()?.len();
            if n == 0 {
                return Ok(());
            }
            self.consume(n);
        }
    }

    fn begin_data(&mut self, size: u64) {
        self.remaining = size;
        self.padding = size.wrapping_neg() % BLOCK as u64;
    }

    fn skip_member(&mut self, size: u64) -> Result<()> {
        self.begin_data(size);
        self.skip_rest()
    }

    fn metadata(&mut self, size: u64) -> Result<Vec<u8>> {
        ensure!(size <= MAX_META, "tar extension header of {size} bytes exceeds the limit of {MAX_META}");
        self.begin_data(size);
        let mut out = Vec::with_capacity(size as usize);
        loop {
            let chunk = self.data()?;
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(chunk);
            let n = chunk.len();
            self.consume(n);
        }
        self.skip_rest()?;
        Ok(out)
    }

    fn block(&mut self) -> Result<Option<[u8; BLOCK]>> {
        let mut block = [0; BLOCK];
        let mut have = 0;
        while have < BLOCK {
            let buf = self.input.fill_buf()?;
            if buf.is_empty() {
                ensure!(have == 0, "tar archive is truncated inside a header");
                return Ok(None);
            }
            let n = buf.len().min(BLOCK - have);
            block[have..have + n].copy_from_slice(&buf[..n]);
            self.input.consume(n);
            have += n;
        }
        Ok(Some(block))
    }

    fn header(&mut self) -> Result<Option<[u8; BLOCK]>> {
        if self.done {
            return Ok(None);
        }
        let Some(block) = self.block()? else {
            return Ok(None);
        };
        if block == [0; BLOCK] {
            // The end marker is two zero blocks, but writers that omit the second one exist.
            ensure!(self.block()?.is_none_or(|b| b == [0; BLOCK]), "invalid tar header after a zero block");
            return Ok(None);
        }
        let stored = number(&block[148..156]).context("invalid tar header checksum field")?;
        let sum = |signed: bool| -> i64 {
            block
                .iter()
                .enumerate()
                .map(|(i, &b)| match i {
                    148..156 => 32,
                    _ if signed => i64::from(b.cast_signed()),
                    _ => i64::from(b),
                })
                .sum()
        };
        ensure!(stored == sum(false) || stored == sum(true), "tar header checksum mismatch");
        Ok(Some(block))
    }

    fn member(
        &mut self,
        h: &[u8; BLOCK],
        size: u64,
        mut pax: Pax,
        long_name: Option<Vec<u8>>,
        long_link: Option<Vec<u8>>,
    ) -> Result<Entry> {
        let gnu = &h[257..265] == b"ustar  \0";
        let ustar = !gnu && &h[257..263] == b"ustar\0";
        let mut path = long_name.unwrap_or_else(|| {
            let name = until_nul(&h[..100]);
            let prefix = if ustar { until_nul(&h[345..500]) } else { b"" };
            if prefix.is_empty() { name.to_vec() } else { [prefix, b"/", name].concat() }
        });
        if let Some(p) = pax.path.take() {
            path = p;
        }
        let link = pax.link.take().or(long_link).unwrap_or_else(|| until_nul(&h[157..257]).to_vec());
        let name = || String::from_utf8_lossy(&path[..path.len().min(300)]).into_owned();

        let id = |field: &[u8], pax: Option<u32>, what: &str| -> Result<u32> {
            if let Some(v) = pax {
                return Ok(v);
            }
            let v = number(field).with_context(|| format!("invalid {what} of {:?}", name()))?;
            u32::try_from(v).with_context(|| format!("{what} {v} of {:?} is out of range", name()))
        };
        let uid = id(&h[108..116], pax.uid, "uid")?;
        let gid = id(&h[116..124], pax.gid, "gid")?;
        let mode = number(&h[100..108]).with_context(|| format!("invalid mode of {:?}", name()))?;
        let mtime = match pax.mtime {
            Some(t) => t,
            None => Time {
                sec: number(&h[136..148]).with_context(|| format!("invalid mtime of {:?}", name()))?,
                nsec: 0,
            },
        };
        let device = || -> Result<(u32, u32)> {
            let field = |r: std::ops::Range<usize>| {
                number(&h[r])
                    .and_then(|v| Ok(u32::try_from(v)?))
                    .with_context(|| format!("invalid device number of {:?}", name()))
            };
            Ok((field(329..337)?, field(337..345)?))
        };
        let kind = match h[156] {
            0 if path.ends_with(b"/") => EntryKind::Dir,
            0 | b'0' | b'7' | b'S' => EntryKind::File,
            b'1' => EntryKind::HardLink,
            b'2' => EntryKind::Symlink,
            b'3' => {
                let (major, minor) = device()?;
                EntryKind::CharDevice { major, minor }
            }
            b'4' => {
                let (major, minor) = device()?;
                EntryKind::BlockDevice { major, minor }
            }
            b'5' => EntryKind::Dir,
            b'6' => EntryKind::Fifo,
            other => bail!("{:?} has the unsupported tar member type {:?}", name(), char::from(other)),
        };
        let mut stored = pax.size.unwrap_or(size);
        if matches!(kind, EntryKind::HardLink | EntryKind::Symlink) {
            // Old writers repeat the size of the target here although no data follows.
            stored = 0;
        }
        self.begin_data(stored);

        let sparse = if kind != EntryKind::File {
            None
        } else if h[156] == b'S' {
            Some(self.old_gnu_sparse(h)?)
        } else {
            self.pax_sparse(&mut pax, &mut path)?
        };
        let (size, sparse) = match sparse {
            Some((size, map)) => {
                check_sparse(size, &map, self.remaining).with_context(|| {
                    format!(
                        "invalid sparse map of {:?}",
                        String::from_utf8_lossy(&path[..path.len().min(300)])
                    )
                })?;
                (size, Some(map))
            }
            None if kind == EntryKind::File => (stored, None),
            None => (0, None),
        };
        Ok(Entry {
            path,
            kind,
            mode: (mode & 0o7777) as u16,
            uid,
            gid,
            mtime,
            link,
            xattrs: pax.xattrs,
            size,
            sparse,
        })
    }

    fn old_gnu_sparse(&mut self, h: &[u8; BLOCK]) -> Result<(u64, SparseMap)> {
        fn entries(raw: &[u8], map: &mut SparseMap) -> Result<()> {
            for e in raw.as_chunks::<24>().0 {
                if e[0] == 0 {
                    break;
                }
                map.push((u64::try_from(number(&e[..12])?)?, u64::try_from(number(&e[12..])?)?));
            }
            Ok(())
        }
        let mut map = Vec::new();
        entries(&h[386..482], &mut map)?;
        let mut extended = h[482] != 0;
        while extended {
            ensure!(map.len() as u64 * 24 < MAX_META, "the sparse map of a tar member is too long");
            let block =
                self.block()?.ok_or_else(|| anyhow!("tar archive is truncated inside a sparse map"))?;
            entries(&block[..504], &mut map)?;
            extended = block[504] != 0;
        }
        Ok((u64::try_from(number(&h[483..495])?)?, map))
    }

    fn pax_sparse(&mut self, pax: &mut Pax, path: &mut Vec<u8>) -> Result<Option<(u64, SparseMap)>> {
        let Some(size) = pax.sparse_size else {
            return Ok(None);
        };
        if let Some(name) = pax.sparse_name.take() {
            *path = name;
        }
        if pax.sparse_version != (1, 0) {
            return Ok(Some((size, pax.sparse_map.take().unwrap_or_default())));
        }
        let mut consumed = 0u64;
        let mut line = || -> Result<u64> {
            let mut value = 0u64;
            let mut digits = 0;
            loop {
                let b = *self.data()?.first().context("the sparse map is truncated")?;
                self.consume(1);
                consumed += 1;
                match b {
                    b'\n' if digits > 0 => return Ok(value),
                    b'0'..=b'9' => {
                        digits += 1;
                        value = value
                            .checked_mul(10)
                            .and_then(|v| v.checked_add(u64::from(b - b'0')))
                            .context("overflow in the sparse map")?;
                    }
                    _ => bail!("the sparse map is malformed"),
                }
            }
        };
        let count = line()?;
        ensure!(count <= MAX_META / 24, "the sparse map is too long");
        let mut map = Vec::new();
        for _ in 0..count {
            map.push((line()?, line()?));
        }
        let mut pad = (consumed.wrapping_neg() % BLOCK as u64) as usize;
        while pad > 0 {
            let n = self.data()?.len().min(pad);
            ensure!(n > 0, "the sparse map is truncated");
            self.consume(n);
            pad -= n;
        }
        Ok(Some((size, map)))
    }
}

fn check_sparse(size: u64, map: &[(u64, u64)], stored: u64) -> Result<()> {
    let mut end = 0;
    let mut total = 0;
    for &(offset, len) in map {
        ensure!(offset >= end, "segments overlap or are out of order");
        end = offset.checked_add(len).context("segment overflow")?;
        total += len;
    }
    ensure!(end <= size, "a segment ends after the end of the file");
    ensure!(total == stored, "segments cover {total} bytes but {stored} are stored");
    Ok(())
}

impl Pax {
    fn parse(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let malformed = || anyhow!("malformed PAX record");
            let space = data.iter().take(20).position(|&b| b == b' ').ok_or_else(malformed)?;
            let len = decimal(&data[..space])? as usize;
            ensure!(len > space + 1 && len <= data.len(), malformed());
            let record = data[space + 1..len].strip_suffix(b"\n").ok_or_else(malformed)?;
            data = &data[len..];
            let eq = record.iter().position(|&b| b == b'=').ok_or_else(malformed)?;
            let (key, value) = (&record[..eq], &record[eq + 1..]);
            self.record(key, value)
                .with_context(|| format!("PAX record {:?}", String::from_utf8_lossy(key)))?;
        }
        Ok(())
    }

    fn record(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        // An empty value withdraws an earlier (global) one, except for extended attributes.
        let some = |v: &[u8]| (!v.is_empty()).then(|| v.to_vec());
        let id = |v: &[u8]| -> Result<Option<u32>> {
            if v.is_empty() {
                return Ok(None);
            }
            Ok(Some(u32::try_from(decimal(v)?).context("id is out of range")?))
        };
        match key {
            b"path" => self.path = some(value),
            b"linkpath" => self.link = some(value),
            b"size" => self.size = Some(decimal(value)?),
            b"uid" => self.uid = id(value)?,
            b"gid" => self.gid = id(value)?,
            b"mtime" if value.is_empty() => self.mtime = None,
            b"mtime" => self.mtime = Some(parse_time(value)?),
            b"GNU.sparse.major" => self.sparse_version.0 = decimal(value)? as u32,
            b"GNU.sparse.minor" => self.sparse_version.1 = decimal(value)? as u32,
            b"GNU.sparse.name" => self.sparse_name = some(value),
            b"GNU.sparse.size" | b"GNU.sparse.realsize" => {
                self.sparse_size = Some(decimal(value)?);
            }
            b"GNU.sparse.offset" => self.sparse_pending = Some(decimal(value)?),
            b"GNU.sparse.numbytes" => {
                let offset = self.sparse_pending.take().context("no offset before it")?;
                self.sparse_map.get_or_insert_default().push((offset, decimal(value)?));
            }
            b"GNU.sparse.map" => {
                let numbers = value
                    .split(|&b| b == b',')
                    .filter(|n| !n.is_empty())
                    .map(decimal)
                    .collect::<Result<Vec<u64>>>()?;
                let (pairs, rest) = numbers.as_chunks::<2>();
                ensure!(rest.is_empty(), "odd number of values");
                self.sparse_map = Some(pairs.iter().map(|&[o, l]| (o, l)).collect());
            }
            _ => {
                if let Some(name) = key.strip_prefix(b"SCHILY.xattr.") {
                    self.xattrs.push((name.to_vec(), value.to_vec()));
                }
            }
        }
        Ok(())
    }
}

fn until_nul(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

fn decimal(s: &[u8]) -> Result<u64> {
    std::str::from_utf8(s)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid number {:?}", String::from_utf8_lossy(s)))
}

fn number(field: &[u8]) -> Result<i64> {
    if field[0] & 0x80 != 0 {
        let negative = field[0] & 0x40 != 0;
        let mut v = i128::from(field[0] & 0x3f) - if negative { 0x40 } else { 0 };
        for &b in &field[1..] {
            v = v << 8 | i128::from(b);
            ensure!(i64::try_from(v).is_ok(), "binary number {field:02x?} is out of range");
        }
        return Ok(i64::try_from(v)?);
    }
    let mut v = 0i64;
    for &b in until_nul(field).trim_ascii() {
        ensure!(matches!(b, b'0'..=b'7'), "invalid octal number {:?}", String::from_utf8_lossy(field));
        v = v << 3 | i64::from(b - b'0');
    }
    Ok(v)
}

fn parse_time(s: &[u8]) -> Result<Time> {
    let (negative, digits) = match s.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let (whole, fraction) = match digits.iter().position(|&b| b == b'.') {
        Some(dot) => (&digits[..dot], &digits[dot + 1..]),
        None => (digits, &b""[..]),
    };
    let sec = i64::try_from(decimal(whole)?)?;
    let mut nsec = 0;
    for i in 0..9 {
        let digit = match fraction.get(i) {
            Some(b @ b'0'..=b'9') => u32::from(b - b'0'),
            None => 0,
            Some(_) => bail!("invalid time {:?}", String::from_utf8_lossy(s)),
        };
        nsec = nsec * 10 + digit;
    }
    Ok(match (negative, nsec) {
        (false, _) => Time { sec, nsec },
        (true, 0) => Time { sec: -sec, nsec },
        (true, _) => Time { sec: -sec - 1, nsec: 1_000_000_000 - nsec },
    })
}

#[cfg(test)]
pub(crate) mod testing {

    use super::BLOCK;

    #[derive(Default)]
    pub(crate) struct Builder(pub(crate) Vec<u8>);

    impl Builder {
        pub(crate) fn raw(&mut self, name: &[u8], kind: u8, mode: u32, link: &[u8], data: &[u8]) {
            let mut h = [0u8; BLOCK];
            h[..name.len()].copy_from_slice(name);
            h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            h[108..116].copy_from_slice(b"0000001\0");
            h[116..124].copy_from_slice(b"0000002\0");
            h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            h[136..148].copy_from_slice(b"00000000144\0");
            h[156] = kind;
            h[157..157 + link.len()].copy_from_slice(link);
            h[257..265].copy_from_slice(b"ustar\x0000");
            self.sealed(h, data);
        }

        pub(crate) fn sealed(&mut self, mut h: [u8; BLOCK], data: &[u8]) {
            h[148..156].fill(b' ');
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            self.0.extend_from_slice(&h);
            self.0.extend_from_slice(data);
            self.0.resize(self.0.len().next_multiple_of(BLOCK), 0);
        }

        pub(crate) fn file(&mut self, name: &str, data: &[u8]) -> &mut Self {
            self.raw(name.as_bytes(), b'0', 0o644, b"", data);
            self
        }

        pub(crate) fn dir(&mut self, name: &str, mode: u32) -> &mut Self {
            self.raw(name.as_bytes(), b'5', mode, b"", b"");
            self
        }

        pub(crate) fn symlink(&mut self, name: &str, target: &str) -> &mut Self {
            self.raw(name.as_bytes(), b'2', 0o777, target.as_bytes(), b"");
            self
        }

        pub(crate) fn hardlink(&mut self, name: &str, target: &str) -> &mut Self {
            self.raw(name.as_bytes(), b'1', 0o644, target.as_bytes(), b"");
            self
        }

        pub(crate) fn pax(&mut self, records: &[(&str, &[u8])]) -> &mut Self {
            let mut body = Vec::new();
            for (key, value) in records {
                let base = key.len() + value.len() + 3;
                let mut len = base + 1;
                while len != base + len.to_string().len() {
                    len = base + len.to_string().len();
                }
                body.extend_from_slice(format!("{len} {key}=").as_bytes());
                body.extend_from_slice(value);
                body.push(b'\n');
            }
            self.raw(b"PaxHeaders/x", b'x', 0o644, b"", &body);
            self
        }

        pub(crate) fn finish(&mut self) -> Vec<u8> {
            self.0.extend_from_slice(&[0; 2 * BLOCK]);
            std::mem::take(&mut self.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::Builder, *};

    fn read_all(data: &[u8]) -> Result<Vec<(Entry, Vec<u8>)>> {
        let mut r = TarReader::new(io::BufReader::with_capacity(7, data));
        let mut out = Vec::new();
        while let Some(e) = r.next_entry()? {
            let mut body = Vec::new();
            loop {
                let chunk = r.data()?;
                if chunk.is_empty() {
                    break;
                }
                body.extend_from_slice(chunk);
                let n = chunk.len();
                r.consume(n);
            }
            out.push((e, body));
        }
        Ok(out)
    }

    #[test]
    fn numbers() {
        assert_eq!(number(b"0000644\0").unwrap(), 0o644);
        assert_eq!(number(b"  644 \0\0").unwrap(), 0o644);
        assert_eq!(number(&[0; 8]).unwrap(), 0);
        assert_eq!(number(b"\x80\0\0\0\0\0\x01\0").unwrap(), 256);
        assert_eq!(number(&[0xff; 12]).unwrap(), -1);
        assert!(number(b"9\0\0\0\0\0\0\0").is_err());
        assert!(number(&[0xbf; 12]).is_err());
    }

    #[test]
    fn times() {
        let t = |s: &str| parse_time(s.as_bytes()).map(|t| (t.sec, t.nsec));
        assert_eq!(t("12").unwrap(), (12, 0));
        assert_eq!(t("12.5").unwrap(), (12, 500_000_000));
        assert_eq!(t("12.0000000019").unwrap(), (12, 1));
        assert_eq!(t("-1.25").unwrap(), (-2, 750_000_000));
        assert!(t("1.x").is_err());
        assert!(t("").is_err());
    }

    #[test]
    fn basic_and_pax() {
        let long = "d/".repeat(120) + "file";
        let mut b = Builder::default();
        b.dir("d/", 0o1777).file("d/a", b"hello").symlink("d/l", "a");
        b.pax(&[
            ("path", long.as_bytes()),
            ("uid", b"4000000000"),
            ("mtime", b"5.25"),
            ("SCHILY.xattr.user.k", b"v=\n\0"),
            ("SCHILY.xattr.user.empty", b""),
        ])
        .file("short", &[7; 1000]);
        b.hardlink("h", "d/a");
        let e = read_all(&b.finish()).unwrap();
        assert_eq!(e.len(), 5);
        assert_eq!((e[0].0.kind, e[0].0.mode, e[0].0.uid), (EntryKind::Dir, 0o1777, 1));
        assert_eq!((e[1].0.size, e[1].1.as_slice()), (5, &b"hello"[..]));
        assert_eq!((e[2].0.kind, e[2].0.link.as_slice()), (EntryKind::Symlink, &b"a"[..]));
        let f = &e[3].0;
        assert_eq!(f.path, long.as_bytes());
        assert_eq!((f.uid, f.gid), (4_000_000_000, 2));
        assert_eq!((f.mtime.sec, f.mtime.nsec), (5, 250_000_000));
        assert_eq!(f.xattrs[0], (b"user.k".to_vec(), b"v=\n\0".to_vec()));
        assert_eq!(f.xattrs[1], (b"user.empty".to_vec(), Vec::new()));
        assert_eq!(e[3].1, [7; 1000]);
        assert_eq!(e[4].0.kind, EntryKind::HardLink);
    }

    #[test]
    fn gnu_long_names() {
        let mut b = Builder::default();
        b.raw(b"././@LongLink", b'L', 0, b"", &[&[b'n'; 200][..], b"\0"].concat());
        b.raw(b"././@LongLink", b'K', 0, b"", &[&[b't'; 300][..], b"\0"].concat());
        b.symlink("n", "t");
        let e = read_all(&b.finish()).unwrap();
        assert_eq!(e[0].0.path, [b'n'; 200]);
        assert_eq!(e[0].0.link, [b't'; 300]);
    }

    #[test]
    fn sparse_formats() {
        let map = vec![(512, 3), (4096, 2)];
        let mut b = Builder::default();
        b.pax(&[
            ("GNU.sparse.size", b"5000"),
            ("GNU.sparse.numblocks", b"2"),
            ("GNU.sparse.map", b"512,3,4096,2"),
        ])
        .file("s", b"abcde");
        b.pax(&[
            ("GNU.sparse.size", b"5000"),
            ("GNU.sparse.offset", b"512"),
            ("GNU.sparse.numbytes", b"3"),
            ("GNU.sparse.offset", b"4096"),
            ("GNU.sparse.numbytes", b"2"),
        ])
        .file("s", b"abcde");
        let mut body = b"2\n512\n3\n4096\n2\n".to_vec();
        body.resize(512, 0);
        body.extend_from_slice(b"abcde");
        b.pax(&[
            ("GNU.sparse.major", b"1"),
            ("GNU.sparse.minor", b"0"),
            ("GNU.sparse.name", b"s"),
            ("GNU.sparse.realsize", b"5000"),
        ])
        .file("GNUSparseFile.0/s", &body);
        let mut h = [0u8; BLOCK];
        h[0] = b's';
        h[124..136].copy_from_slice(b"00000000005\0");
        h[156] = b'S';
        h[257..265].copy_from_slice(b"ustar  \0");
        for (i, v) in [512u32, 3, 4096, 2].iter().enumerate() {
            h[386 + i * 12..398 + i * 12].copy_from_slice(format!("{v:011o}\0").as_bytes());
        }
        h[483..495].copy_from_slice(format!("{:011o}\0", 5000).as_bytes());
        b.sealed(h, b"abcde");
        b.file("after", b"x");
        let e = read_all(&b.finish()).unwrap();
        assert_eq!(e.len(), 5);
        for (entry, body) in &e[..4] {
            assert_eq!(entry.path, b"s");
            assert_eq!(entry.size, 5000);
            assert_eq!(entry.sparse.as_ref(), Some(&map));
            assert_eq!(body, b"abcde");
        }
        assert_eq!(e[4].1, b"x");
    }

    #[test]
    fn corrupt_archives() {
        let mut b = Builder::default();
        b.file("a", &[1; 600]);
        let good = b.finish();
        assert!(read_all(&good[..700]).is_err(), "truncated data");
        assert!(read_all(&good[..100]).is_err(), "truncated header");
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert!(read_all(&bad).is_err(), "checksum");
        assert_eq!(read_all(&good[..1536]).unwrap().len(), 1, "no end marker");
        assert_eq!(read_all(&[]).unwrap().len(), 0);
        let mut b = Builder::default();
        b.pax(&[("GNU.sparse.size", b"10"), ("GNU.sparse.map", b"8,5")]).file("s", b"abcde");
        assert!(read_all(&b.finish()).is_err(), "sparse segment beyond the end");
        let mut b = Builder::default();
        b.raw(b"x", b'Z', 0, b"", b"");
        assert!(read_all(&b.finish()).is_err(), "unknown type");
    }
}
