use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{self, Read},
    ops::Range,
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use anyhow::{Context, Result, ensure};
use banka_os::{FileExt, OpenOptionsExt};

use crate::{
    crc32c::crc32c,
    layer,
    tree::{Attrs, InodeId, Name, Node, ROOT, Tree},
};

const BLOCK: usize = 4096;
const BLOCK64: u64 = BLOCK as u64;
const ARENA_BLOCKS: u64 = 1024;
const WRITE_BUFFER: usize = 1 << 20;
const MIN_HOLE: usize = 32 << 10;

const MAX_DATA_BLOCKS: u64 = u32::MAX as u64 - (1 << 24);

const SUPER_OFFSET: usize = 1024;
const SUPER_MAGIC: u32 = 0xe0f5_e1e2;
const COMPAT_SB_CHECKSUM: u32 = 0x1;
const COMPAT_MTIME: u32 = 0x2;
const INODE_SIZE: usize = 64;
const SLOT: u64 = 32;
const FORMAT_EXTENDED: u16 = 1;
const LAYOUT_PLAIN: u16 = 0;
const LAYOUT_INLINE: u16 = 2;
const DIRENT_SIZE: usize = 12;
const XATTR_HEADER: usize = 12;

const S_IFIFO: u16 = 0o010_000;
const S_IFCHR: u16 = 0o020_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFBLK: u16 = 0o060_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub uuid: [u8; 16],
    pub label: [u8; 16],
    pub build_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub size: u64,
    pub inodes: u64,
}

pub fn build<R: Read + Send>(
    output: &Path,
    layers: impl IntoIterator<Item = R>,
    options: &Options,
) -> Result<Summary> {
    let writer = ImageWriter::create(output)?;
    let mut tree = Tree::new();
    for (i, source) in layers.into_iter().enumerate() {
        let layer = layer::convert(source, &writer, &AtomicBool::new(false))
            .with_context(|| format!("cannot convert layer {i}"))?;
        tree.apply(layer.changes).with_context(|| format!("cannot apply layer {i}"))?;
    }
    writer.finish(tree, options)
}

pub(crate) struct ImageWriter {
    file: File,
    next: AtomicU64,
}

impl ImageWriter {
    pub(crate) fn create(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .private()
            .open(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        banka_os::make_sparse(&file)?;
        Ok(Self { file, next: AtomicU64::new(1) })
    }

    pub(crate) fn stream(&self) -> DataStream<'_> {
        DataStream {
            image: self,
            arena: 0..0,
            buffer: Vec::with_capacity(WRITE_BUFFER),
            buffer_at: 0,
            left: 0,
        }
    }

    fn allocate(&self, blocks: u64) -> io::Result<u64> {
        let start = self.next.fetch_add(blocks, Ordering::Relaxed);
        if start.saturating_add(blocks) > MAX_DATA_BLOCKS {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "the image exceeds the 16 TiB limit of EROFS",
            ));
        }
        Ok(start)
    }

    pub(crate) fn finish(self, mut tree: Tree, options: &Options) -> Result<Summary> {
        let data_end = self.next.load(Ordering::Relaxed);
        let plan = Plan::new(&tree, data_end)?;
        tree.retain(|id| plan.nids[id as usize] != UNPLACED);
        self.punch_unreferenced(&tree, data_end).context("cannot release unused image space")?;
        plan.write(&tree, &self.file).context("cannot write the image metadata")?;
        self.file
            .write_all_at(&superblock(&plan, options), 0)
            .context("cannot write the image superblock")?;
        let size = plan.end_block * BLOCK64;
        self.file.set_len(size).context("cannot set the image size")?;
        self.file.sync_all().context("cannot flush the image")?;
        Ok(Summary { size, inodes: plan.items.len() as u64 })
    }

    fn punch_unreferenced(&self, tree: &Tree, data_end: u64) -> io::Result<()> {
        let mut used: Vec<(u64, u64)> = (0..tree.slots() as InodeId)
            .filter_map(|id| match tree.inode(id).node {
                Node::File { start_block, size } if size > 0 => {
                    let start = u64::from(start_block);
                    Some((start, start + size.div_ceil(BLOCK64)))
                }
                _ => None,
            })
            .collect();
        used.sort_unstable();
        let mut at = 1;
        for (start, end) in used.into_iter().chain([(data_end, data_end)]) {
            if start > at {
                match banka_os::punch_hole(&self.file, at * BLOCK64, (start - at) * BLOCK64) {
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(()),
                    r => r?,
                }
            }
            at = at.max(end);
        }
        Ok(())
    }
}

pub(crate) struct DataStream<'a> {
    image: &'a ImageWriter,
    arena: Range<u64>,
    buffer: Vec<u8>,
    buffer_at: u64,
    left: u64,
}

impl DataStream<'_> {
    pub(crate) fn begin(&mut self, size: u64) -> io::Result<u32> {
        debug_assert_eq!(self.left, 0);
        if size == 0 {
            return Ok(0);
        }
        let blocks = size.div_ceil(BLOCK64);
        let start = if blocks <= self.arena.end - self.arena.start || self.extend_arena(blocks) {
            let start = self.arena.start;
            self.arena.start += blocks;
            start
        } else if blocks >= ARENA_BLOCKS / 2 {
            self.image.allocate(blocks)?
        } else {
            let start = self.image.allocate(ARENA_BLOCKS)?;
            self.arena = start + blocks..start + ARENA_BLOCKS;
            start
        };
        let at = start * BLOCK64;
        if self.buffer_at + self.buffer.len() as u64 != at {
            self.flush()?;
            self.buffer_at = at;
        }
        self.left = size;
        u32::try_from(start).map_err(|_| io::ErrorKind::FileTooLarge.into())
    }

    fn extend_arena(&mut self, blocks: u64) -> bool {
        let old = self.arena.end;
        if old == 0 {
            return false;
        }
        let missing = blocks - (old - self.arena.start);
        let new = old + missing.max(ARENA_BLOCKS);
        if new > MAX_DATA_BLOCKS
            || self.image.next.compare_exchange(old, new, Ordering::Relaxed, Ordering::Relaxed).is_err()
        {
            return false;
        }
        self.arena.end = new;
        true
    }

    pub(crate) fn write(&mut self, mut data: &[u8]) -> io::Result<()> {
        debug_assert!(data.len() as u64 <= self.left);
        self.left -= data.len() as u64;
        while !data.is_empty() {
            if self.buffer.len() == WRITE_BUFFER {
                self.flush()?;
            }
            let n = data.len().min(WRITE_BUFFER - self.buffer.len());
            self.buffer.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        Ok(())
    }

    pub(crate) fn write_zeros(&mut self, len: u64) -> io::Result<()> {
        debug_assert!(len <= self.left);
        self.left -= len;
        let room = (WRITE_BUFFER - self.buffer.len()) as u64;
        if len <= room {
            self.buffer.resize(self.buffer.len() + len as usize, 0);
            return Ok(());
        }
        let pad = self.buffer.len().next_multiple_of(BLOCK) - self.buffer.len();
        self.buffer.resize(self.buffer.len() + pad, 0);
        self.flush()?;
        let rest = len - pad as u64;
        self.buffer_at += rest / BLOCK64 * BLOCK64;
        self.buffer.resize((rest % BLOCK64) as usize, 0);
        Ok(())
    }

    pub(crate) fn end(&mut self) {
        debug_assert_eq!(self.left, 0);
        self.buffer.resize(self.buffer.len().next_multiple_of(BLOCK), 0);
    }

    pub(crate) fn finish(mut self) -> io::Result<()> {
        self.flush()?;
        let _ = self.image.next.compare_exchange(
            self.arena.end,
            self.arena.start,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        let len = self.buffer.len() as u64;
        for data in non_zero_runs(&self.buffer) {
            self.image.file.write_all_at(&self.buffer[data.clone()], self.buffer_at + data.start as u64)?;
        }
        banka_os::start_writeback(&self.image.file, self.buffer_at, len);
        self.buffer_at += len;
        self.buffer.clear();
        Ok(())
    }
}

fn non_zero_runs(buffer: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let is_zero = |at: usize| {
        let chunk = &buffer[at..buffer.len().min(at + MIN_HOLE)];
        let (words, rest) = chunk.as_chunks::<16>();
        words.iter().all(|w| u128::from_ne_bytes(*w) == 0) && rest.iter().all(|&b| b == 0)
    };
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < buffer.len() && is_zero(at) {
            at += MIN_HOLE;
        }
        if at >= buffer.len() {
            return None;
        }
        let start = at;
        while at < buffer.len() && !is_zero(at) {
            at += MIN_HOLE;
        }
        Some(start..at.min(buffer.len()))
    })
}

const UNPLACED: u32 = u32::MAX;

struct Item {
    id: InodeId,
    parent: InodeId,
    size: u64,
    layout: u16,
    block: u32,
}

struct Plan {
    items: Vec<Item>,
    nids: Vec<u32>,
    nlinks: Vec<u32>,
    meta_block: u64,
    extra_block: u64,
    end_block: u64,
}

impl Plan {
    fn new(tree: &Tree, meta_block: u64) -> Result<Self> {
        let mut plan = Self {
            items: Vec::new(),
            nids: vec![UNPLACED; tree.slots()],
            nlinks: vec![0; tree.slots()],
            meta_block,
            extra_block: 0,
            end_block: 0,
        };
        let mut queue = VecDeque::from([(ROOT, ROOT)]);
        let mut at = 0u64;
        let mut extra = 0u64;
        plan.nlinks[ROOT as usize] = 1;
        plan.nids[ROOT as usize] = 0;
        while let Some((id, parent)) = queue.pop_front() {
            let inode = tree.inode(id);
            let head = INODE_SIZE + xattr_size(&inode.attrs)?;
            let (size, inline) = match &inode.node {
                Node::Dir(children) => {
                    for &child in children.values() {
                        plan.nlinks[child as usize] += 1;
                        if matches!(tree.inode(child).node, Node::Dir(_)) {
                            plan.nlinks[id as usize] += 1;
                        }
                        if plan.nids[child as usize] == UNPLACED {
                            plan.nids[child as usize] = 0;
                            queue.push_back((child, id));
                        }
                    }
                    plan.nlinks[id as usize] += 1;
                    let size = dir_size(&dir_entries(children, id, parent));
                    (size, (size % BLOCK64) as usize)
                }
                Node::Symlink(target) => (target.len() as u64, target.len() % BLOCK),
                Node::File { size, .. } => (*size, 0),
                _ => (0, 0),
            };
            // An inode must not cross a block boundary. Its inline tail must not either, and the
            // kernel wants the tail of short links in the same block as the inode.
            let fits = |at: u64, inline: usize| {
                let end = if inline == 0 { INODE_SIZE } else { head + inline };
                at % BLOCK64 + end as u64 <= BLOCK64
            };
            let next_block = at.next_multiple_of(BLOCK64);
            let (position, inline) = if fits(at, inline) {
                (at, inline)
            } else if fits(next_block, inline) {
                (next_block, inline)
            } else if fits(at, 0) {
                (at, 0)
            } else {
                (next_block, 0)
            };
            let has_extra = matches!(inode.node, Node::Dir(_) | Node::Symlink(_));
            let mut block = 0;
            if has_extra {
                block = extra;
                extra += if inline > 0 { size / BLOCK64 } else { size.div_ceil(BLOCK64) };
            }
            plan.nids[id as usize] = u32::try_from(position / SLOT)
                .ok()
                .filter(|&n| n != UNPLACED)
                .context("the image has too much metadata")?;
            plan.items.push(Item {
                id,
                parent,
                size,
                layout: if inline > 0 { LAYOUT_INLINE } else { LAYOUT_PLAIN },
                block: u32::try_from(block).context("the image has too much metadata")?,
            });
            at = (position + (head + inline) as u64).next_multiple_of(SLOT);
        }
        plan.extra_block = meta_block + at.div_ceil(BLOCK64);
        plan.end_block = plan.extra_block + extra;
        ensure!(plan.end_block <= u64::from(u32::MAX), "the image exceeds the 16 TiB limit of EROFS");
        for item in &mut plan.items {
            item.block += plan.extra_block as u32;
        }
        Ok(plan)
    }

    fn write(&self, tree: &Tree, file: &File) -> io::Result<()> {
        let base = self.meta_block * BLOCK64;
        let mut inodes = Appender::new(file, base);
        let mut extra = Appender::new(file, self.extra_block * BLOCK64);
        let mut block = Vec::with_capacity(BLOCK);
        for (index, item) in self.items.iter().enumerate() {
            let inode = tree.inode(item.id);
            let nid = self.nids[item.id as usize];
            inodes.pad_to(base + u64::from(nid) * SLOT)?;
            inodes.write(&self.inode(item, index as u32 + 1, &inode.attrs, &inode.node))?;
            write_xattrs(&inode.attrs, &mut inodes)?;
            let inline = item.layout == LAYOUT_INLINE;
            match &inode.node {
                Node::Symlink(target) if inline => inodes.write(target)?,
                Node::Symlink(target) => {
                    extra.write(target)?;
                    extra.pad_block()?;
                }
                Node::Dir(children) => {
                    let entries = dir_entries(children, item.id, item.parent);
                    let mut rest = &entries[..];
                    while !rest.is_empty() {
                        let (now, later) = rest.split_at(dir_block_len(rest).0);
                        rest = later;
                        block.clear();
                        self.dir_block(tree, now, &mut block);
                        if later.is_empty() && inline {
                            inodes.write(&block)?;
                        } else {
                            extra.write(&block)?;
                            extra.pad_block()?;
                        }
                    }
                }
                _ => {}
            }
        }
        inodes.pad_block()?;
        inodes.flush()?;
        extra.flush()
    }

    fn inode(&self, item: &Item, ino: u32, attrs: &Attrs, node: &Node) -> [u8; INODE_SIZE] {
        let rdev = |major: u32, minor: u32| minor & 0xff | major << 8 | (minor & !0xff) << 12;
        let (kind, location) = match *node {
            Node::Dir(_) => (S_IFDIR, item.block),
            Node::Symlink(_) => (S_IFLNK, item.block),
            Node::File { start_block, .. } => (S_IFREG, start_block),
            Node::CharDevice { major, minor } => (S_IFCHR, rdev(major, minor)),
            Node::BlockDevice { major, minor } => (S_IFBLK, rdev(major, minor)),
            Node::Fifo => (S_IFIFO, 0),
        };
        let xattrs = xattr_size(attrs).unwrap_or(0);
        let xattr_count = if xattrs == 0 { 0 } else { ((xattrs - XATTR_HEADER) / 4 + 1) as u16 };
        let mut b = [0; INODE_SIZE];
        put(&mut b, 0, &(FORMAT_EXTENDED | item.layout << 1).to_le_bytes());
        put(&mut b, 2, &xattr_count.to_le_bytes());
        put(&mut b, 4, &(kind | attrs.mode & 0o7777).to_le_bytes());
        put(&mut b, 8, &item.size.to_le_bytes());
        put(&mut b, 16, &location.to_le_bytes());
        put(&mut b, 20, &ino.to_le_bytes());
        put(&mut b, 24, &attrs.uid.to_le_bytes());
        put(&mut b, 28, &attrs.gid.to_le_bytes());
        put(&mut b, 32, &attrs.mtime.sec.to_le_bytes());
        put(&mut b, 40, &attrs.mtime.nsec.to_le_bytes());
        put(&mut b, 44, &self.nlinks[item.id as usize].to_le_bytes());
        b
    }

    fn dir_block(&self, tree: &Tree, entries: &[(&[u8], InodeId)], out: &mut Vec<u8>) {
        let mut name_at = entries.len() * DIRENT_SIZE;
        for (name, id) in entries {
            let file_type: u8 = match tree.inode(*id).node {
                Node::File { .. } => 1,
                Node::Dir(_) => 2,
                Node::CharDevice { .. } => 3,
                Node::BlockDevice { .. } => 4,
                Node::Fifo => 5,
                Node::Symlink(_) => 7,
            };
            out.extend_from_slice(&u64::from(self.nids[*id as usize]).to_le_bytes());
            out.extend_from_slice(&(name_at as u16).to_le_bytes());
            out.extend_from_slice(&[file_type, 0]);
            name_at += name.len();
        }
        for (name, _) in entries {
            out.extend_from_slice(name);
        }
    }
}

fn put(block: &mut [u8], at: usize, value: &[u8]) {
    block[at..at + value.len()].copy_from_slice(value);
}

fn dir_entries(
    children: &std::collections::BTreeMap<Name, InodeId>,
    id: InodeId,
    parent: InodeId,
) -> Vec<(&[u8], InodeId)> {
    let mut entries = Vec::with_capacity(children.len() + 2);
    entries.extend(children.iter().map(|(name, &id)| (&**name, id)));
    for dot in [(&b"."[..], id), (&b".."[..], parent)] {
        let at = entries.partition_point(|(name, _)| *name < dot.0);
        entries.insert(at, dot);
    }
    entries
}

fn dir_block_len(entries: &[(&[u8], InodeId)]) -> (usize, usize) {
    let mut used = 0;
    for (i, (name, _)) in entries.iter().enumerate() {
        let len = DIRENT_SIZE + name.len();
        if used + len > BLOCK {
            return (i, used);
        }
        used += len;
    }
    (entries.len(), used)
}

fn dir_size(mut entries: &[(&[u8], InodeId)]) -> u64 {
    let mut size = 0;
    loop {
        let (count, used) = dir_block_len(entries);
        entries = &entries[count..];
        if entries.is_empty() {
            return size + used as u64;
        }
        size += BLOCK64;
    }
}

fn xattr_index(name: &[u8]) -> Option<(u8, &[u8])> {
    match name {
        b"system.posix_acl_access" => return Some((2, b"")),
        b"system.posix_acl_default" => return Some((3, b"")),
        // Leftovers of the build host's overlayfs would confuse the guest's.
        _ if name.starts_with(b"trusted.overlay.") => return None,
        _ => {}
    }
    [(1, &b"user."[..]), (4, b"trusted."), (6, b"security.")]
        .into_iter()
        .find_map(|(index, prefix)| Some((index, name.strip_prefix(prefix)?)))
        .filter(|(_, rest)| !rest.is_empty())
}

fn encoded_xattrs(attrs: &Attrs) -> impl Iterator<Item = (u8, &[u8], &[u8])> {
    attrs.xattrs.iter().filter_map(|(name, value)| {
        let (index, rest) = xattr_index(name)?;
        Some((index, rest, &**value))
    })
}

fn xattr_size(attrs: &Attrs) -> Result<usize> {
    let mut size = 0;
    for (_, name, value) in encoded_xattrs(attrs) {
        ensure!(
            name.len() <= 255 && value.len() <= usize::from(u16::MAX),
            "the extended attribute {:?} is too large",
            String::from_utf8_lossy(&name[..name.len().min(255)])
        );
        size += (4 + name.len() + value.len()).next_multiple_of(4);
    }
    ensure!(size / 4 < usize::from(u16::MAX), "the extended attributes of a file exceed 256 KiB");
    Ok(if size == 0 { 0 } else { size + XATTR_HEADER })
}

fn write_xattrs(attrs: &Attrs, out: &mut Appender<'_>) -> io::Result<()> {
    let mut first = true;
    for (index, name, value) in encoded_xattrs(attrs) {
        if std::mem::take(&mut first) {
            out.write(&[0; XATTR_HEADER])?;
        }
        let [lo, hi] = (value.len() as u16).to_le_bytes();
        out.write(&[name.len() as u8, index, lo, hi])?;
        out.write(name)?;
        out.write(value)?;
        let len = 4 + name.len() + value.len();
        out.write(&[0; 4][..len.next_multiple_of(4) - len])?;
    }
    Ok(())
}

fn superblock(plan: &Plan, options: &Options) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    let sb = &mut block[SUPER_OFFSET..];
    put(sb, 0, &SUPER_MAGIC.to_le_bytes());
    put(sb, 8, &(COMPAT_SB_CHECKSUM | COMPAT_MTIME).to_le_bytes());
    sb[12] = BLOCK.trailing_zeros() as u8;
    put(sb, 14, &0u16.to_le_bytes());
    put(sb, 16, &(plan.items.len() as u64).to_le_bytes());
    put(sb, 24, &options.build_time.to_le_bytes());
    put(sb, 36, &(plan.end_block as u32).to_le_bytes());
    put(sb, 40, &(plan.meta_block as u32).to_le_bytes());
    put(sb, 48, &options.uuid);
    put(sb, 64, &options.label);
    let checksum = crc32c(!0, sb);
    put(sb, 4, &checksum.to_le_bytes());
    block
}

struct Appender<'a> {
    file: &'a File,
    at: u64,
    buffer: Vec<u8>,
}

impl<'a> Appender<'a> {
    fn new(file: &'a File, at: u64) -> Self {
        Self { file, at, buffer: Vec::with_capacity(WRITE_BUFFER) }
    }

    fn position(&self) -> u64 {
        self.at + self.buffer.len() as u64
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if self.buffer.len() + data.len() > WRITE_BUFFER {
            self.flush()?;
        }
        self.buffer.extend_from_slice(data);
        Ok(())
    }

    fn pad_to(&mut self, position: u64) -> io::Result<()> {
        let pad = position - self.position();
        debug_assert!(pad <= BLOCK64);
        self.write(&[0; BLOCK][..pad as usize])
    }

    fn pad_block(&mut self) -> io::Result<()> {
        self.pad_to(self.position().next_multiple_of(BLOCK64))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.write_all_at(&self.buffer, self.at)?;
        self.at += self.buffer.len() as u64;
        self.buffer.clear();
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
