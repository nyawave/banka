use std::{
    fs::{self, File, OpenOptions},
    ops::Range,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, ensure};
use banka_os::{FileExt, OpenOptionsExt};
use ring::rand::{SecureRandom, SystemRandom};

use crate::{Digest, crc32c::crc32c};

const BLOCK: usize = 4096;
const BLOCK64: u64 = BLOCK as u64;
const BLOCKS_PER_GROUP: u64 = BLOCK64 * 8;
const GROUPS_PER_FLEX: u64 = 16;
const INODE_SIZE: usize = 256;
const INODES_PER_BLOCK: u64 = (BLOCK / INODE_SIZE) as u64;
const EXTRA_ISIZE: u16 = 32;
const DESC_SIZE: usize = 64;
const MIN_SIZE: u64 = 16 << 20;

const ROOT_INODE: u32 = 2;
const JOURNAL_INODE: u32 = 8;
const LOST_FOUND_INODE: u32 = 11;
const LOST_FOUND_BLOCKS: u64 = 4;

const COMPAT: u32 = 0x4 /* has_journal */ | 0x8 /* ext_attr */ | 0x20 /* dir_index */;
const INCOMPAT: u32 =
    0x2 /* filetype */ | 0x40 /* extents */ | 0x80 /* 64bit */ | 0x200 /* flex_bg */;
const RO_COMPAT: u32 = 0x1 /* sparse_super */
    | 0x2 /* large_file */
    | 0x8 /* huge_file */
    | 0x20 /* dir_nlink */
    | 0x40 /* extra_isize */
    | 0x400 /* metadata_csum */;

const BG_INODE_UNINIT: u16 = 1;
const BG_BLOCK_UNINIT: u16 = 2;
const BG_INODE_ZEROED: u16 = 4;

const DIR_TYPE: u8 = 2;
const MODE_DIR: u16 = 0o040_000;
const MODE_FILE: u16 = 0o100_000;
const FLAG_EXTENTS: u32 = 0x8_0000;

#[derive(Debug, Clone)]
pub struct Options {
    pub label: String,
    pub uuid: Option<[u8; 16]>,
    pub inode_ratio: u64,
    pub journal_size: Option<u64>,
    pub reserved_percent: u8,
    pub root_uid: u32,
    pub root_gid: u32,
    pub root_mode: u16,
    pub time: Option<SystemTime>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            label: String::new(),
            uuid: None,
            inode_ratio: 16384,
            journal_size: None,
            reserved_percent: 0,
            root_uid: 0,
            root_gid: 0,
            root_mode: 0o755,
            time: None,
        }
    }
}

/// The content is not flushed to disk: the first journal commit of the guest does that.
pub fn format(path: &Path, size: u64, options: &Options) -> Result<()> {
    let layout = Layout::new(size, options)
        .with_context(|| format!("cannot create an ext4 filesystem of {size} bytes"))?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .private()
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    let result = banka_os::make_sparse(&file)
        .and_then(|()| file.set_len(size))
        .map_err(anyhow::Error::from)
        .and_then(|()| layout.write(&file))
        .with_context(|| format!("cannot write {}", path.display()));
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

struct Group {
    block_bitmap: u64,
    inode_bitmap: u64,
    inode_table: u64,
}

struct Layout {
    blocks: u64,
    gdt_blocks: u64,
    inodes_per_group: u64,
    groups: Vec<Group>,
    used: Vec<Vec<Range<u64>>>,
    journal: Vec<Range<u64>>,
    root: Range<u64>,
    lost_found: Range<u64>,

    label: [u8; 16],
    uuid: [u8; 16],
    seed: u32,
    time: i64,
    reserved_blocks: u64,
    root_uid: u32,
    root_gid: u32,
    root_mode: u16,
}

struct Allocator {
    at: u64,
    end: u64,
    obstacles: Vec<Range<u64>>,
    used: Vec<Range<u64>>,
}

impl Allocator {
    fn contiguous(&mut self, len: u64) -> Result<Range<u64>> {
        while let Some(o) = self.obstacles.iter().find(|o| o.start < self.at + len && self.at < o.end) {
            self.at = o.end;
        }
        let range = self.at..self.at + len;
        ensure!(range.end <= self.end, "it is too small for its metadata");
        self.at = range.end;
        self.used.push(range.clone());
        Ok(range)
    }

    fn pieces(&mut self, mut len: u64) -> Result<Vec<Range<u64>>> {
        let mut out = Vec::new();
        while len > 0 {
            if let Some(o) = self.obstacles.iter().find(|o| o.contains(&self.at)) {
                self.at = o.end;
                continue;
            }
            let limit = self
                .obstacles
                .iter()
                .map(|o| o.start)
                .filter(|&start| start > self.at)
                .min()
                .unwrap_or(self.end);
            let piece = len.min(limit.saturating_sub(self.at)).min(1 << 15);
            ensure!(piece > 0, "it is too small for its journal");
            out.push(self.contiguous(piece)?);
            len -= piece;
        }
        Ok(out)
    }
}

fn has_super(group: u64) -> bool {
    group <= 1
        || [3, 5, 7].into_iter().any(|base| {
            let mut power = base;
            while power < group {
                power *= base;
            }
            power == group
        })
}

impl Layout {
    fn new(size: u64, options: &Options) -> Result<Self> {
        ensure!(size >= MIN_SIZE, "the minimum is {MIN_SIZE} bytes");
        ensure!(options.inode_ratio >= BLOCK64, "the inode ratio must be at least {BLOCK}");
        ensure!(options.reserved_percent <= 50, "at most 50 % can be reserved");
        ensure!(options.label.len() <= 16, "the label exceeds 16 bytes");
        let mut label = [0; 16];
        label[..options.label.len()].copy_from_slice(options.label.as_bytes());

        let mut blocks = size / BLOCK64;
        ensure!(blocks < u64::from(u32::MAX), "the maximum is 16 TiB with 4 KiB blocks");
        let (group_count, gdt_blocks, inodes_per_group) = loop {
            let groups = blocks.div_ceil(BLOCKS_PER_GROUP);
            let gdt = (groups * DESC_SIZE as u64).div_ceil(BLOCK64);
            let inodes = (blocks * BLOCK64 / options.inode_ratio)
                .div_ceil(groups)
                .next_multiple_of(INODES_PER_BLOCK)
                .clamp(INODES_PER_BLOCK, BLOCKS_PER_GROUP)
                .min(u64::from(u32::MAX) / groups / INODES_PER_BLOCK * INODES_PER_BLOCK);
            let rest = blocks % BLOCKS_PER_GROUP;
            let overhead = if has_super(groups - 1) { 1 + gdt } else { 0 };
            if groups > 1 && rest > 0 && rest < overhead + 2 + inodes / INODES_PER_BLOCK + 50 {
                blocks -= rest;
                continue;
            }
            break (groups, gdt, inodes);
        };

        let uuid = match options.uuid {
            Some(uuid) => uuid,
            None => {
                let mut uuid = [0; 16];
                SystemRandom::new()
                    .fill(&mut uuid)
                    .map_err(|_| anyhow!("the system has no random numbers"))?;
                uuid[6] = uuid[6] & 0x0f | 0x40;
                uuid[8] = uuid[8] & 0x3f | 0x80;
                uuid
            }
        };
        let time = match options.time.unwrap_or_else(SystemTime::now).duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs())?,
            Err(_) => 0,
        };
        let mut layout = Self {
            blocks,
            gdt_blocks,
            inodes_per_group,
            groups: Vec::with_capacity(group_count as usize),
            used: Vec::new(),
            journal: Vec::new(),
            root: 0..0,
            lost_found: 0..0,
            label,
            uuid,
            seed: crc32c(!0, &uuid),
            time,
            reserved_blocks: blocks * u64::from(options.reserved_percent) / 100,
            root_uid: options.root_uid,
            root_gid: options.root_gid,
            root_mode: options.root_mode & 0o7777,
        };
        layout.place(group_count, journal_blocks(blocks, options.journal_size)?)?;
        Ok(layout)
    }

    fn place(&mut self, group_count: u64, journal: u64) -> Result<()> {
        let table_blocks = self.inodes_per_group / INODES_PER_BLOCK;
        for first in (0..group_count).step_by(GROUPS_PER_FLEX as usize) {
            let members = first..group_count.min(first + GROUPS_PER_FLEX);
            let count = members.end - members.start;
            let obstacles: Vec<_> = members
                .clone()
                .filter(|&g| has_super(g))
                .map(|g| {
                    let start = g * BLOCKS_PER_GROUP;
                    start..start + 1 + self.gdt_blocks
                })
                .collect();
            let mut alloc = Allocator {
                at: first * BLOCKS_PER_GROUP,
                end: self.blocks.min(members.end * BLOCKS_PER_GROUP),
                used: obstacles.clone(),
                obstacles,
            };
            let block_bitmaps = alloc.contiguous(count)?;
            let inode_bitmaps = alloc.contiguous(count)?;
            for i in 0..count {
                self.groups.push(Group {
                    block_bitmap: block_bitmaps.start + i,
                    inode_bitmap: inode_bitmaps.start + i,
                    inode_table: alloc.contiguous(table_blocks)?.start,
                });
            }
            if first == 0 {
                self.root = alloc.contiguous(1)?;
                self.lost_found = alloc.contiguous(LOST_FOUND_BLOCKS)?;
                self.journal = alloc.pieces(journal)?;
                ensure!(
                    self.journal.len() <= 4,
                    "a journal of {journal} blocks is too fragmented, choose a smaller one"
                );
            }
            self.used.push(alloc.used);
        }
        Ok(())
    }

    fn group_range(&self, group: u64) -> Range<u64> {
        let start = group * BLOCKS_PER_GROUP;
        start..self.blocks.min(start + BLOCKS_PER_GROUP)
    }

    fn write(&self, file: &File) -> Result<()> {
        let at = |block: u64| block * BLOCK64;
        let mut descriptors = vec![0; (self.gdt_blocks * BLOCK64) as usize];
        let mut free_blocks = 0;
        for (index, group) in self.groups.iter().enumerate() {
            let range = self.group_range(index as u64);
            let used: Vec<Range<u64>> = self.used[index / GROUPS_PER_FLEX as usize]
                .iter()
                .map(|r| r.start.max(range.start)..r.end.min(range.end))
                .filter(|r| r.start < r.end)
                .collect();
            let free = range.end - range.start - used.iter().map(|r| r.end - r.start).sum::<u64>();
            free_blocks += free;

            let mut flags = BG_INODE_ZEROED;
            let mut block_sum = 0;
            // The kernel derives the bitmap of an uninitialised group from the position of the
            // superblock copies alone, so everything else must be spelled out.
            let own_only = used.len() == usize::from(has_super(index as u64));
            if own_only && index + 1 < self.groups.len() && index > 0 {
                flags |= BG_BLOCK_UNINIT;
            } else {
                let mut bitmap = [0; BLOCK];
                for r in &used {
                    set_bits(&mut bitmap, r.start - range.start..r.end - range.start);
                }
                set_bits(&mut bitmap, range.end - range.start..BLOCKS_PER_GROUP);
                block_sum = crc32c(self.seed, &bitmap);
                file.write_all_at(&bitmap, at(group.block_bitmap))?;
            }

            let mut free_inodes = self.inodes_per_group;
            let mut directories = 0u16;
            let mut inode_sum = 0;
            if index == 0 {
                free_inodes -= u64::from(LOST_FOUND_INODE);
                directories = 2;
                let mut bitmap = [0; BLOCK];
                set_bits(&mut bitmap, 0..LOST_FOUND_INODE.into());
                set_bits(&mut bitmap, self.inodes_per_group..BLOCKS_PER_GROUP);
                inode_sum = crc32c(self.seed, &bitmap[..self.inodes_per_group as usize / 8]);
                file.write_all_at(&bitmap, at(group.inode_bitmap))?;
            } else {
                flags |= BG_INODE_UNINIT;
            }

            let start = index * DESC_SIZE;
            let d = &mut descriptors[start..start + DESC_SIZE];
            for (lo, value) in [(0, group.block_bitmap), (4, group.inode_bitmap), (8, group.inode_table)] {
                put32(d, lo, value as u32);
                put32(d, 32 + lo, (value >> 32) as u32);
            }
            put16(d, 0x0c, free as u16);
            put16(d, 0x2c, (free >> 16) as u16);
            put16(d, 0x0e, free_inodes as u16);
            put16(d, 0x2e, (free_inodes >> 16) as u16);
            put16(d, 0x10, directories);
            put16(d, 0x12, flags);
            put16(d, 0x18, block_sum as u16);
            put16(d, 0x38, (block_sum >> 16) as u16);
            put16(d, 0x1a, inode_sum as u16);
            put16(d, 0x3a, (inode_sum >> 16) as u16);
            put16(d, 0x1c, free_inodes as u16);
            put16(d, 0x32, (free_inodes >> 16) as u16);
            let sum = crc32c(crc32c(self.seed, &(index as u32).to_le_bytes()), d);
            put16(d, 0x1e, sum as u16);
        }

        self.write_directories(file)?;
        file.write_all_at(&self.journal_superblock(), at(self.journal[0].start))?;
        file.write_all_at(&self.first_inodes(), at(self.groups[0].inode_table))?;

        for group in (0..self.groups.len() as u64).filter(|&g| has_super(g)) {
            let start = at(group * BLOCKS_PER_GROUP);
            file.write_all_at(&descriptors, start + BLOCK64)?;
            let offset = if group == 0 { 1024 } else { 0 };
            file.write_all_at(&self.superblock(group as u16, free_blocks), start + offset)?;
        }
        Ok(())
    }

    fn write_directories(&self, file: &File) -> Result<()> {
        let lost_found: &[(&[u8], u32)] = &[(b".", LOST_FOUND_INODE), (b"..", ROOT_INODE)];
        let root: &[(&[u8], u32)] =
            &[(b".", ROOT_INODE), (b"..", ROOT_INODE), (b"lost+found", LOST_FOUND_INODE)];
        let unused: &[(&[u8], u32)] = &[(b"", 0)];
        let write = |block: u64, inode, entries| {
            file.write_all_at(&self.directory_block(inode, entries), block * BLOCK64)
        };
        write(self.root.start, ROOT_INODE, root)?;
        for block in self.lost_found.clone() {
            let entries = if block == self.lost_found.start { lost_found } else { unused };
            write(block, LOST_FOUND_INODE, entries)?;
        }
        Ok(())
    }

    fn directory_block(&self, inode: u32, entries: &[(&[u8], u32)]) -> [u8; BLOCK] {
        const TAIL: usize = 12;
        let mut b = [0; BLOCK];
        let mut at = 0;
        for (i, (name, target)) in entries.iter().enumerate() {
            let len =
                if i + 1 == entries.len() { BLOCK - TAIL - at } else { (8 + name.len()).next_multiple_of(4) };
            put32(&mut b, at, *target);
            put16(&mut b, at + 4, len as u16);
            b[at + 6] = name.len() as u8;
            b[at + 7] = if *target == 0 { 0 } else { DIR_TYPE };
            b[at + 8..at + 8 + name.len()].copy_from_slice(name);
            at += len;
        }
        // The checksum hides in something that looks like an unused entry.
        put16(&mut b, at + 4, TAIL as u16);
        b[at + 7] = 0xde;
        let sum = crc32c(self.inode_seed(inode), &b[..at]);
        put32(&mut b, at + 8, sum);
        b
    }

    fn inode_seed(&self, inode: u32) -> u32 {
        crc32c(crc32c(self.seed, &inode.to_le_bytes()), &[0; 4])
    }

    fn first_inodes(&self) -> [u8; BLOCK] {
        let mut table = [0; BLOCK];
        let owner = (self.root_uid, self.root_gid);
        let lost_found = std::slice::from_ref(&self.lost_found);
        let root = std::slice::from_ref(&self.root);
        for (number, mode, links, owner, extents) in [
            (ROOT_INODE, MODE_DIR | self.root_mode, 3, owner, root),
            (JOURNAL_INODE, MODE_FILE | 0o600, 1, (0, 0), &self.journal),
            (LOST_FOUND_INODE, MODE_DIR | 0o700, 2, (0, 0), lost_found),
        ] {
            let at = (number as usize - 1) * INODE_SIZE;
            table[at..at + INODE_SIZE].copy_from_slice(&self.inode(number, mode, links, owner, extents));
        }
        table
    }

    fn inode(
        &self,
        number: u32,
        mode: u16,
        links: u16,
        (uid, gid): (u32, u32),
        extents: &[Range<u64>],
    ) -> [u8; INODE_SIZE] {
        let blocks: u64 = extents.iter().map(|r| r.end - r.start).sum();
        let size = blocks * BLOCK64;
        let mut b = [0; INODE_SIZE];
        put16(&mut b, 0x00, mode);
        put16(&mut b, 0x02, uid as u16);
        put16(&mut b, 0x78, (uid >> 16) as u16);
        put16(&mut b, 0x18, gid as u16);
        put16(&mut b, 0x7a, (gid >> 16) as u16);
        put32(&mut b, 0x04, size as u32);
        put32(&mut b, 0x6c, (size >> 32) as u32);
        put16(&mut b, 0x1a, links);
        put32(&mut b, 0x1c, (blocks * BLOCK64 / 512) as u32);
        put32(&mut b, 0x20, FLAG_EXTENTS);
        b[0x28..0x64].copy_from_slice(&extent_root(extents));
        put16(&mut b, 0x80, EXTRA_ISIZE);
        let epoch = ((self.time - i64::from(self.time as i32)) >> 32) as u32 & 3;
        for (seconds, extra) in [(0x08, 0x8c), (0x0c, 0x84), (0x10, 0x88), (0x90, 0x94)] {
            put32(&mut b, seconds, self.time as u32);
            put32(&mut b, extra, epoch);
        }
        let sum = crc32c(self.inode_seed(number), &b);
        put16(&mut b, 0x7c, sum as u16);
        put16(&mut b, 0x82, (sum >> 16) as u16);
        b
    }

    /// The superblock of an empty JBD2 journal. Unlike the rest of ext4 it is big-endian.
    fn journal_superblock(&self) -> [u8; BLOCK] {
        let mut b = [0; BLOCK];
        let blocks: u64 = self.journal.iter().map(|r| r.end - r.start).sum();
        for (at, value) in [
            (0x00, 0xc03b_3998), // magic
            (0x04, 4),           // superblock, version 2
            (0x0c, BLOCK as u32),
            (0x10, blocks as u32),
            (0x14, 1), // first block of the log
            (0x18, 1), // first expected sequence number
            (0x40, 1), // number of users
        ] {
            b[at..at + 4].copy_from_slice(&u32::to_be_bytes(value));
        }
        b
    }

    fn superblock(&self, group: u16, free_blocks: u64) -> [u8; 1024] {
        let mut b = [0; 1024];
        let groups = self.groups.len() as u64;
        let inodes = groups * self.inodes_per_group;
        let time = self.time as u32;
        let split = |v: u64| (v as u32, (v >> 32) as u32);
        for (lo, hi, value) in
            [(0x04, 0x150, self.blocks), (0x08, 0x154, self.reserved_blocks), (0x0c, 0x158, free_blocks)]
        {
            put32(&mut b, lo, split(value).0);
            put32(&mut b, hi, split(value).1);
        }
        for (at, value) in [
            (0x00, inodes as u32),
            (0x10, inodes as u32 - LOST_FOUND_INODE),
            (0x18, BLOCK.trailing_zeros() - 10),
            (0x1c, BLOCK.trailing_zeros() - 10),
            (0x20, BLOCKS_PER_GROUP as u32),
            (0x24, BLOCKS_PER_GROUP as u32),
            (0x28, self.inodes_per_group as u32),
            (0x30, time), // last write
            (0x40, time), // last check
            (0x4c, 1),    // revision with dynamic inode sizes
            (0x54, LOST_FOUND_INODE),
            (0x5c, COMPAT),
            (0x60, INCOMPAT),
            (0x64, RO_COMPAT),
            (0xe0, JOURNAL_INODE),
            (0x100, 0xc),  // default mount options user_xattr and acl
            (0x108, time), // creation
            // Signedness of `char` in directory hashes.
            (0x160, if cfg!(any(target_arch = "x86_64", target_arch = "x86")) { 1 } else { 2 }),
        ] {
            put32(&mut b, at, value);
        }
        for (at, value) in [
            (0x36, 0xffff), // no periodic check
            (0x38, 0xef53), // magic
            (0x3a, 1),      // cleanly unmounted
            (0x3c, 1),      // continue on errors
            (0x58, INODE_SIZE as u16),
            (0x5a, group),
            (0xfe, DESC_SIZE as u16),
            (0x15c, EXTRA_ISIZE),
            (0x15e, EXTRA_ISIZE),
        ] {
            put16(&mut b, at, value);
        }
        b[0x68..0x78].copy_from_slice(&self.uuid);
        b[0x78..0x88].copy_from_slice(&self.label);
        let hash_seed = Digest::of(&[&self.uuid[..], b"ext4 directory hash"].concat());
        b[0xec..0xfc].copy_from_slice(&hash_seed.as_bytes()[..16]);
        b[0xfc] = 1; // half MD4
        b[0xfd] = 1;
        let journal_blocks: u64 = self.journal.iter().map(|r| r.end - r.start).sum();
        b[0x10c..0x148].copy_from_slice(&extent_root(&self.journal));
        put32(&mut b, 0x148, split(journal_blocks * BLOCK64).1);
        put32(&mut b, 0x14c, split(journal_blocks * BLOCK64).0);
        for (at, time) in [(0x274, self.time), (0x276, self.time), (0x277, self.time)] {
            b[at] = (time >> 32) as u8;
        }
        b[0x174] = GROUPS_PER_FLEX.trailing_zeros() as u8;
        b[0x175] = 1; // CRC-32C
        let overhead = self.blocks - free_blocks - 1 - LOST_FOUND_BLOCKS;
        put32(&mut b, 0x248, overhead as u32);
        let sum = crc32c(!0, &b[..0x3fc]);
        put32(&mut b, 0x3fc, sum);
        b
    }
}

fn journal_blocks(blocks: u64, wanted: Option<u64>) -> Result<u64> {
    let Some(bytes) = wanted else {
        return Ok(match blocks {
            0..0x8000 => 1024,
            0x8000..0x4_0000 => 4096,
            0x4_0000..0x8_0000 => 8192,
            _ => 16384,
        });
    };
    let journal = bytes / BLOCK64;
    ensure!((1024..=65536).contains(&journal), "the journal must have between 4 and 256 MiB");
    Ok(journal)
}

fn extent_root(extents: &[Range<u64>]) -> [u8; 60] {
    let mut b = [0; 60];
    put16(&mut b, 0, 0xf30a);
    put16(&mut b, 2, extents.len() as u16);
    put16(&mut b, 4, 4);
    let mut logical = 0;
    for (e, r) in b[12..].as_chunks_mut::<12>().0.iter_mut().zip(extents) {
        put32(e, 0, logical as u32);
        put16(e, 4, (r.end - r.start) as u16);
        put16(e, 6, (r.start >> 32) as u16);
        put32(e, 8, r.start as u32);
        logical += r.end - r.start;
    }
    b
}

fn set_bits(bitmap: &mut [u8], bits: Range<u64>) {
    let (mut at, end) = (bits.start as usize, bits.end as usize);
    while at < end {
        if at.is_multiple_of(8) && end - at >= 8 {
            let full = (end - at) / 8;
            bitmap[at / 8..at / 8 + full].fill(0xff);
            at += full * 8;
        } else {
            bitmap[at / 8] |= 1 << (at % 8);
            at += 1;
        }
    }
}

fn put16(b: &mut [u8], at: usize, value: u16) {
    b[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, value: u32) {
    b[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superblock_copies() {
        let with: Vec<u64> = (0..130).filter(|&g| has_super(g)).collect();
        assert_eq!(with, [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125]);
    }

    #[test]
    fn bits() {
        for (start, end) in [(0, 0), (0, 1), (3, 7), (5, 30), (8, 24), (0, 64), (63, 64)] {
            let mut b = [0; 8];
            set_bits(&mut b, start..end);
            for i in 0..64 {
                let set = b[i as usize / 8] >> (i % 8) & 1 == 1;
                assert_eq!(set, (start..end).contains(&i), "{start}..{end} bit {i}");
            }
        }
    }

    #[test]
    fn rejects_bad_parameters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk");
        let default = Options::default;
        for (size, options) in [
            (1 << 20, default()),
            (20 << 40, default()),
            (1 << 30, Options { label: "x".repeat(17), ..default() }),
            (1 << 30, Options { inode_ratio: 0, ..default() }),
            (1 << 30, Options { journal_size: Some(1), ..default() }),
            (16 << 20, Options { journal_size: Some(256 << 20), ..default() }),
        ] {
            assert!(format(&path, size, &options).is_err());
            assert!(!path.exists());
        }
        format(&path, 64 << 20, &default()).unwrap();
        assert!(format(&path, 64 << 20, &default()).is_err());
        assert_eq!(path.metadata().unwrap().len(), 64 << 20);
    }
}
