use std::fs::File;
use std::io;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};

use super::spawn_queue_thread;
use crate::mmio::{Active, VirtioDevice};
use crate::queue::{Chain, copy_from_iov, copy_to_iov};
use crate::sys::Io;

const SECTOR: u64 = 512;
const SEG_MAX: u32 = 254;
const MAX_DISCARD_SECTORS: u32 = 1 << 22; // 2 GiB per request

const F_SEG_MAX: u64 = 1 << 2;
const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;
const F_MQ: u64 = 1 << 12;
const F_DISCARD: u64 = 1 << 13;
const F_WRITE_ZEROES: u64 = 1 << 14;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
const T_DISCARD: u32 = 11;
const T_WRITE_ZEROES: u32 = 13;

const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;

#[derive(Debug)]
pub struct Disk {
    pub file: File,
    pub read_only: bool,
    pub ignore_flush: bool,
}

struct Backend {
    disk: Disk,
    size: u64,
}

pub struct Blk {
    backend: Arc<Backend>,
    config: [u8; 60],
    queues: Vec<u16>,
}

impl Blk {
    pub fn new(disk: Disk, queues: u16) -> Result<Self> {
        let size = disk.file.metadata().context("disk image")?.len();
        ensure!(size > 0 && size.is_multiple_of(SECTOR), "disk size is not a multiple of 512");
        if !disk.read_only {
            banka_os::make_sparse(&disk.file).context("disk image")?;
        }
        let mut config = [0u8; 60];
        let mut put = |at: usize, v: &[u8]| config[at..at + v.len()].copy_from_slice(v);
        put(0, &(size / SECTOR).to_le_bytes());
        put(12, &SEG_MAX.to_le_bytes());
        put(20, &512u32.to_le_bytes());
        put(34, &queues.to_le_bytes());
        put(36, &MAX_DISCARD_SECTORS.to_le_bytes());
        put(40, &1u32.to_le_bytes()); // max_discard_seg
        put(44, &8u32.to_le_bytes()); // discard_sector_alignment
        put(48, &MAX_DISCARD_SECTORS.to_le_bytes());
        put(52, &1u32.to_le_bytes()); // max_write_zeroes_seg
        put(56, &[1]); // write_zeroes_may_unmap
        let queues = vec![256; queues.into()];
        Ok(Self { backend: Arc::new(Backend { disk, size }), config, queues })
    }
}

impl VirtioDevice for Blk {
    fn device_type(&self) -> u32 {
        2
    }

    fn features(&self) -> u64 {
        let common = F_SEG_MAX | F_BLK_SIZE | F_FLUSH | F_MQ;
        common | if self.backend.disk.read_only { F_RO } else { F_DISCARD | F_WRITE_ZEROES }
    }

    fn queue_sizes(&self) -> &[u16] {
        &self.queues
    }

    fn config(&self) -> &[u8] {
        &self.config
    }

    fn activate(&mut self, mut a: Active) -> Result<()> {
        for i in 0..self.queues.len() {
            let Some((queue, kick)) = a.queues[i].take() else {
                continue;
            };
            let backend = self.backend.clone();
            let mut io = Io::new(&backend.disk.file, backend.disk.read_only).context("disk image")?;
            spawn_queue_thread(format!("blk-q{i}"), queue, kick, a.irq.clone(), move |c| {
                backend.handle(&mut io, c)
            })?;
        }
        Ok(())
    }
}

impl Backend {
    fn handle(&self, io: &mut Io, chain: &Chain) -> u32 {
        let Some(data_in) = chain.writable_len().checked_sub(1) else {
            return 0;
        };
        let (status, written) = match self.execute(io, chain, data_in) {
            Ok(n) => (S_OK, n),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => (S_UNSUPP, 0),
            Err(e) => {
                tracing::error!("disk I/O: {e}");
                (S_IOERR, 0)
            }
        };
        copy_to_iov(&chain.writable, data_in, &[status]);
        written as u32 + 1
    }

    fn check(&self, sector: u64, len: u64) -> io::Result<u64> {
        let start = sector.checked_mul(SECTOR);
        match start.and_then(|s| s.checked_add(len).map(|e| (s, e))) {
            Some((s, e)) if e <= self.size => Ok(s),
            _ => Err(io::Error::other("request beyond the end of the disk")),
        }
    }

    fn execute(&self, io: &mut Io, chain: &Chain, data_in: usize) -> io::Result<usize> {
        const HEADER: usize = 16;
        let mut h = [0u8; HEADER];
        if copy_from_iov(&chain.readable, 0, &mut h) != HEADER {
            return Err(io::Error::other("short request header"));
        }
        let kind = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let sector = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        if self.disk.read_only && matches!(kind, T_OUT | T_DISCARD | T_WRITE_ZEROES) {
            return Err(io::Error::other("write to a read-only disk"));
        }
        match kind {
            T_IN => {
                let off = self.check(sector, data_in as u64)?;
                // SAFETY: the buffers point into guest RAM and were validated.
                unsafe { io.read(&chain.writable, 0, data_in, off) }?;
                Ok(data_in)
            }
            T_OUT => {
                let len = chain.readable_len() - HEADER;
                let off = self.check(sector, len as u64)?;
                // SAFETY: the buffers point into guest RAM and were validated.
                unsafe { io.write(&chain.readable, HEADER, len, off) }?;
                Ok(0)
            }
            T_FLUSH if self.disk.ignore_flush || self.disk.read_only => Ok(0),
            T_FLUSH => self.disk.file.sync_data().map(|()| 0),
            T_GET_ID => Ok(copy_to_iov(&chain.writable, 0, &b"banka\0"[..data_in.min(6)])),
            T_DISCARD | T_WRITE_ZEROES => {
                let mut seg = [0u8; 16];
                if copy_from_iov(&chain.readable, HEADER, &mut seg) != seg.len() {
                    return Err(io::Error::other("short discard segment"));
                }
                let sector = u64::from_le_bytes(seg[..8].try_into().unwrap_or_default());
                let count = u32::from_le_bytes(seg[8..12].try_into().unwrap_or_default());
                let len = u64::from(count) * SECTOR;
                let off = self.check(sector, len)?;
                match banka_os::punch_hole(&self.disk.file, off, len) {
                    // Discard is advisory; zeroing is not, but the guest falls back to
                    // writing zeroes when told it is unsupported.
                    Err(e) if e.kind() == io::ErrorKind::Unsupported && kind == T_DISCARD => Ok(0),
                    r => r.map(|()| 0),
                }
            }
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use banka_os::iovec;

    use super::*;
    use crate::mem::GuestMemory;

    struct Rig {
        mem: GuestMemory,
        backend: Backend,
    }

    fn rig(read_only: bool) -> Rig {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("banka-blk-{}-{n}", std::process::id()));
        let file = File::options().read(true).write(true).create(true).truncate(true).open(&path);
        let file = file.unwrap();
        std::fs::remove_file(path).unwrap();
        file.set_len(1 << 20).unwrap();
        let disk = Disk { file, read_only, ignore_flush: false };
        Rig { mem: GuestMemory::new(1 << 20).unwrap(), backend: Backend { disk, size: 1 << 20 } }
    }

    impl Rig {
        fn run(&self, kind: u32, sector: u64, out: &[u8], in_len: usize) -> (u8, Vec<u8>) {
            let v = |gpa, len| iovec { iov_base: self.mem.ptr(gpa, len).unwrap().cast(), iov_len: len };
            self.mem.write(0, kind).unwrap();
            self.mem.write(8, sector).unwrap();
            self.mem.write_bytes(4096, out).unwrap();
            let chain = Chain {
                head: 0,
                readable: vec![v(0, 16), v(4096, out.len())],
                writable: vec![v(0x20000, in_len), v(0x40000, 1)],
            };
            let mut io = Io::new(&self.backend.disk.file, self.backend.disk.read_only).unwrap();
            self.backend.handle(&mut io, &chain);
            let mut data = vec![0; in_len];
            copy_from_iov(&chain.writable, 0, &mut data);
            (self.mem.read(0x40000).unwrap(), data)
        }
    }

    #[test]
    fn read_write_discard() {
        let r = rig(false);
        let data: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
        assert_eq!(r.run(T_OUT, 8, &data, 0).0, S_OK);
        assert_eq!(r.run(T_IN, 8, &[], 8192), (S_OK, data.clone()));
        assert_eq!(r.run(T_FLUSH, 0, &[], 0).0, S_OK);
        let mut seg = [0u8; 16];
        seg[0] = 8;
        seg[8] = 8;
        assert_eq!(r.run(T_DISCARD, 0, &seg, 0).0, S_OK);
        let got = r.run(T_IN, 8, &[], 8192).1;
        if banka_os::punch_hole(&r.backend.disk.file, 1 << 19, 4096).is_ok() {
            assert!(got[..4096].iter().all(|b| *b == 0));
        }
        assert_eq!(got[4096..], data[4096..]);
        assert_eq!(r.run(99, 0, &[], 0).0, S_UNSUPP);
    }

    #[test]
    fn rejects_out_of_range_and_read_only_writes() {
        let r = rig(false);
        assert_eq!(r.run(T_IN, 2047, &[], 1024).0, S_IOERR);
        assert_eq!(r.run(T_IN, u64::MAX / 256, &[], 512).0, S_IOERR);
        assert_eq!(rig(true).run(T_OUT, 0, &[0; 512], 0).0, S_IOERR);
    }
}
