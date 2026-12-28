use anyhow::{Context, Result, bail, ensure};

use crate::mem::{GuestMemory, HIGH_RAM_START, MMIO_HOLE_START};

pub const GDT: u64 = 0x500;
pub const IDT: u64 = 0x520;
pub const ZERO_PAGE: u64 = 0x7000;
pub const BOOT_STACK: u64 = 0x8ff0;
pub const PML4: u64 = 0x9000;
const PDPT: u64 = 0xa000;
const PD: u64 = 0xb000;
const CMDLINE: u64 = 0x2_0000;
const CMDLINE_MAX: usize = 0x1_0000;
/// Conventional memory ends here; 0xa0000..1M is reserved, and holds the MP table.
const LOW_RAM_END: u64 = 0x9_fc00;
const MP_TABLE: u64 = 0xf_0000;
const HIGH_START: u64 = 0x10_0000;

pub const LAPIC_BASE: u32 = 0xfee0_0000;
pub const IOAPIC_BASE: u32 = 0xfec0_0000;
pub const IOAPIC_PINS: u32 = 24;

fn le16(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(at..at + 2).context("truncated ELF")?.try_into()?))
}
fn le32(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(at..at + 4).context("truncated ELF")?.try_into()?))
}
fn le64(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(at..at + 8).context("truncated ELF")?.try_into()?))
}

fn load_elf(mem: &GuestMemory, elf: &[u8]) -> Result<(u64, u64)> {
    const EM_X86_64: u16 = 62;
    ensure!(elf.starts_with(b"\x7fELF\x02\x01"), "kernel is not a 64-bit little-endian ELF image");
    ensure!(le16(elf, 18)? == EM_X86_64, "kernel is not built for x86_64");
    let entry = le64(elf, 24)?;
    let phoff = usize::try_from(le64(elf, 32)?)?;
    let phentsize = usize::from(le16(elf, 54)?);
    let mut end = 0;
    for i in 0..usize::from(le16(elf, 56)?) {
        let ph =
            elf.get(phoff.saturating_add(i * phentsize)..).context("program headers outside of the image")?;
        if le32(ph, 0)? != 1 {
            continue;
        }
        let (offset, paddr) = (usize::try_from(le64(ph, 8)?)?, le64(ph, 24)?);
        let (filesz, memsz) = (usize::try_from(le64(ph, 32)?)?, le64(ph, 40)?);
        ensure!(paddr >= HIGH_START, "kernel segment below 1 MiB");
        let data = offset
            .checked_add(filesz)
            .and_then(|e| elf.get(offset..e))
            .context("kernel segment outside of the image")?;
        mem.ptr(paddr, usize::try_from(memsz)?)
            .and_then(|_| mem.write_bytes(paddr, data))
            .context("guest has too little memory for the kernel")?;
        end = end.max(paddr + memsz);
    }
    ensure!(end > 0, "kernel has no loadable segments");
    Ok((entry, end))
}

fn mp_table(vcpus: u8) -> Vec<u8> {
    let ioapic_id = vcpus;
    let mut t = Vec::with_capacity(4096);
    t.extend_from_slice(b"PCMP");
    t.extend_from_slice(&[0, 0, 4, 0]);
    t.extend_from_slice(b"BANKA   ");
    t.extend_from_slice(b"MICROVM     ");
    t.extend_from_slice(&[0; 8]);
    t.extend_from_slice(&LAPIC_BASE.to_le_bytes());
    t.extend_from_slice(&[0; 4]);
    let mut entries = 0u16;
    for id in 0..vcpus {
        let flags = 1 | if id == 0 { 2 } else { 0 };
        t.extend_from_slice(&[0, id, 0x14, flags, 0, 6, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        entries += 1;
    }
    t.extend_from_slice(&[1, 0]);
    t.extend_from_slice(b"ISA   ");
    t.extend_from_slice(&[2, ioapic_id, 0x11, 1]);
    t.extend_from_slice(&IOAPIC_BASE.to_le_bytes());
    entries += 2;
    for irq in 0..IOAPIC_PINS as u8 {
        t.extend_from_slice(&[3, 0, 0, 0, 0, irq, ioapic_id, irq]);
        entries += 1;
    }
    // Local interrupts: ExtINT on LINT0, NMI on LINT1 of every CPU.
    t.extend_from_slice(&[4, 3, 0, 0, 0, 0, 0, 0]);
    t.extend_from_slice(&[4, 1, 0, 0, 0, 0, 0xff, 1]);
    entries += 2;
    let len = t.len() as u16;
    t[4..6].copy_from_slice(&len.to_le_bytes());
    t[34..36].copy_from_slice(&entries.to_le_bytes());
    t[7] = checksum(&t);
    t
}

fn checksum(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |a, x| a.wrapping_sub(*x))
}

fn write_mp_table(mem: &GuestMemory, vcpus: u8) -> Option<()> {
    let table_at = MP_TABLE + 16;
    let mut ptr = [0u8; 16];
    ptr[..4].copy_from_slice(b"_MP_");
    ptr[4..8].copy_from_slice(&(table_at as u32).to_le_bytes());
    ptr[8] = 1;
    ptr[9] = 4;
    ptr[10] = checksum(&ptr);
    mem.write_bytes(MP_TABLE, &ptr)?;
    mem.write_bytes(table_at, &mp_table(vcpus))
}

fn write_zero_page(mem: &GuestMemory, cmdline: usize, initrd: (u64, usize)) -> Option<()> {
    let w8 = |off, v: u8| mem.write(ZERO_PAGE + off, v);
    let w32 = |off, v: u32| mem.write(ZERO_PAGE + off, v);
    mem.write(ZERO_PAGE + 0x1fe, 0xaa55u16)?; // boot_flag
    w32(0x202, 0x5372_6448)?; // "HdrS"
    w8(0x210, 0xff)?; // type_of_loader: unregistered
    w8(0x211, 1)?; // loadflags: LOADED_HIGH
    w32(0x218, initrd.0 as u32)?;
    w32(0x21c, initrd.1 as u32)?;
    w32(0x228, CMDLINE as u32)?;
    w32(0x230, 0x0100_0000)?; // kernel_alignment
    w32(0x238, cmdline as u32)?;

    let low = mem.regions()[0].size;
    let mut map = vec![(0, LOW_RAM_END), (HIGH_START, low - HIGH_START)];
    if let Some(high) = mem.regions().get(1) {
        map.push((HIGH_RAM_START, high.size));
    }
    w8(0x1e8, map.len() as u8)?;
    for (i, (addr, size)) in map.into_iter().enumerate() {
        let at = ZERO_PAGE + 0x2d0 + i as u64 * 20;
        mem.write(at, addr)?;
        mem.write(at + 8, size)?;
        mem.write(at + 16, 1u32)?; // E820_RAM
    }
    Some(())
}

/// GDT entries: null, unused, 64-bit code, data, TSS.
pub const GDT_TABLE: [u64; 5] = [0, 0, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff, 0x008f_8b00_0000_ffff];

fn write_page_tables(mem: &GuestMemory) -> Option<()> {
    mem.write(PML4, PDPT | 3)?;
    mem.write(PDPT, PD | 3)?;
    for i in 0..512u64 {
        mem.write(PD + i * 8, i << 21 | 0x83)?; // present, writable, 2 MiB page
    }
    for (i, e) in GDT_TABLE.iter().enumerate() {
        mem.write(GDT + i as u64 * 8, *e)?;
    }
    mem.write(IDT, 0u64)
}

pub fn setup(mem: &GuestMemory, vcpus: u8, kernel: &[u8], initrd: &[u8], cmdline: &str) -> Result<u64> {
    let low = mem.regions()[0].size;
    ensure!(low >= 64 << 20, "guest needs at least 64 MiB of memory");
    if cmdline.len() >= CMDLINE_MAX || !cmdline.is_ascii() {
        bail!("kernel command line too long or not ASCII");
    }
    let (entry, kernel_end) = load_elf(mem, kernel)?;

    let initrd_at = low
        .min(MMIO_HOLE_START)
        .checked_sub(initrd.len() as u64)
        .map(|a| a & !0xfff)
        .filter(|a| *a >= kernel_end)
        .context("guest has too little memory for the initramfs")?;
    let layout = "guest memory layout";
    mem.write_bytes(initrd_at, initrd).context(layout)?;
    mem.write_bytes(CMDLINE, cmdline.as_bytes()).context(layout)?;
    write_zero_page(mem, cmdline.len(), (initrd_at, initrd.len())).context(layout)?;
    write_mp_table(mem, vcpus).context(layout)?;
    write_page_tables(mem).context(layout)?;
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mp_table_is_consistent() {
        for n in [1u8, 4, 128] {
            let t = mp_table(n);
            assert_eq!(t.iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
            assert_eq!(usize::from(le16(&t, 4).unwrap()), t.len());
            assert_eq!(le16(&t, 34).unwrap(), u16::from(n) + 2 + IOAPIC_PINS as u16 + 2);
            assert_eq!(t.len(), 44 + usize::from(n) * 20 + 16 + (IOAPIC_PINS as usize + 2) * 8);
        }
    }

    #[test]
    fn rejects_garbage_kernels() {
        let mem = GuestMemory::new(128 << 20).unwrap();
        assert!(setup(&mem, 1, b"MZ", b"", "").is_err());
        assert!(setup(&mem, 1, b"\x7fELF\x02\x01", b"", "").is_err());
        let mut elf = vec![0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[18] = 62;
        elf[32..40].fill(0xff);
        elf[56] = 1;
        elf[54] = 56;
        assert!(setup(&mem, 1, &elf, b"", "").is_err());
    }
}
