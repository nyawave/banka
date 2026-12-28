use std::arch::x86_64::__cpuid_count;
use std::io;

use windows_sys::Win32::System::Hypervisor::*;

use super::api::{Partition, value};
use crate::boot;
use crate::cpuid::{self, Regs};

const CACHES_INTEL: u32 = 4;
const CACHES_AMD: u32 = 0x8000_001d;

pub const TOPOLOGY: [u32; 11] =
    [1, CACHES_INTEL, 6, 0xa, 0xb, 0x1f, 0x8000_0007, 0x8000_0008, CACHES_AMD, 0x8000_001e, 0x8000_0026];

fn exists(function: u32) -> bool {
    __cpuid_count(function & 0x8000_0000, 0).eax >= function
}

pub fn overlay(count: u8) -> Vec<WHV_X64_CPUID_RESULT2> {
    let mut out = Vec::new();
    for function in TOPOLOGY.into_iter().filter(|f| exists(*f)) {
        let caches = matches!(function, CACHES_INTEL | CACHES_AMD);
        let indexes = match function {
            0xb | 0x1f => 0..3,
            _ if caches => 0..8,
            _ => 0..1,
        };
        for index in indexes {
            let given = if caches { __cpuid_count(function, index).eax & 0xff } else { 0 };
            if caches && given & 0x1f == 0 {
                break;
            }
            let answer = |id: u8| {
                let of = |input: u32| {
                    let mut r = Regs { eax: input, ebx: input, ecx: input, edx: input };
                    if caches {
                        r.eax = input & !0xff | given;
                    }
                    cpuid::specialise(function, index, &mut r, id, count);
                    if function == 0x8000_0007 {
                        r.edx |= cpuid::invariant_tsc();
                    }
                    r
                };
                let (zeroes, ones) = (of(0), of(u32::MAX));
                let mask = |z: u32, o: u32| !(z ^ o);
                let mask = WHV_CPUID_OUTPUT {
                    Eax: mask(zeroes.eax, ones.eax),
                    Ebx: mask(zeroes.ebx, ones.ebx),
                    Ecx: mask(zeroes.ecx, ones.ecx),
                    Edx: mask(zeroes.edx, ones.edx),
                };
                let output =
                    WHV_CPUID_OUTPUT { Eax: zeroes.eax, Ebx: zeroes.ebx, Ecx: zeroes.ecx, Edx: zeroes.edx };
                (output, mask, zeroes)
            };
            let same = answer(0).2 == answer(count - 1).2;
            for id in 0..if same { 1 } else { count } {
                let (output, mask, _) = answer(id);
                let sub = if indexes_matter(function) { WHvX64CpuidResult2FlagSubleafSpecific } else { 0 };
                let own = if same { 0 } else { WHvX64CpuidResult2FlagVpSpecific };
                out.push(WHV_X64_CPUID_RESULT2 {
                    Function: function,
                    Index: index,
                    VpIndex: id.into(),
                    Flags: sub | own,
                    Output: output,
                    Mask: mask,
                });
            }
        }
    }
    out
}

fn indexes_matter(function: u32) -> bool {
    matches!(function, CACHES_INTEL | 0xb | 0x1f | CACHES_AMD)
}

fn segment(index: usize) -> WHV_REGISTER_VALUE {
    let e = boot::GDT_TABLE[index];
    WHV_REGISTER_VALUE {
        Segment: WHV_X64_SEGMENT_REGISTER {
            Base: 0,
            Limit: 0xffff_ffff,
            Selector: (index * 8) as u16,
            Anonymous: WHV_X64_SEGMENT_REGISTER_0 { Attributes: (e >> 40) as u16 & 0xf0ff },
        },
    }
}

fn table(base: u64, limit: u16) -> WHV_REGISTER_VALUE {
    WHV_REGISTER_VALUE { Table: WHV_X64_TABLE_REGISTER { Pad: [0; 3], Limit: limit, Base: base } }
}

pub fn setup(partition: Partition, entry: u64) -> io::Result<()> {
    partition.set_registers(
        0,
        [
            (WHvX64RegisterRflags, value(2)),
            (WHvX64RegisterRip, value(entry)),
            (WHvX64RegisterRsp, value(boot::BOOT_STACK)),
            (WHvX64RegisterRbp, value(boot::BOOT_STACK)),
            (WHvX64RegisterRsi, value(boot::ZERO_PAGE)),
            (WHvX64RegisterCs, segment(2)),
            (WHvX64RegisterDs, segment(3)),
            (WHvX64RegisterEs, segment(3)),
            (WHvX64RegisterFs, segment(3)),
            (WHvX64RegisterGs, segment(3)),
            (WHvX64RegisterSs, segment(3)),
            (WHvX64RegisterTr, segment(4)),
            (WHvX64RegisterGdtr, table(boot::GDT, (size_of_val(&boot::GDT_TABLE) - 1) as u16)),
            (WHvX64RegisterIdtr, table(boot::IDT, 7)),
            (WHvX64RegisterCr3, value(boot::PML4)),
            (WHvX64RegisterCr4, value(1 << 5)),               // PAE
            (WHvX64RegisterCr0, value(1 | 1 << 4 | 1 << 31)), // PE, ET, PG
            (WHvX64RegisterEfer, value(1 << 8 | 1 << 10)),    // LME, LMA
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_changes_only_what_it_must() {
        let list = overlay(4);
        let get = |function, id| {
            list.iter().find(|r| r.Function == function && r.Index == 0 && r.VpIndex == id).unwrap()
        };
        let one = get(1, 2);
        assert_eq!((one.Output.Ebx, one.Mask.Ebx), (4 << 16 | 2 << 24, 0xffff_0000));
        assert_eq!((one.Output.Edx, one.Mask.Edx), (1 << 28, 1 << 28));
        assert_eq!((one.Output.Ecx, one.Mask.Ecx), (0, 1 << 5 | 1 << 6));
        assert_eq!((one.Mask.Eax, one.Flags), (0, WHvX64CpuidResult2FlagVpSpecific));
        assert_eq!((get(0xb, 3).Output.Edx, get(0xb, 3).Mask.Edx), (3, u32::MAX));
        assert_eq!(get(6, 0).Flags, 0);
    }
}
