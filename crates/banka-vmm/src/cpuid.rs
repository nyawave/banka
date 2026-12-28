#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

pub fn specialise(function: u32, index: u32, r: &mut Regs, id: u8, count: u8) {
    let (id, count) = (u32::from(id), u32::from(count));
    let bits = count.next_power_of_two().trailing_zeros();
    match function {
        1 => {
            // APIC id, logical CPU count, CLFLUSH line size.
            r.ebx = (r.ebx & 0xffff) | count << 16 | id << 24;
            r.ecx &= !(1 << 5 | 1 << 6); // no VMX and SMX: less of the hypervisor within reach
            if count > 1 {
                r.edx |= 1 << 28;
            }
        }
        // Deterministic cache parameters (Intel, AMD): L1/L2 private, L3 shared.
        4 | 0x8000_001d if r.eax & 0x1f != 0 => {
            let shared = if (r.eax >> 5) & 7 >= 3 { count - 1 } else { 0 };
            r.eax = (r.eax & !(0xfff << 14)) | shared << 14;
            if function == 4 {
                r.eax = (r.eax & 0x03ff_ffff) | (count - 1).min(63) << 26;
            }
        }
        6 => *r = Regs { eax: 4, ..Default::default() }, // only ARAT
        0xa => *r = Regs::default(),                     // no virtual PMU
        0x8000_0026 => *r = Regs::default(),             // like 0xb, which is enough
        0xb | 0x1f => {
            r.edx = id;
            (r.eax, r.ebx, r.ecx) = match index {
                0 => (0, 1, 1 << 8),
                1 => (bits, count, 2 << 8 | 1),
                n => (0, 0, n),
            };
        }
        0x8000_0001 => r.ecx &= !(1 << 2), // no SVM
        0x8000_0008 => r.ecx = (r.ecx & !0xffff) | bits << 12 | (count - 1),
        0x8000_001e => (r.eax, r.ebx, r.ecx) = (id, id, 0),
        _ => {}
    }
}

/// A VM never migrates, so the guest can trust the TSC when the host does.
pub fn invariant_tsc() -> u32 {
    let host = std::arch::x86_64::__cpuid;
    if host(0x8000_0000).eax >= 0x8000_0007 { host(0x8000_0007).edx & 1 << 8 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_nested_virtualization() {
        let ecx = |function| {
            let mut r = Regs { ecx: u32::MAX, ..Default::default() };
            specialise(function, 0, &mut r, 0, 1);
            r.ecx
        };
        assert_eq!(ecx(1), !(1 << 5 | 1 << 6));
        assert_eq!(ecx(0x8000_0001), !(1 << 2));
    }

    #[test]
    fn one_socket() {
        let of = |function, index, eax, id, count| {
            let mut r = Regs { eax, ebx: 0x1234_0800, ..Default::default() };
            specialise(function, index, &mut r, id, count);
            r
        };
        assert_eq!(of(1, 0, 0, 3, 6).ebx, 0x0306_0800);
        assert_eq!(of(1, 0, 0, 0, 1).edx, 0);
        assert_eq!(of(0xb, 1, 0, 3, 6), Regs { eax: 3, ebx: 6, ecx: 0x201, edx: 3 });
        assert_eq!(of(0xb, 2, 0, 3, 6), Regs { eax: 0, ebx: 0, ecx: 2, edx: 3 });
        assert_eq!(of(4, 3, 0x163, 0, 6).eax, 5 << 26 | 5 << 14 | 0x163);
        assert_eq!(of(4, 0, 0x121, 0, 6).eax, 5 << 26 | 0x121);
        assert_eq!(of(4, 4, 0, 0, 6).eax, 0, "no such cache");
        assert_eq!(of(0x8000_0026, 1, 0, 3, 6), Regs::default());
        assert_eq!(of(0x8000_0008, 0, 0x3030, 0, 6).ecx, 3 << 12 | 5);
    }
}
