type Size = u8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    Register { number: u8, high: bool },
    Immediate(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Move {
    pub len: u8,
    pub write: bool,
    pub size: Size,
    pub operand: Operand,
    pub extend: Option<(Size, bool)>,
}

pub fn decode(code: &[u8]) -> Option<Move> {
    let mut at = 0;
    let mut next = || {
        at += 1;
        code.get(at - 1).copied()
    };
    let (mut small, mut short_address) = (false, false);
    let mut op = loop {
        match next()? {
            0x66 => small = true,
            0x67 => short_address = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {}
            op => break op,
        }
    };
    let mut rex = 0;
    if op & 0xf0 == 0x40 {
        rex = op;
        op = next()?;
    }
    let wide: Size = if rex & 8 != 0 {
        8
    } else if small {
        2
    } else {
        4
    };
    let long = op == 0x0f;
    if long {
        op = next()?;
    }
    if !long && (0xa0..=0xa3).contains(&op) {
        let size = if op & 1 == 0 { 1 } else { wide };
        let len = at as u8 + if short_address { 4 } else { 8 };
        let operand = Operand::Register { number: 0, high: false };
        return (code.len() >= len.into()).then_some(Move {
            len,
            write: op >= 0xa2,
            size,
            operand,
            extend: None,
        });
    }

    let modrm = next()?;
    let (mode, reg, rm) = (modrm >> 6, modrm >> 3 & 7, modrm & 7);
    if mode == 3 {
        return None;
    }
    let base = if rm == 4 { next()? & 7 } else { rm };
    let displacement = match mode {
        0 if base == 5 => 4,
        0 => 0,
        1 => 1,
        _ => 4,
    };
    let mut len = at + displacement;
    let register = |size: Size| {
        // Without REX, the numbers 4 to 7 of byte registers mean something else.
        let high = size == 1 && rex == 0 && reg >= 4;
        Operand::Register { number: if high { reg - 4 } else { reg | (rex & 4) << 1 }, high }
    };
    let (write, size, operand, extend) = match (long, op) {
        (false, 0x88) => (true, 1, register(1), None),
        (false, 0x89) => (true, wide, register(wide), None),
        (false, 0x8a) => (false, 1, register(1), None),
        (false, 0x8b) => (false, wide, register(wide), None),
        (false, 0xc6 | 0xc7) if reg == 0 => {
            let size = if op == 0xc6 { 1 } else { wide };
            let bytes = code.get(len..len + usize::from(size.min(4)))?;
            let v = bytes.iter().rev().fold(0, |v, b| v << 8 | u64::from(*b));
            len += bytes.len();
            let v = if size == 8 { i64::from(v as u32 as i32) as u64 } else { v };
            (true, size, Operand::Immediate(v), None)
        }
        (true, 0xb6 | 0xb7 | 0xbe | 0xbf) => {
            let size = if op & 1 == 0 { 1 } else { 2 };
            (false, size, register(wide), Some((wide, op >= 0xbe)))
        }
        _ => return None,
    };
    (code.len() >= len).then_some(Move { len: len as u8, write, size, operand, extend })
}

impl Move {
    pub fn load(&self, old: u64, data: u64) -> u64 {
        let bits = |size: Size| if size == 8 { u64::MAX } else { (1 << (size * 8)) - 1 };
        let mut v = data & bits(self.size);
        let mut size = self.size;
        if let Some((to, signed)) = self.extend {
            if signed && v >> (self.size * 8 - 1) != 0 {
                v |= !bits(self.size);
            }
            size = to;
        }
        match (size, self.operand) {
            (1, Operand::Register { high: true, .. }) => old & !0xff00 | v << 8,
            // 32-bit operations clear the upper half, shorter ones leave the rest alone.
            (1 | 2, _) => old & !bits(size) | v & bits(size),
            _ => v & bits(size),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(number: u8) -> Operand {
        Operand::Register { number, high: false }
    }

    #[test]
    fn moves() {
        let cases: &[(&[u8], bool, Size, Operand)] = &[
            (&[0x89, 0x07], true, 4, reg(0)),                          // mov [rdi], eax
            (&[0x8b, 0x42, 0x10], false, 4, reg(0)),                   // mov eax, [rdx+16]
            (&[0x44, 0x89, 0x82, 0, 1, 0, 0], true, 4, reg(8)),        // mov [rdx+256], r8d
            (&[0x66, 0x8b, 0x0a], false, 2, reg(1)),                   // mov cx, [rdx]
            (&[0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0], false, 8, reg(0)), // mov rax, [0]
            (&[0x8b, 0x44, 0x24, 0x08], false, 4, reg(0)),             // mov eax, [rsp+8]
            (&[0x89, 0x05, 1, 2, 3, 4], true, 4, reg(0)),              // mov [rip+x], eax
            (&[0x40, 0x88, 0x37], true, 1, reg(6)),                    // mov [rdi], sil
            (&[0x88, 0x37], true, 1, Operand::Register { number: 2, high: true }), // mov [rdi], dh
            (&[0xc7, 0x47, 0x04, 1, 2, 0, 0], true, 4, Operand::Immediate(0x201)),
            (&[0x48, 0xc7, 0x07, 0xff, 0xff, 0xff, 0xff], true, 8, Operand::Immediate(u64::MAX)),
            (&[0xc6, 0x07, 9], true, 1, Operand::Immediate(9)),
            (&[0xa3, 1, 2, 3, 4, 5, 6, 7, 8], true, 4, reg(0)),
        ];
        for (code, write, size, operand) in cases {
            let want =
                Move { len: code.len() as u8, write: *write, size: *size, operand: *operand, extend: None };
            assert_eq!(decode(code), Some(want), "{code:x?}");
            let mut more = code.to_vec();
            more.extend([0x90; 8]);
            assert_eq!(decode(&more), Some(want), "{code:x?}");
            assert_eq!(decode(&code[..code.len() - 1]), None, "{code:x?}");
        }
        for code in [&[0x89, 0xc0][..], &[0x01, 0x07], &[0x0f, 0x0b, 0, 0], &[0xf0, 0x89, 0x07], &[]] {
            assert_eq!(decode(code), None, "{code:x?}");
        }
    }

    #[test]
    fn loads() {
        let load = |code: &[u8], old, data| decode(code).unwrap().load(old, data);
        let old = 0x1122_3344_5566_7788;
        assert_eq!(load(&[0x8b, 0x07], old, 0xffff_ffff_9abc_def0), 0x9abc_def0);
        assert_eq!(load(&[0x66, 0x8b, 0x07], old, 0x1234), 0x1122_3344_5566_1234);
        assert_eq!(load(&[0x8a, 0x07], old, 0xffab), 0x1122_3344_5566_77ab);
        assert_eq!(load(&[0x8a, 0x27], old, 0xab), 0x1122_3344_5566_ab88);
        assert_eq!(load(&[0x0f, 0xb6, 0x07], old, 0x1ab), 0xab);
        assert_eq!(load(&[0x0f, 0xbe, 0x07], old, 0xab), 0xffff_ffab);
        assert_eq!(load(&[0x48, 0x0f, 0xbf, 0x07], old, 0x8000), 0xffff_ffff_ffff_8000);
        assert_eq!(load(&[0x48, 0x8b, 0x07], old, 7), 7);
    }
}
