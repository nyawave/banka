use std::fs::File;
use std::io::Write;

use crate::sys::Line;

pub const BASE: u16 = 0x3f8;
pub const IRQ: u32 = 4;
const LOG_LIMIT: usize = 8 << 20;

pub struct Serial {
    out: File,
    line: Vec<u8>,
    written: usize,
    irq: Line,
    ier: u8,
    lcr: u8,
    mcr: u8,
    scratch: u8,
    divisor: [u8; 2],
    thr_empty_pending: bool,
}

impl Serial {
    pub fn new(out: File, irq: Line) -> Self {
        Self {
            out,
            line: Vec::with_capacity(256),
            written: 0,
            irq,
            ier: 0,
            lcr: 3,
            mcr: 0,
            scratch: 0,
            divisor: [1, 0],
            thr_empty_pending: false,
        }
    }

    fn dlab(&self) -> bool {
        self.lcr & 0x80 != 0
    }

    pub fn read(&mut self, reg: u16) -> u8 {
        match reg {
            0 | 1 if self.dlab() => self.divisor[usize::from(reg)],
            1 => self.ier,
            2 if std::mem::take(&mut self.thr_empty_pending) => 0xc2,
            2 => 0xc1,
            3 => self.lcr,
            4 => self.mcr,
            5 => 0x60, // transmitter always empty
            6 => 0xb0, // carrier, DSR, CTS
            7 => self.scratch,
            _ => 0,
        }
    }

    pub fn write(&mut self, reg: u16, v: u8) {
        match reg {
            0 | 1 if self.dlab() => self.divisor[usize::from(reg)] = v,
            0 => {
                if self.mcr & 0x10 == 0 {
                    self.put(v);
                }
                self.thr_empty();
            }
            1 => {
                self.ier = v & 0xf;
                self.thr_empty();
            }
            3 => self.lcr = v,
            4 => self.mcr = v,
            7 => self.scratch = v,
            _ => {}
        }
    }

    fn thr_empty(&mut self) {
        if self.ier & 2 != 0 {
            self.thr_empty_pending = true;
            self.irq.trigger();
        }
    }

    fn put(&mut self, byte: u8) {
        self.line.push(byte);
        if byte == b'\n' || self.line.len() >= 1024 {
            self.flush();
        }
    }

    pub fn flush(&mut self) {
        if self.written < LOG_LIMIT {
            self.written += self.line.len();
            let _ = self.out.write_all(&self.line);
        }
        self.line.clear();
    }
}
