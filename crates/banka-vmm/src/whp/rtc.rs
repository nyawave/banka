use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const INDEX: u16 = 0x70;
pub const DATA: u16 = 0x71;

#[derive(Default)]
pub struct Rtc(AtomicU8);

impl Rtc {
    pub fn select(&self, register: u8) {
        self.0.store(register & 0x7f, Ordering::Relaxed);
    }

    pub fn read(&self) -> u8 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        register(self.0.load(Ordering::Relaxed), (now.as_millis() as u64 + 500) / 1000)
    }
}

fn register(index: u8, secs: u64) -> u8 {
    let (days, time) = (secs / 86400, secs % 86400);
    // See https://howardhinnant.github.io/date_algorithms.html#civil_from_days.
    let day = days + 719_468;
    let (era, day) = (day / 146_097, day % 146_097);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let shifted = (5 * day + 2) / 153;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    let v = match index {
        0 => time % 60,
        2 => time / 60 % 60,
        4 => time / 3600,
        6 => (days + 4) % 7 + 1,
        7 => day - (153 * shifted + 2) / 5 + 1,
        8 => month,
        9 => year % 100,
        0x32 => year / 100,
        0x0a => return 0x26, // the usual frequencies, no update in progress
        0x0b => return 0x02, // 24 hours, BCD, since Linux ignores the bit that says otherwise
        0x0d => return 0x80, // valid
        _ => 0,
    };
    ((v / 10) << 4 | (v % 10)) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        for (secs, want) in [
            (0, [0x70, 1, 1, 0, 0, 0]),
            (951_782_399, [0, 2, 0x28, 0x23, 0x59, 0x59]),
            (951_782_400, [0, 2, 0x29, 0, 0, 0]),
            (1_798_761_599, [0x26, 0x12, 0x31, 0x23, 0x59, 0x59]),
            (4_107_542_400, [0, 3, 1, 0, 0, 0]),
        ] {
            assert_eq!([9, 8, 7, 4, 2, 0].map(|r| register(r, secs)), want, "{secs}");
        }
        assert_eq!((register(6, 0), register(0x32, 0)), (5, 0x19));
    }
}
