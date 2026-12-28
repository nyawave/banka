#[cfg(unix)]
#[path = "sys/unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "sys/windows.rs"]
mod imp;

pub use imp::*;

#[cfg(windows)]
const SIGINT: u8 = 2;
pub const SIGPIPE: u8 = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Signal(u8),
    Resized,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_about_this_computer() {
        assert!(host_memory() > 256 << 20);
        assert!(free_space(&std::env::temp_dir()).unwrap() > 0);
        assert!(running_ns() > 0);
        if let Some(zone) = time_zone() {
            assert!(zone.is_ascii() && !zone.contains([' ', '\\']), "{zone}");
        }
    }
}
