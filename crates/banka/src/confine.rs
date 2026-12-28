use std::path::PathBuf;

#[cfg(target_os = "linux")]
#[path = "confine/linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "confine/windows.rs"]
mod imp;

pub use imp::{apply, report, seal};

#[derive(Default)]
pub struct Allowed {
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
}
