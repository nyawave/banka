mod lock;
mod mem;
mod proxy;
pub mod socket;

#[cfg(unix)]
#[path = "unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

pub use imp::*;
pub use lock::FileLock;
pub use mem::Anonymous;
pub use proxy::{SystemProxy, is_proxy_exception};

#[cfg(unix)]
pub use libc::iovec;

#[cfg(windows)]
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct iovec {
    pub iov_base: *mut core::ffi::c_void,
    pub iov_len: usize,
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    fill_random(&mut b).expect("the system has no random numbers");
    b
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};

    use super::*;

    #[test]
    fn logs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let mut f = File::options().create(true).append(true).open(&path).unwrap();
        for text in ["a long line", "x"] {
            clear(&f).unwrap();
            std::io::Write::write_all(&mut f, text.as_bytes()).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn holes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let f = File::options().read(true).write(true).create_new(true).private().open(&path).unwrap();
        make_sparse(&f).unwrap();
        f.write_all_at(&vec![7; 1 << 20], 0).unwrap();
        f.set_len(1 << 30).unwrap();
        f.sync_all().unwrap();
        assert!(allocated(&path).unwrap() < 8 << 20);
        match punch_hole(&f, 4096, 1 << 19) {
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return,
            r => r.unwrap(),
        }
        let mut b = [1; 2];
        f.read_exact_at(&mut b, 4095).unwrap();
        assert_eq!(b, [7, 0]);
        f.read_exact_at(&mut b, 4096 + (1 << 19) - 1).unwrap();
        assert_eq!(b, [0, 7]);
        assert_eq!(f.metadata().unwrap().len(), 1 << 30);
    }

    #[test]
    fn private_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/b");
        create_private_dir(&dir).unwrap();
        create_private_dir(&dir).unwrap();
        check_private_dir(&dir).unwrap();
        fs::write(dir.join("f"), "x").unwrap();
        let time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30);
        open_dir(&dir).unwrap().set_modified(time).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().modified().unwrap(), time);
        assert_ne!(random::<16>(), random::<16>());
    }

    #[test]
    fn memory_is_zeroed() {
        let m = Anonymous::new(1 << 40).or_else(|_| Anonymous::new(1 << 24)).unwrap();
        // SAFETY: within the memory, which nobody else uses.
        unsafe {
            let last = m.as_ptr().add(m.len() - 1);
            assert_eq!(last.read(), 0);
            last.write(1);
            assert_eq!(last.read(), 1);
        }
    }
}
