use std::fs::{self, File};
use std::io;
use std::path::Path;

use crate::{FileExt, OpenOptionsExt, identity, patiently, try_lock};

/// Whoever holds it may delete the file; locking therefore makes sure that the locked file is still the one
/// with that name.
#[derive(Debug)]
pub struct FileLock(File);

impl FileLock {
    pub fn acquire(path: &Path, exclusive: bool) -> io::Result<Self> {
        Self::lock(path, exclusive, true)?.ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }

    pub fn try_acquire(path: &Path, exclusive: bool) -> io::Result<Option<Self>> {
        Self::lock(path, exclusive, false)
    }

    fn lock(path: &Path, exclusive: bool, wait: bool) -> io::Result<Option<Self>> {
        loop {
            let mut open = File::options();
            open.read(true).write(true).create(true).truncate(false).private();
            // Windows denies access to a file that is just being deleted.
            let f = patiently(|| open.open(path))?;
            if !try_lock(&f, exclusive, wait)? {
                return Ok(None);
            }
            match File::open(path) {
                Ok(now) if identity(&now)? == identity(&f)? => return Ok(Some(Self(f))),
                Ok(_) => {}
                // As above. It may stay like that until we close it, too. If access is denied for another
                // reason, we fail to open it next time.
                Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => {}
                Err(e) => return Err(e),
            }
        }
    }

    pub fn write(&self, text: &str) -> io::Result<()> {
        self.0.set_len(0)?;
        self.0.write_all_at(text.as_bytes(), 0)
    }

    pub fn remove(self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn exclusive_shared_and_removable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let lock = |exclusive, wait| FileLock::lock(&path, exclusive, wait).unwrap();
        let shared = lock(false, true).unwrap();
        assert!(lock(false, false).is_some());
        assert!(lock(true, false).is_none());
        drop(shared);

        let first = lock(true, true).unwrap();
        assert!(lock(true, false).is_none());
        assert!(lock(false, false).is_none());
        first.write("a longer text").unwrap();
        first.write("123").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "123");
        thread::scope(|s| {
            let waiter = s.spawn(|| lock(true, true).unwrap());
            thread::sleep(Duration::from_millis(50));
            first.remove(&path).unwrap();
            let second = waiter.join().unwrap();
            assert!(lock(true, false).is_none());
            drop(second);
        });
        assert!(lock(true, true).is_some());
    }

    #[test]
    fn removing_does_not_disturb_others() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let held = AtomicBool::new(false);
        thread::scope(|s| {
            for i in 0..8 {
                let (path, held) = (&path, &held);
                s.spawn(move || {
                    for _ in 0..300 {
                        let Some(lock) = FileLock::lock(path, true, i % 2 == 0).unwrap() else { continue };
                        assert!(!held.swap(true, Ordering::SeqCst), "two have the lock");
                        held.store(false, Ordering::SeqCst);
                        lock.remove(path).unwrap();
                    }
                });
            }
        });
    }
}
