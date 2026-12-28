use std::ptr::null_mut;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, IO_STATUS_BLOCK, PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ, REQUEST_OPLOCK_CURRENT_VERSION,
    REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
};
use windows_sys::Win32::System::Threading::INFINITE;

use super::dir::Dir;
use super::file::Open;
use super::lock;
use super::nt::Handle;

const SWEEP: Duration = Duration::from_secs(1);

static JANITOR: LazyLock<Janitor> = LazyLock::new(|| {
    // SAFETY: creates a new port, which is ours.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 0) };
    assert!(!port.is_null(), "cannot create a completion port");
    std::thread::Builder::new().name("files".into()).spawn(work).expect("cannot start a thread");
    // SAFETY: as above.
    Janitor { port: unsafe { Handle::from_raw(port) }, dirs: Mutex::default() }
});

struct Janitor {
    port: Handle,
    dirs: Mutex<Vec<Weak<Dir>>>,
}

/// A request to be told when a file is in the way. It belongs to the system until it is answered,
/// which happens at the latest when the file is closed.
struct Notice {
    io: IO_STATUS_BLOCK,
    out: REQUEST_OPLOCK_OUTPUT_BUFFER,
    open: Weak<Open>,
    serial: u64,
}

pub fn watch(dir: &Arc<Dir>) {
    let mut dirs = lock(&JANITOR.dirs);
    dirs.push(Arc::downgrade(dir));
    if dirs.len() == 1 {
        // SAFETY: a valid port; no data.
        unsafe { PostQueuedCompletionStatus(JANITOR.port.raw(), 0, 0, null_mut()) };
    }
}

pub fn notify(file: &Handle, open: &Arc<Open>, serial: u64) -> bool {
    if file.set_port(&JANITOR.port).is_err() {
        return false;
    }
    let input = REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
        StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
        RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE,
        Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
    };
    let notice = Box::into_raw(Box::new(Notice {
        io: IO_STATUS_BLOCK::default(),
        out: REQUEST_OPLOCK_OUTPUT_BUFFER::default(),
        open: Arc::downgrade(open),
        serial,
    }));
    // SAFETY: the notice lives until `work` receives the answer, or is not used if there is none.
    unsafe {
        let (io, out) = (&raw mut (*notice).io, &raw mut (*notice).out);
        let granted = file.start(FSCTL_REQUEST_OPLOCK, &input, out, io, notice.cast());
        if !granted {
            drop(Box::from_raw(notice));
        }
        granted
    }
}

fn work() {
    let mut swept = Instant::now();
    loop {
        let idle = lock(&JANITOR.dirs).is_empty();
        let timeout = if idle { INFINITE } else { SWEEP.as_millis() as u32 };
        let (mut len, mut key, mut notice) = (0, 0, null_mut());
        // SAFETY: valid pointers.
        unsafe {
            GetQueuedCompletionStatus(JANITOR.port.raw(), &mut len, &mut key, &mut notice, timeout);
        }
        if !notice.is_null() {
            // SAFETY: the context that `notify` passed, which comes back once.
            let notice = unsafe { Box::from_raw(notice.cast::<Notice>()) };
            if let Some(open) = notice.open.upgrade() {
                open.close(notice.serial);
            }
        }
        if swept.elapsed() >= SWEEP {
            swept = Instant::now();
            let mut dirs = std::mem::take(&mut *lock(&JANITOR.dirs));
            dirs.retain(|d| d.upgrade().is_some_and(|d| d.tidy()));
            lock(&JANITOR.dirs).append(&mut dirs);
        }
    }
}
