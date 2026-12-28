use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, RegisterWaitForSingleObject, SetEvent, UnregisterWaitEx, WT_EXECUTEINWAITTHREAD,
    WaitForSingleObject,
};

use super::ioapic::IoApic;

struct Event(HANDLE);

// SAFETY: events are made for use by several threads.
unsafe impl Send for Event {}
// SAFETY: as above.
unsafe impl Sync for Event {}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: opened by us, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

pub struct Kick(Arc<Event>);

impl Kick {
    pub fn new() -> io::Result<Self> {
        // SAFETY: plain call without pointers.
        let event = unsafe { CreateEventW(null(), 0, 0, null()) };
        if event.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(Arc::new(Event(event)))) }
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.clone()))
    }

    pub fn ring(&self) -> io::Result<()> {
        // SAFETY: valid handle.
        if unsafe { SetEvent(self.0.0) } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn leak(&self) -> HANDLE {
        std::mem::forget(self.0.clone());
        self.0.0
    }
}

pub struct BlockingKick(Kick);

impl BlockingKick {
    pub fn new(kick: Kick) -> io::Result<Self> {
        Ok(Self(kick))
    }

    pub fn wait(&self) -> io::Result<()> {
        // SAFETY: valid handle.
        match unsafe { WaitForSingleObject(self.0.0.0, INFINITE) } {
            WAIT_OBJECT_0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[derive(Default)]
struct Bell {
    rung: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

/// tokio cannot wait for events. A thread of the system's thread pool does, and wakes the task.
pub struct AsyncKick {
    wait: HANDLE,
    bell: Box<Bell>,
    _kick: Kick,
}

impl AsyncKick {
    pub fn new(kick: Kick) -> io::Result<Self> {
        unsafe extern "system" fn rung(bell: *mut c_void, _: bool) {
            // SAFETY: the bell exists for as long as the wait is registered.
            let bell = unsafe { &*bell.cast::<Bell>() };
            bell.rung.store(true, Ordering::Release);
            let waker = bell.waker.lock().unwrap_or_else(PoisonError::into_inner).take();
            waker.into_iter().for_each(Waker::wake);
        }
        let (mut wait, bell) = (null_mut(), Box::<Bell>::default());
        // SAFETY: `drop` ends the wait before event and bell go away. The callback never blocks,
        // so it may run on the thread that waits for others, too.
        let ok = unsafe {
            let context = (&raw const *bell).cast();
            RegisterWaitForSingleObject(
                &mut wait,
                kick.0.0,
                Some(rung),
                context,
                INFINITE,
                WT_EXECUTEINWAITTHREAD,
            )
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Self { wait, bell, _kick: kick }) }
    }

    pub fn poll_ring(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.bell.rung.swap(false, Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        {
            let mut waker = self.bell.waker.lock().unwrap_or_else(PoisonError::into_inner);
            match &mut *waker {
                Some(w) => w.clone_from(cx.waker()),
                none => *none = Some(cx.waker().clone()),
            }
        }
        if self.bell.rung.swap(false, Ordering::Acquire) { Poll::Ready(Ok(())) } else { Poll::Pending }
    }
}

impl Drop for AsyncKick {
    fn drop(&mut self) {
        // SAFETY: registered by us, ended once; returns after a running callback has.
        unsafe { UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE) };
    }
}

#[derive(Clone)]
pub struct Line {
    pub(super) ioapic: Arc<IoApic>,
    pub(super) pin: usize,
}

impl Line {
    pub fn trigger(&self) {
        self.ioapic.trigger(self.pin);
    }

    #[cfg(test)]
    pub fn for_test() -> Self {
        Self { ioapic: Arc::new(IoApic::new(0, |_| ())), pin: 0 }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use super::*;

    #[test]
    fn rings_reach_a_task() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let kick = Kick::new().unwrap();
            let wait = AsyncKick::new(kick.try_clone().unwrap()).unwrap();
            let rung = |ms| tokio::time::timeout(Duration::from_millis(ms), poll_fn(|cx| wait.poll_ring(cx)));
            assert!(rung(20).await.is_err());
            for _ in 0..100 {
                kick.ring().unwrap();
                rung(5000).await.unwrap().unwrap();
            }
            assert!(rung(20).await.is_err());
        });
    }
}
