use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::unix::AsyncFd;
use vmm_sys_util::eventfd::EventFd;

fn eventfd() -> io::Result<EventFd> {
    EventFd::new(libc::EFD_NONBLOCK | libc::EFD_CLOEXEC)
}

pub struct Kick(pub(super) EventFd);

impl Kick {
    pub fn new() -> io::Result<Self> {
        eventfd().map(Self)
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub fn ring(&self) -> io::Result<()> {
        self.0.write(1)
    }
}

pub struct BlockingKick(EventFd);

impl BlockingKick {
    pub fn new(kick: Kick) -> io::Result<Self> {
        let fd = kick.0.as_raw_fd();
        // SAFETY: plain fcntl on an fd we own.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self(kick.0))
    }

    pub fn wait(&self) -> io::Result<()> {
        match self.0.read() {
            Err(e) if e.kind() != io::ErrorKind::Interrupted => Err(e),
            _ => Ok(()),
        }
    }
}

pub struct AsyncKick(AsyncFd<OwnedFd>);

impl AsyncKick {
    pub fn new(kick: Kick) -> io::Result<Self> {
        // SAFETY: `into_raw_fd` passes ownership on.
        let fd = unsafe { OwnedFd::from_raw_fd(kick.0.into_raw_fd()) };
        // SAFETY: the descriptor is owned by the AsyncFd and never replaced, so it stays open
        // for as long as it is registered.
        Ok(Self(unsafe { AsyncFd::register(fd) }?))
    }

    pub fn poll_ring(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = ready!(self.0.poll_read_ready(cx))?;
        let mut count = 0u64;
        // SAFETY: reads eight bytes into `count`. EAGAIN just means a stale readiness.
        unsafe { libc::read(self.0.as_raw_fd(), (&raw mut count).cast(), 8) };
        guard.clear_ready();
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone)]
pub struct Line(pub(super) Arc<EventFd>);

impl Line {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(eventfd()?)))
    }

    pub fn trigger(&self) {
        if let Err(e) = self.0.write(1) {
            tracing::error!("irqfd: {e}");
        }
    }

    #[cfg(test)]
    pub fn for_test() -> Self {
        Self::new().unwrap()
    }
}
