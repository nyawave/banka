use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

use crate::stack::GuestStream;

const MIN_READ: usize = 32 * 1024;
const BUDGET: usize = 8;

struct Relay<'a> {
    guest: &'a mut GuestStream,
    upstream: &'a TcpStream,
    guest_eof: bool,
    upstream_eof: bool,
    idle: Duration,
    timer: Pin<Box<Sleep>>,
}

enum End {
    Guest(io::Error),
    Upstream(io::Error),
    Idle,
}

pub(crate) async fn relay(mut guest: GuestStream, upstream: TcpStream, idle: Duration) {
    let end = {
        let timer = Box::pin(tokio::time::sleep(idle));
        let mut r = Relay {
            guest: &mut guest,
            upstream: &upstream,
            guest_eof: false,
            upstream_eof: false,
            idle,
            timer,
        };
        poll_fn(|cx| r.poll(cx)).await
    };
    let Err(end) = end else { return };
    match end {
        End::Guest(e) => tracing::trace!(dst = ?guest.dst(), "guest: {e}"),
        End::Upstream(e) => tracing::trace!(dst = ?guest.dst(), "upstream: {e}"),
        End::Idle => tracing::debug!(dst = ?guest.dst(), "closing idle connection"),
    }
    guest.abort();
    // Makes close() send a reset instead of pretending an orderly end.
    let _ = SockRef::from(&upstream).set_linger(Some(Duration::ZERO));
}

impl Relay<'_> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), End>> {
        let a = self.guest_to_upstream(cx)?;
        let b = self.upstream_to_guest(cx)?;
        if a.is_ready() && b.is_ready() {
            return Poll::Ready(Ok(()));
        }
        while self.timer.as_mut().poll(cx).is_ready() {
            let deadline = self.guest.last_activity() + self.idle;
            if deadline <= Instant::now() {
                return Poll::Ready(Err(End::Idle));
            }
            self.timer.as_mut().reset(deadline);
        }
        Poll::Pending
    }

    fn guest_to_upstream(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), End>> {
        if self.guest_eof {
            if self.guest.poll_reset(cx).is_ready() {
                return Poll::Ready(Err(End::Guest(io::ErrorKind::ConnectionReset.into())));
            }
            return Poll::Ready(Ok(()));
        }
        for _ in 0..BUDGET {
            if self.upstream.poll_write_ready(cx).map_err(End::Upstream)?.is_pending() {
                return match self.guest.poll_recv_with(cx, |_| (0, ())) {
                    Poll::Ready(Err(e)) => Poll::Ready(Err(End::Guest(e))),
                    _ => Poll::Pending,
                };
            }
            let upstream = self.upstream;
            let step = self.guest.poll_recv_with(cx, |data| match upstream.try_write(data) {
                Ok(n) => (n, Ok(())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(())),
                Err(e) => (0, Err(e)),
            });
            match step {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(End::Guest(e))),
                Poll::Ready(Ok(Some(r))) => r.map_err(End::Upstream)?,
                Poll::Ready(Ok(None)) => {
                    self.guest_eof = true;
                    let _ = SockRef::from(upstream).shutdown(std::net::Shutdown::Write);
                    return Poll::Ready(Ok(()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn upstream_to_guest(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), End>> {
        if self.upstream_eof {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..BUDGET {
            if self.upstream.poll_read_ready(cx).map_err(End::Upstream)?.is_pending() {
                return Poll::Pending;
            }
            let upstream = self.upstream;
            let step = self.guest.poll_send_with(cx, MIN_READ, |buf| match upstream.try_read(buf) {
                Ok(n) => (n, Ok(Some(n))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(None)),
                Err(e) => (0, Err(e)),
            });
            match step {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(End::Guest(e))),
                Poll::Ready(Ok(Err(e))) => return Poll::Ready(Err(End::Upstream(e))),
                Poll::Ready(Ok(Ok(Some(0)))) => {
                    self.upstream_eof = true;
                    self.guest.finish();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Ok(_))) => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
