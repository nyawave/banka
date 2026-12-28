use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use send_wrapper::SendWrapper;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Makes a single-threaded stream acceptable for hyper's upgrade support, which wants `Send`.
///
/// `SendWrapper` panics when used from another thread; everything here stays on one.
pub(super) struct LocalIo<T> {
    io: SendWrapper<T>,
    lenient: bool,
}

impl<T> LocalIo<T> {
    pub fn new(io: T) -> Self {
        Self { io: SendWrapper::new(io), lenient: false }
    }

    /// Accepts the end of a TLS stream without a closure alert.
    ///
    /// Quite some servers end responses that way. It only matters for those without a length,
    /// where all common clients put up with it: hyper reports any other truncated message.
    pub fn lenient(io: T) -> Self {
        Self { io: SendWrapper::new(io), lenient: true }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for LocalIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut *self.io).poll_read(cx, buf) {
            Poll::Ready(Err(e)) if self.lenient && e.kind() == io::ErrorKind::UnexpectedEof => {
                Poll::Ready(Ok(()))
            }
            r => r,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for LocalIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}
