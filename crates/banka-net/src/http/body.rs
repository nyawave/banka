use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Bytes, BytesMut};
use http_body::{Frame, SizeHint};
use hyper::body::Incoming;

use super::BoxError;

type BoxedBody = Pin<Box<dyn http_body::Body<Data = Bytes, Error = BoxError>>>;

#[derive(Default)]
pub struct Body(Kind);

#[derive(Default)]
enum Kind {
    #[default]
    Empty,
    Full(Bytes),
    Incoming(Incoming),
    Boxed(BoxedBody),
    Replay(Bytes, Box<Body>),
}

pub enum Buffered {
    Complete(Bytes),
    TooLarge(Body),
}

impl Body {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn full(data: impl Into<Bytes>) -> Self {
        let data = data.into();
        Self(if data.is_empty() { Kind::Empty } else { Kind::Full(data) })
    }

    pub fn wrap<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes> + 'static,
        B::Error: Into<BoxError>,
    {
        Self(Kind::Boxed(Box::pin(MapError(Box::pin(body)))))
    }

    pub(crate) fn known_len(&self) -> Option<usize> {
        match &self.0 {
            Kind::Empty => Some(0),
            Kind::Full(b) => Some(b.len()),
            _ => None,
        }
    }

    pub async fn buffer(mut self, limit: usize) -> Result<Buffered, BoxError> {
        if let Kind::Full(b) = &self.0
            && b.len() <= limit
        {
            return Ok(Buffered::Complete(b.clone()));
        }
        let mut data = BytesMut::new();
        loop {
            let frame = std::future::poll_fn(|cx| Pin::new(&mut self).poll(cx)).await;
            let Some(frame) = frame.transpose()? else {
                return Ok(Buffered::Complete(data.freeze()));
            };
            if let Ok(chunk) = frame.into_data() {
                data.extend_from_slice(&chunk);
                if data.len() > limit {
                    return Ok(Buffered::TooLarge(Self(Kind::Replay(data.freeze(), Box::new(self)))));
                }
            }
        }
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match &mut this.0 {
            Kind::Empty => Poll::Ready(None),
            Kind::Incoming(b) => http_body::Body::poll_frame(Pin::new(b), cx).map_err(Into::into),
            Kind::Boxed(b) => b.as_mut().poll_frame(cx),
            Kind::Full(_) | Kind::Replay(..) => match std::mem::take(&mut this.0) {
                Kind::Full(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Kind::Replay(b, rest) => {
                    *this = *rest;
                    Poll::Ready(Some(Ok(Frame::data(b))))
                }
                _ => Poll::Ready(None),
            },
        }
    }
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Kind::Empty => "Body(empty)",
            Kind::Full(_) => "Body(full)",
            _ => "Body(streaming)",
        })
    }
}

impl From<Incoming> for Body {
    fn from(b: Incoming) -> Self {
        Self(if http_body::Body::is_end_stream(&b) { Kind::Empty } else { Kind::Incoming(b) })
    }
}

impl From<Bytes> for Body {
    fn from(b: Bytes) -> Self {
        Self::full(b)
    }
}

impl From<String> for Body {
    fn from(b: String) -> Self {
        Self::full(b)
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.poll(cx)
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            Kind::Empty => true,
            Kind::Full(_) | Kind::Replay(..) => false,
            Kind::Incoming(b) => b.is_end_stream(),
            Kind::Boxed(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Kind::Empty => SizeHint::with_exact(0),
            Kind::Full(b) => SizeHint::with_exact(b.len() as u64),
            Kind::Incoming(b) => b.size_hint(),
            Kind::Boxed(b) => b.size_hint(),
            Kind::Replay(b, rest) => {
                let inner = rest.size_hint();
                let mut h = SizeHint::new();
                h.set_lower(inner.lower() + b.len() as u64);
                if let Some(u) = inner.upper() {
                    h.set_upper(u + b.len() as u64);
                }
                h
            }
        }
    }
}

struct MapError<B>(Pin<Box<B>>);

impl<B> http_body::Body for MapError<B>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = ready!(self.0.as_mut().poll_frame(cx));
        Poll::Ready(frame.map(|r| r.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn buffering() {
        let Buffered::Complete(b) = Body::full("hello").buffer(5).await.unwrap() else { panic!() };
        assert_eq!(b, "hello");
        let Buffered::TooLarge(b) = Body::wrap(Body::full("hello")).buffer(4).await.unwrap() else {
            panic!()
        };
        assert_eq!(http_body::Body::size_hint(&b).exact(), Some(5));
        let Buffered::Complete(b) = b.buffer(100).await.unwrap() else { panic!() };
        assert_eq!(b, "hello");
    }
}
