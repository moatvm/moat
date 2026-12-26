//! Bodies on their way through, counted.

use std::error::Error;
use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use moatvm_log::{Event, Log};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, Sleep, sleep};

use crate::limit::Budget;

/// The body fails if the guest breaks off, or at the upload limit.
pub type RequestBody = UnsyncBoxBody<Bytes, Box<dyn Error + Send + Sync>>;
pub type ResponseBody = UnsyncBoxBody<Bytes, hyper::Error>;

/// Counts the bytes of a body as they are sent on.
pub struct Counted<B> {
    pub inner: B,
    pub bytes: Arc<AtomicU64>,
}

impl<B: Body<Data = Bytes> + Unpin> Body for Counted<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            self.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A body that does not say how long it is, and ends where the upload limit is.
pub struct Metered {
    pub inner: RequestBody,
    pub budget: Arc<Budget>,
    /// Set if that has happened.
    pub cut_off: Arc<AtomicBool>,
}

impl Body for Metered {
    type Data = Bytes;
    type Error = Box<dyn Error + Send + Sync>;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
            && !self.budget.take(data.len() as u64)
        {
            self.budget.use_up();
            self.cut_off.store(true, Ordering::Relaxed);
            return Poll::Ready(Some(Err("the upload limit is reached".into())));
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// What [`Checked`] hands on at a time.
const PIECE: usize = 64 * 1024;

/// A body that was read as a whole before it is sent on.
///
/// It keeps its place among the bodies in memory until the memory is free again, not just until it was checked. It is
/// handed on in pieces, so that no more than a few of them are copied into the buffers of a connection that does not
/// get rid of them.
pub struct Checked {
    rest: Bytes,
}

impl Checked {
    pub fn new(body: Bytes, permit: OwnedSemaphorePermit) -> Self {
        struct Owner(
            Bytes,
            #[expect(dead_code, reason = "released on drop")] OwnedSemaphorePermit,
        );
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        // Every piece shares the owner, so the last one releases the permit.
        Self {
            rest: Bytes::from_owner(Owner(body, permit)),
        }
    }
}

impl Body for Checked {
    type Data = Bytes;
    type Error = Box<dyn Error + Send + Sync>;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.rest.is_empty() {
            return Poll::Ready(None);
        }
        let piece = self.rest.len().min(PIECE);
        Poll::Ready(Some(Ok(Frame::data(self.rest.split_to(piece)))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.rest.len() as u64)
    }
}

/// A stream that fails if the other side takes nothing for `limit`. Otherwise a request to a destination that has
/// stopped reading would stay in memory as long as the guest likes.
pub struct NoStall<S> {
    stream: S,
    limit: Duration,
    /// Running while a write waits.
    waiting: Option<Pin<Box<Sleep>>>,
}

impl<S> NoStall<S> {
    pub fn new(stream: S, limit: Duration) -> Self {
        Self {
            stream,
            limit,
            waiting: None,
        }
    }

    fn watch<T>(&mut self, cx: &mut Context<'_>, written: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if written.is_ready() {
            self.waiting = None;
            return written;
        }
        let limit = self.limit;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(sleep(limit)));
        ready!(waiting.as_mut().poll(cx));
        // Whoever goes on nevertheless gets the same answer.
        waiting.as_mut().reset(Instant::now());
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the destination stopped reading",
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoStall<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoStall<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.watch(cx, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.watch(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.stream).poll_flush(cx);
        self.watch(cx, flushed)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let closed = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.watch(cx, closed)
    }
}

/// The response to a request that was let through. Writes its event when the body has ended, in whatever way.
pub struct Exchange {
    pub log: Arc<Log>,
    pub id: u64,
    pub status: Option<u16>,
    pub sent: Arc<AtomicU64>,
    pub received: Arc<AtomicU64>,
    pub error: Option<String>,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        // If this fails, the log stays failed and the next request is refused.
        let _ = self.log.record(&Event::Response {
            id: self.id,
            status: self.status,
            sent: self.sent.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
            error: self.error.as_deref(),
        });
    }
}

/// The body of a response, which keeps its [`Exchange`] until the end.
pub struct Watched {
    pub body: Counted<Incoming>,
    pub exchange: Exchange,
}

impl Body for Watched {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Err(err))) = &polled {
            self.exchange.error = Some(format!("the response broke off: {err}"));
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Semaphore;

    use super::*;

    #[tokio::test]
    async fn keeps_its_place_until_the_last_piece_is_gone() {
        let places = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&places).acquire_owned().await.expect("permit");
        let mut body = Checked::new(vec![7; PIECE + 1].into(), permit);
        assert_eq!(body.size_hint().exact(), Some(PIECE as u64 + 1));

        let mut pieces = Vec::new();
        while let Some(frame) = body.frame().await {
            pieces.push(frame.expect("frame").into_data().expect("data"));
        }
        assert_eq!(pieces.iter().map(Bytes::len).collect::<Vec<_>>(), [PIECE, 1]);
        drop(body);
        pieces.pop();
        assert_eq!(places.available_permits(), 0, "a piece waits to be sent");
        pieces.pop();
        assert_eq!(places.available_permits(), 1);
    }

    #[tokio::test]
    async fn gives_up_on_a_destination_that_stops_reading() {
        let (near, mut far) = tokio::io::duplex(4);
        let mut stream = NoStall::new(near, Duration::from_millis(200));
        stream.write_all(b"abcd").await.expect("room for it");
        // Slow is fine, as long as it goes on.
        let reader = async {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(80)).await;
                far.read_u8().await.expect("read");
            }
        };
        let (written, ()) = tokio::join!(stream.write_all(b"efgh"), reader);
        written.expect("written");
        let err = stream.write_all(b"i").await.expect_err("nobody reads");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
