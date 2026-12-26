//! Bodies on their way through, counted.

use std::error::Error;
use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use moatvm_log::{Event, Log};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, Sleep, sleep, timeout};

use crate::limit::Budget;

/// The body fails if the guest breaks off, or at the upload limit.
pub type RequestBody = UnsyncBoxBody<Bytes, Box<dyn Error + Send + Sync>>;
pub type ResponseBody = UnsyncBoxBody<Bytes, hyper::Error>;

/// How long the rest of a body is taken after its request has its answer.
const DRAIN_TIME: Duration = Duration::from_secs(30);

/// The body of a request as the guest sends it.
///
/// Whoever is done with it before its end drops it. The rest is then read and thrown away for a while: if the connection
/// closed while the guest still sends, the guest would see an error instead of the answer, and not get to know why its
/// request was refused.
pub struct FromGuest {
    /// `None` only when it is dropped.
    inner: Option<Incoming>,
    ended: Arc<AtomicBool>,
}

impl FromGuest {
    pub fn new(inner: Incoming) -> Self {
        Self {
            ended: Arc::new(AtomicBool::new(inner.is_end_stream())),
            inner: Some(inner),
        }
    }

    /// Whether all of it has arrived, for whoever does not have the body any more.
    pub fn ended(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.ended)
    }
}

impl Body for FromGuest {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let polled = match &mut self.inner {
            Some(body) => ready!(Pin::new(body).poll_frame(cx)),
            None => None,
        };
        if polled.is_none() || self.is_end_stream() {
            self.ended.store(true, Ordering::Relaxed);
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}

impl Drop for FromGuest {
    fn drop(&mut self) {
        let Some(mut body) = self.inner.take().filter(|body| !body.is_end_stream()) else {
            return;
        };
        // Outside of a runtime there is no connection any more either.
        if let Ok(runtime) = Handle::try_current() {
            // It ends early if the guest goes away.
            runtime.spawn(timeout(DRAIN_TIME, async move {
                while let Some(Ok(_)) = body.frame().await {}
            }));
        }
    }
}

/// The body of a request on its way out. It counts what is sent on, and ends where the upload limit is.
pub struct Sending {
    pub inner: RequestBody,
    pub exchange: Arc<Exchange>,
    /// For a body that does not say how long it is: what it counts for.
    pub budget: Option<Arc<Budget>>,
}

impl Body for Sending {
    type Data = Bytes;
    type Error = Box<dyn Error + Send + Sync>;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            let length = data.len() as u64;
            if let Some(budget) = self.budget.as_ref().filter(|budget| !budget.take(length)) {
                budget.use_up();
                self.exchange.deny(budget.reason());
                self.exchange.cut_off.store(true, Ordering::Relaxed);
                return Poll::Ready(Some(Err("the upload limit is reached".into())));
            }
            self.exchange.sent.fetch_add(length, Ordering::Relaxed);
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

/// What became of a request that was let through. Both bodies keep it, because the destination may answer before it has
/// got everything: the event is written when both have ended, in whatever way.
pub struct Exchange {
    log: Arc<Log>,
    id: u64,
    status: OnceLock<u16>,
    sent: AtomicU64,
    received: AtomicU64,
    /// The first thing that went wrong.
    error: OnceLock<String>,
    /// The proxy has stopped it, although the request was let through at first.
    denied: AtomicBool,
    /// The body was longer than the upload limit.
    pub cut_off: AtomicBool,
}

impl Exchange {
    pub fn new(log: Arc<Log>, id: u64) -> Self {
        Self {
            log,
            id,
            status: OnceLock::new(),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            error: OnceLock::new(),
            denied: AtomicBool::new(false),
            cut_off: AtomicBool::new(false),
        }
    }

    pub fn answered(&self, status: u16) {
        let _ = self.status.set(status);
    }

    pub fn fail(&self, error: String) {
        let _ = self.error.set(error);
    }

    /// The same if it is the proxy that does not let it go on.
    pub fn deny(&self, reason: String) {
        self.denied.store(true, Ordering::Relaxed);
        self.fail(reason);
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        // If this fails, the log stays failed and the next request is refused.
        let _ = self.log.record(&Event::Response {
            id: self.id,
            status: self.status.get().copied(),
            sent: self.sent.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
            error: self.error.get().map(String::as_str),
            denied: self.denied.load(Ordering::Relaxed),
        });
    }
}

/// The body of a response.
pub struct Watched {
    pub inner: Incoming,
    pub exchange: Arc<Exchange>,
}

impl Body for Watched {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                let length = frame.data_ref().map_or(0, Bytes::len);
                self.exchange.received.fetch_add(length as u64, Ordering::Relaxed);
            }
            Poll::Ready(Some(Err(err))) => self.exchange.fail(format!("the response broke off: {err}")),
            _ => {}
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

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Semaphore;

    use super::*;
    use crate::limit::{Allowed, Budgets};

    /// A destination that answers at once must not hide from the log what still goes there.
    #[tokio::test]
    async fn the_event_waits_for_both_bodies() {
        let file = std::env::temp_dir().join(format!("moat-exchange-{}", std::process::id()));
        let read = || std::fs::read_to_string(&file).expect("read");
        let output = std::fs::File::create(&file).expect("create");
        let policy = moatvm_policy::Policy::from_toml("[network.upload]\ndefault = \"1 kB\"", moatvm_policy::Mode::Ask);
        let budgets = Budgets::new(Arc::new(policy.expect("policy")));
        let exchange = Arc::new(Exchange::new(Arc::new(Log::new(output, u64::MAX)), 7));
        let part = |length| http_body_util::Full::new(Bytes::from(vec![0; length])).map_err(|never| match never {});
        let sending = |length| Sending {
            inner: part(length).boxed_unsync(),
            exchange: Arc::clone(&exchange),
            budget: budgets.of(&Allowed::Policy(moatvm_policy::Source::Mode)),
        };
        let (mut fits, mut more) = (sending(900), sending(200));
        exchange.answered(200);
        drop(exchange);
        fits.frame().await.expect("a frame").expect("it fits");
        drop(fits);
        assert_eq!(read(), "");
        more.frame().await.expect("a frame").expect_err("too much");
        drop(more);
        let log = read();
        std::fs::remove_file(&file).expect("remove");
        for part in [r#""status":200"#, r#""sent":900"#, "more than the 1 kB"] {
            assert!(log.contains(part), "{part}: {log}");
        }
    }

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
