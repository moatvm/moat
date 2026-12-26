//! Bodies on their way through, counted.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use moatvm_log::{Event, Log};

pub type RequestBody = UnsyncBoxBody<Bytes, hyper::Error>;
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
