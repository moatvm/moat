//! A connection whose first byte was read to see what it is.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Yields the first byte once more, then the rest of the connection.
pub struct Replay<S> {
    first: Option<u8>,
    stream: S,
}

impl<S: AsyncRead + Unpin> Replay<S> {
    /// Waits for the first byte.
    pub async fn new(mut stream: S) -> io::Result<(u8, Self)> {
        let first = stream.read_u8().await?;
        Ok((
            first,
            Self {
                first: Some(first),
                stream,
            },
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() > 0
            && let Some(first) = self.first.take()
        {
            buf.put_slice(&[first]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn nothing_is_lost_or_doubled() {
        for sent in [&b"G"[..], b"GE", b"GET / HTTP/1.1\r\n\r\n"] {
            let (mut guest, ours) = tokio::io::duplex(64);
            guest.write_all(sent).await.expect("write");
            let (first, mut stream) = Replay::new(ours).await.expect("first byte");
            assert_eq!(first, b'G');
            assert_eq!(stream.read(&mut []).await.expect("empty read"), 0);
            stream.write_all(b"answer").await.expect("write");
            guest.shutdown().await.expect("shut down");
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.expect("read");
            assert_eq!(got, sent);
            let mut answer = [0; 6];
            guest.read_exact(&mut answer).await.expect("read");
            assert_eq!(&answer, b"answer");
        }
    }

    #[tokio::test]
    async fn a_connection_without_a_byte_is_an_error() {
        let (guest, ours) = tokio::io::duplex(64);
        drop(guest);
        assert!(Replay::new(ours).await.is_err());
    }
}
