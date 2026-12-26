//! Layer blobs: tar archives, compressed with gzip or zstd or not at all.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use flate2::bufread::MultiGzDecoder;
use ruzstd::decoding::StreamingDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};

/// Opens a layer blob for reading its tar archive. The format is taken from the first bytes, because media types are
/// not always right.
pub fn open(path: &Path) -> io::Result<Box<dyn Read>> {
    let mut blob = BufReader::with_capacity(1 << 18, File::open(path)?);
    let magic = blob.fill_buf()?;
    Ok(if magic.starts_with(&[0x1f, 0x8b]) {
        Box::new(MultiGzDecoder::new(blob))
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || is_skippable(magic) {
        Box::new(ZstdFrames(Some(Zstd::Between(blob))))
    } else {
        Box::new(blob)
    })
}

/// Whether a skippable zstd frame (0x184D2A50 to 0x184D2A5F) starts here.
fn is_skippable(magic: &[u8]) -> bool {
    matches!(magic, [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..])
}

/// Reads all frames of a zstd stream; ruzstd's decoder ends after one. Layers with a table of contents (zstd:chunked)
/// have many, and some to skip.
struct ZstdFrames(Option<Zstd>);

type Blob = BufReader<File>;

enum Zstd {
    Between(Blob),
    Inside(Box<StreamingDecoder<Blob, ruzstd::decoding::FrameDecoder>>),
}

impl Read for ZstdFrames {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // The state is put back unless the stream failed; after that there is nothing more to read.
        loop {
            match self.0.take() {
                None => return Ok(0),
                Some(Zstd::Inside(mut frame)) => match frame.read(buf)? {
                    0 => self.0 = Some(Zstd::Between(frame.into_inner())),
                    n => {
                        self.0 = Some(Zstd::Inside(frame));
                        return Ok(n);
                    }
                },
                Some(Zstd::Between(mut blob)) => {
                    // Not fill_buf: the buffer can end in the middle of these four bytes.
                    let mut magic = Vec::with_capacity(4);
                    let seen = (&mut blob).take(4).read_to_end(&mut magic)?;
                    if seen == 0 {
                        return Ok(0);
                    }
                    blob.seek_relative(-(seen as i64))?;
                    if is_skippable(&magic) {
                        let mut header = [0; 8];
                        blob.read_exact(&mut header)?;
                        let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
                        let skipped = io::copy(&mut (&mut blob).take(length.into()), &mut io::sink())?;
                        if skipped != u64::from(length) {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                        self.0 = Some(Zstd::Between(blob));
                    } else {
                        let frame = StreamingDecoder::new(blob).map_err(invalid)?;
                        self.0 = Some(Zstd::Inside(Box::new(frame)));
                    }
                }
            }
        }
    }
}

fn invalid(e: FrameDecoderError) -> io::Error {
    match e {
        FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::MagicNumberReadError(e)) => e,
        e => io::Error::new(io::ErrorKind::InvalidData, format!("zstd: {e}")),
    }
}

/// Fails once more than `left` bytes were read, so a small blob cannot unpack to an endless archive.
pub struct Bounded<'a, R> {
    pub inner: R,
    pub left: &'a mut u64,
}

impl<R: Read> Read for Bounded<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        *self.left = self
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::FileTooLarge, "the image unpacks to too many bytes"))?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

    fn read(blob: &[u8]) -> io::Result<Vec<u8>> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(blob)?;
        let mut out = Vec::new();
        open(file.path())?.read_to_end(&mut out)?;
        Ok(out)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        w.write_all(data).expect("compress");
        w.finish().expect("compress")
    }

    #[test]
    fn formats() {
        let one = vec![1; 300_000];
        let two = b"two".to_vec();
        let both = [&one[..], &two[..]].concat();
        let zstd = |data: &[u8]| compress_to_vec(data, CompressionLevel::Fastest);
        let skip = [&[0x53, 0x2a, 0x4d, 0x18, 3, 0, 0, 0][..], b"xyz"].concat();
        assert_eq!(read(b"").expect("empty"), b"");
        assert_eq!(read(&both).expect("plain"), both);
        assert_eq!(read(&[gzip(&one), gzip(&two)].concat()).expect("gzip"), both);
        assert_eq!(read(&[zstd(&one), zstd(&two)].concat()).expect("zstd"), both);
        assert_eq!(
            read(&[skip.clone(), zstd(&one), skip.clone(), zstd(&two), skip].concat()).expect("zstd with skips"),
            both
        );
    }

    #[test]
    fn broken() {
        let zstd = compress_to_vec(&[7; 5000][..], CompressionLevel::Fastest);
        for blob in [
            &zstd[..zstd.len() - 1],
            &[&zstd[..], b"garbage"].concat(),
            &gzip(b"hello")[..12],
            &[0x50, 0x2a, 0x4d, 0x18, 0xff, 0xff, 0xff, 0xff, 1],
        ] {
            assert!(read(blob).is_err(), "{blob:?} must not be read");
        }
    }

    #[test]
    fn bounded() {
        let mut left = 10;
        let read = |left: &mut u64, data: &[u8]| Bounded { inner: data, left }.read_to_end(&mut Vec::new());
        assert_eq!(read(&mut left, &[0; 7]).expect("fits"), 7);
        assert_eq!(read(&mut left, &[0; 3]).expect("fits"), 3);
        assert!(read(&mut left, &[0; 1]).is_err());
    }
}
