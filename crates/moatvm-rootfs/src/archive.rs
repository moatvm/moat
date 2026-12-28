//! Reading a tar archive that nobody has checked, entry by entry: a layer of an image, or what comes back from a VM.
//!
//! The headers are those of the `tar` crate, but its reader is not used: it keeps extension headers of any size in
//! memory, writes sparse files out in full, and splits PAX records at line breaks, although values can contain them.
//!
//! Sparse files are refused. The tools that make images do not write them, and their size in the header says nothing
//! about the size of the archive: a layer of a few bytes could fill the disk.

use std::borrow::Cow;
use std::io::{self, Read, Write};

use tar::Header;

pub use tar::EntryType;

const BLOCK: u64 = 512;
/// The most that the extension headers of one entry may have, each. Linux allows 64 KiB of extended attributes per
/// file and 4 KiB per path.
const MAX_EXTENSION: u64 = 1 << 20;

/// A tar archive.
pub struct Archive<R> {
    input: R,
    /// What is left of the current entry's content, and the padding after it.
    content: u64,
    padding: u64,
    /// How many entries there were.
    count: usize,
}

/// The metadata of one entry, with the extension headers applied.
pub struct Entry {
    /// Entries are counted from 0.
    pub number: usize,
    pub kind: EntryType,
    pub path: Vec<u8>,
    /// The target of a link.
    pub link: Option<Vec<u8>>,
    pub size: u64,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    /// Seconds since 1970.
    pub mtime: u64,
    pub xattrs: Vec<(String, Vec<u8>)>,
    /// Major and minor number, for devices.
    pub device: Option<(u32, u32)>,
}

impl<R: Read> Archive<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            content: 0,
            padding: 0,
            count: 0,
        }
    }

    /// The next entry; what was not read of the one before is skipped.
    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        let mut extensions = Extensions::default();
        loop {
            let rest = u128::from(self.content) + u128::from(self.padding);
            let rest = u64::try_from(rest).map_err(|_| invalid("an entry is too large"))?;
            (self.content, self.padding) = (0, 0);
            if io::copy(&mut (&mut self.input).take(rest), &mut io::sink())? != rest {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let Some(header) = self.header()? else {
                return if extensions == Extensions::default() {
                    Ok(None)
                } else {
                    Err(invalid("an extension header without an entry"))
                };
            };
            let kind = header.entry_type();
            let size = header.entry_size()?;
            match kind {
                EntryType::XHeader => {
                    let records = self.small(size)?;
                    extensions.read_pax(&records)?;
                }
                EntryType::GNULongName => extensions.path = Some(until_nul(self.small(size)?)),
                EntryType::GNULongLink => extensions.link = Some(until_nul(self.small(size)?)),
                // It would count for all entries that follow. What is used in practice is a comment.
                EntryType::XGlobalHeader => self.set_content(size),
                EntryType::GNUSparse => return Err(sparse()),
                _ => return self.entry(&header, extensions, size).map(Some),
            }
        }
    }

    /// Writes the content of the current entry to `out`.
    pub fn copy_content(&mut self, out: &mut impl Write) -> io::Result<()> {
        let size = std::mem::take(&mut self.content);
        if io::copy(&mut (&mut self.input).take(size), out)? != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    fn set_content(&mut self, size: u64) {
        self.content = size;
        self.padding = (BLOCK - size % BLOCK) % BLOCK;
    }

    fn entry(&mut self, header: &Header, extensions: Extensions, size: u64) -> io::Result<Entry> {
        let kind = header.entry_type();
        // Some archivers write the size of the target into links. Like in Go, whose reader Docker uses, only files
        // have content.
        let bare = matches!(
            kind,
            EntryType::Link
                | EntryType::Symlink
                | EntryType::Char
                | EntryType::Block
                | EntryType::Directory
                | EntryType::Fifo
        );
        let size = if bare { 0 } else { extensions.size.unwrap_or(size) };
        self.set_content(size);
        let device = match kind {
            EntryType::Char | EntryType::Block => header.device_major()?.zip(header.device_minor()?),
            _ => None,
        };
        let number = self.count;
        self.count += 1;
        Ok(Entry {
            number,
            kind,
            path: extensions.path.unwrap_or_else(|| header.path_bytes().into_owned()),
            link: extensions
                .link
                .or_else(|| header.link_name_bytes().map(Cow::into_owned)),
            size,
            mode: header.mode()?,
            uid: extensions.uid.map_or_else(|| header.uid(), Ok)?,
            gid: extensions.gid.map_or_else(|| header.gid(), Ok)?,
            mtime: extensions.mtime.unwrap_or_else(|| header.mtime().unwrap_or(0)),
            xattrs: extensions.xattrs,
            device,
        })
    }

    /// The next header, or `None` at the end: two empty blocks, or one, or nothing more to read.
    fn header(&mut self) -> io::Result<Option<Header>> {
        let Some(block) = self.block()? else { return Ok(None) };
        if block == [0; BLOCK as usize] {
            return match self.block()? {
                Some(next) if next != [0; BLOCK as usize] => Err(invalid("an empty block between entries")),
                _ => Ok(None),
            };
        }
        let mut header = Header::new_old();
        *header.as_mut_bytes() = block;
        // The checksum counts its own field as eight spaces.
        let sum = |bytes: &[u8]| bytes.iter().map(|&b| u32::from(b)).sum::<u32>();
        if sum(&block[..148]) + 8 * u32::from(b' ') + sum(&block[156..]) != header.cksum()? {
            return Err(invalid("a header with a wrong checksum"));
        }
        Ok(Some(header))
    }

    fn block(&mut self) -> io::Result<Option<[u8; BLOCK as usize]>> {
        let mut block = Vec::with_capacity(BLOCK as usize);
        (&mut self.input).take(BLOCK).read_to_end(&mut block)?;
        if block.is_empty() {
            return Ok(None);
        }
        let block = <[u8; BLOCK as usize]>::try_from(block);
        block.map(Some).map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }

    /// The content of an extension header.
    fn small(&mut self, size: u64) -> io::Result<Vec<u8>> {
        if size > MAX_EXTENSION {
            return Err(invalid("an extension header is too large"));
        }
        self.set_content(size);
        let mut bytes = Vec::new();
        self.copy_content(&mut bytes)?;
        Ok(bytes)
    }
}

/// What the headers before an entry say about it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Extensions {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
    mtime: Option<u64>,
    xattrs: Vec<(String, Vec<u8>)>,
}

impl Extensions {
    /// Reads PAX records: `<length of the record> <key>=<value>\n`.
    fn read_pax(&mut self, mut records: &[u8]) -> io::Result<()> {
        let malformed = || invalid("a malformed PAX header");
        // One header per entry; more of them could add up to any size.
        self.xattrs.clear();
        while !records.is_empty() {
            let space = records.iter().position(|&b| b == b' ').ok_or_else(malformed)?;
            let length = usize::try_from(number(&records[..space])?).map_err(|_| malformed())?;
            let record = records.get(space + 1..length).ok_or_else(malformed)?;
            records = &records[length..];
            let record = record.strip_suffix(b"\n").ok_or_else(malformed)?;
            let equals = record.iter().position(|&b| b == b'=').ok_or_else(malformed)?;
            let (key, value) = (&record[..equals], &record[equals + 1..]);
            if key.starts_with(b"GNU.sparse.") {
                return Err(sparse());
            }
            if let Some(name) = key.strip_prefix(b"SCHILY.xattr.") {
                let name = String::from_utf8(name.to_vec()).map_err(|_| malformed())?;
                self.xattrs.push((name, value.to_vec()));
                continue;
            }
            // An empty value means that the ordinary header counts.
            if value.is_empty() {
                continue;
            }
            match key {
                b"path" => self.path = Some(value.to_vec()),
                b"linkpath" => self.link = Some(value.to_vec()),
                b"size" => self.size = Some(number(value)?),
                b"uid" => self.uid = Some(number(value)?),
                b"gid" => self.gid = Some(number(value)?),
                // With fractions, and a minus before 1970: that becomes 1970.
                b"mtime" => {
                    let seconds = value.split(|&b| b == b'.').next().unwrap_or_default();
                    self.mtime = Some(number(seconds).unwrap_or(0));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn number(digits: &[u8]) -> io::Result<u64> {
    std::str::from_utf8(digits)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("an invalid number in a PAX header"))
}

fn until_nul(mut bytes: Vec<u8>) -> Vec<u8> {
    if let Some(end) = bytes.iter().position(|&b| b == 0) {
        bytes.truncate(end);
    }
    bytes
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

fn sparse() -> io::Error {
    invalid("sparse files are not supported: make the archive without them (GNU tar: without --sparse)")
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// One entry as it is in an archive: header, content and padding.
    pub fn raw(kind: EntryType, name: &str, size: u64, content: &[u8]) -> Vec<u8> {
        let mut header = Header::new_ustar();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(kind);
        header.set_mode(0o644);
        header.set_uid(1);
        header.set_gid(2);
        header.set_mtime(3);
        header.set_size(size);
        header.set_cksum();
        let mut out = [&header.as_bytes()[..], content].concat();
        out.resize(out.len().next_multiple_of(BLOCK as usize), 0);
        out
    }

    pub fn pax(records: &[(&str, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (key, value) in records {
            let rest = key.len() + value.len() + 3;
            // The length counts its own digits.
            let length = (1..)
                .map(|digits| rest + digits)
                .find(|l| l.to_string().len() + rest == *l);
            body.extend_from_slice(format!("{} {key}=", length.expect("a length")).as_bytes());
            body.extend_from_slice(value);
            body.push(b'\n');
        }
        raw(EntryType::XHeader, "pax", body.len() as u64, &body)
    }

    fn read(archive: &[u8]) -> io::Result<Vec<(Entry, Vec<u8>)>> {
        let mut archive = Archive::new(archive);
        let mut out = Vec::new();
        while let Some(entry) = archive.next_entry()? {
            let mut content = Vec::new();
            // Every other one is skipped.
            if entry.number % 2 == 0 {
                archive.copy_content(&mut content)?;
            }
            out.push((entry, content));
        }
        Ok(out)
    }

    #[test]
    fn extensions() {
        let value = b"\x01\0\0\x02\x0a\n12 a=b\n";
        let long = "d/".repeat(100) + "f";
        let archive = [
            pax(&[
                ("path", long.as_bytes()),
                ("size", b"3"),
                ("uid", b"3000000"),
                ("gid", b""),
                ("mtime", b"1700000000.25"),
                ("SCHILY.xattr.security.capability", value),
            ]),
            raw(EntryType::Regular, "short", 0, b"abc"),
            raw(EntryType::XGlobalHeader, "global", 600, &[7; 600]),
            raw(EntryType::Regular, "skipped", 513, &[1; 513]),
            raw(EntryType::GNULongName, "long", 5, b"name\0"),
            raw(EntryType::GNULongLink, "long", 7, b"target\0"),
            // The size of a link means nothing.
            raw(EntryType::Symlink, "short", 10_000, b""),
            vec![0; 1024],
            b"whatever comes after the end".to_vec(),
        ]
        .concat();
        let entries = read(&archive).expect("valid");
        let [(first, content), (second, _), (third, _)] = &entries[..] else {
            panic!("{} entries", entries.len())
        };
        assert_eq!(first.path, long.as_bytes());
        assert_eq!(content, b"abc");
        assert_eq!((first.size, first.uid, first.gid), (3, 3_000_000, 2));
        assert_eq!(first.mtime, 1_700_000_000);
        assert_eq!(first.xattrs, [("security.capability".to_owned(), value.to_vec())]);
        assert_eq!((&second.path[..], second.size), (&b"skipped"[..], 513));
        assert!(second.xattrs.is_empty(), "extensions count for one entry");
        assert_eq!((&third.path[..], third.size), (&b"name"[..], 0));
        assert_eq!(third.link.as_deref(), Some(&b"target"[..]));
    }

    #[test]
    fn ends() {
        let file = raw(EntryType::Regular, "f", 1, b"x");
        for (name, end) in [
            ("no end", vec![]),
            ("one empty block", vec![0; 512]),
            ("two", vec![0; 1024]),
        ] {
            let entries = read(&[file.clone(), end].concat()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(entries.len(), 1, "{name}");
        }
        assert!(read(b"").expect("empty").is_empty());
    }

    #[test]
    fn refused() {
        let file = raw(EntryType::Regular, "f", 1, b"x");
        let mut damaged = file.clone();
        damaged[0] = b'g';
        let huge = MAX_EXTENSION + 1;
        let cases: &[(&str, Vec<u8>)] = &[
            ("checksum", damaged),
            ("cut off in the header", file[..100].to_vec()),
            ("cut off in the content", raw(EntryType::Regular, "f", 5000, b"x")),
            ("largest size", raw(EntryType::Regular, "f", u64::MAX, b"x")),
            (
                "hole between entries",
                [file.clone(), vec![0; 512], file.clone()].concat(),
            ),
            ("extension without an entry", pax(&[("path", b"x")])),
            ("huge PAX header", raw(EntryType::XHeader, "x", huge, b"")),
            ("huge long name", raw(EntryType::GNULongName, "x", huge, b"")),
            ("huge long link", raw(EntryType::GNULongLink, "x", huge, b"")),
            ("GNU sparse file", raw(EntryType::GNUSparse, "x", 0, b"")),
            (
                "PAX sparse file",
                [pax(&[("GNU.sparse.major", b"1")]), file.clone()].concat(),
            ),
        ];
        for (name, archive) in cases {
            assert!(read(archive).is_err(), "{name} must be refused");
        }
        for records in [
            &b"5"[..],
            b"5 a=b",
            b"6 a=b",
            b"0 a=b\n",
            b"1 a=b\n",
            b"99 a=b\n",
            b"+6 a=b\n",
            b"5 ab\n",
            b"99999999999999999999 a=b\n",
            b"10 size=x\n",
        ] {
            let header = raw(EntryType::XHeader, "x", records.len() as u64, records);
            let result = read(&[header, file.clone()].concat());
            assert!(result.is_err(), "{:?} must be refused", records.escape_ascii());
        }
    }
}
