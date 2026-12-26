//! The DNS wire format (RFC 1035), as much of it as a resolver needs that answers from memory: a header and one
//! question in, a header, the same question and at most one A record out.
//!
//! Queries come from the guest, so they are hostile. The parser reads a fixed header and one name without compression,
//! and does not look at anything after the question.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

const HEADER: usize = 12;
/// RFC 1035: a name on the wire, with its length bytes.
const MAX_NAME: usize = 255;

pub const TYPE_A: u16 = 1;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

/// The response codes used here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rcode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

/// A query with one question.
#[derive(Debug, PartialEq, Eq)]
pub struct Query<'a> {
    id: [u8; 2],
    recursion_desired: bool,
    /// The question as it came, to be repeated in the answer.
    question: &'a [u8],
    /// The name in text form without the trailing dot. Everything but printable ASCII is escaped, and so are dots and
    /// backslashes inside a label, so two different names never look the same.
    pub name: String,
    pub kind: u16,
    class: u16,
}

/// Why there is no [`Query`].
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid {
    /// For the log.
    pub reason: &'static str,
    /// What to send back. `None` if it is not a query at all: then nothing is.
    pub reply: Option<Vec<u8>>,
}

impl Invalid {
    fn ignore(reason: &'static str) -> Self {
        Self { reason, reply: None }
    }

    /// What to send back instead if the log cannot be written.
    pub fn servfail(self) -> Option<Vec<u8>> {
        let mut reply = self.reply?;
        reply[3] = flags(Rcode::ServFail);
        Some(reply)
    }
}

impl<'a> Query<'a> {
    pub fn parse(msg: &'a [u8]) -> Result<Self, Invalid> {
        let header: &[u8; HEADER] = msg.first_chunk().ok_or(Invalid::ignore("shorter than a header"))?;
        let [id0, id1, flags, _, questions0, questions1, ..] = *header;
        if flags & 0x80 != 0 {
            return Err(Invalid::ignore("a response")); // answering it could make a loop
        }
        let opcode = flags & 0x78;
        let recursion_desired = flags & 0x01 != 0;
        let fail = |rcode, reason| Invalid {
            reason,
            reply: Some(header_only([id0, id1], opcode, recursion_desired, rcode)),
        };
        if opcode != 0 {
            return Err(fail(Rcode::NotImp, "not a standard query"));
        }
        if [questions0, questions1] != [0, 1] {
            return Err(fail(Rcode::FormErr, "not exactly one question"));
        }
        let body = &msg[HEADER..];
        let (name, name_len) = parse_name(body).ok_or_else(|| fail(Rcode::FormErr, "an invalid name"))?;
        let &[kind0, kind1, class0, class1] = body[name_len..]
            .first_chunk()
            .ok_or_else(|| fail(Rcode::FormErr, "a question that is cut off"))?;
        Ok(Self {
            id: [id0, id1],
            recursion_desired,
            question: &body[..name_len + 4],
            name,
            kind: u16::from_be_bytes([kind0, kind1]),
            class: u16::from_be_bytes([class0, class1]),
        })
    }

    pub fn is_internet(&self) -> bool {
        self.class == CLASS_IN
    }

    /// Whether an A record answers the question.
    pub fn wants_ipv4(&self) -> bool {
        matches!(self.kind, TYPE_A | TYPE_ANY)
    }

    /// The type for the log.
    pub fn kind_name(&self) -> String {
        let name = match self.kind {
            TYPE_A => "A",
            2 => "NS",
            5 => "CNAME",
            6 => "SOA",
            12 => "PTR",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            65 => "HTTPS",
            TYPE_ANY => "ANY",
            other => return format!("TYPE{other}"),
        };
        name.to_owned()
    }

    /// An answer without records.
    pub fn reply(&self, rcode: Rcode) -> Vec<u8> {
        let mut msg = header_only(self.id, 0, self.recursion_desired, rcode);
        msg[5] = 1; // one question
        msg.extend_from_slice(self.question);
        msg
    }

    /// An answer with one A record.
    pub fn reply_address(&self, addr: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut msg = self.reply(Rcode::NoError);
        msg[7] = 1; // one answer
        msg.extend_from_slice(&[0xc0, HEADER as u8]); // the name: a pointer to the question
        msg.extend_from_slice(&TYPE_A.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        msg.extend_from_slice(&ttl.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&addr.octets());
        msg
    }
}

fn header_only(id: [u8; 2], opcode: u8, recursion_desired: bool, rcode: Rcode) -> Vec<u8> {
    let mut msg = Vec::with_capacity(512);
    msg.extend_from_slice(&id);
    // Response and authoritative: the policy is the only source there is.
    msg.push(0x80 | opcode | 0x04 | u8::from(recursion_desired));
    msg.push(flags(rcode));
    msg.extend_from_slice(&[0; 8]);
    msg
}

/// The second byte of flags. Recursion available: without it some stub resolvers do not take the answer.
fn flags(rcode: Rcode) -> u8 {
    0x80 | rcode as u8
}

/// Reads a name at the start of `msg` and returns its text form and its length on the wire. `None` if it is cut off,
/// too long or compressed (in a query there is nothing before the name it could point to).
fn parse_name(msg: &[u8]) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut at = 0;
    loop {
        let len = usize::from(*msg.get(at)?);
        at += 1;
        if len == 0 {
            return Some((text, at));
        }
        if len > 63 || at + len + 1 > MAX_NAME {
            return None;
        }
        if !text.is_empty() {
            text.push('.');
        }
        for &byte in msg.get(at..at + len)? {
            match byte {
                b'.' | b'\\' => {
                    text.push('\\');
                    text.push(char::from(byte));
                }
                0x21..=0x7e => text.push(char::from(byte)),
                _ => write!(text, "\\{byte:03}").ok()?,
            }
        }
        at += len;
    }
}

#[cfg(test)]
pub mod testing {
    /// Builds a query from labels, so that tests can also ask for names that are not host names.
    pub fn query(id: u16, labels: &[&[u8]], kind: u16, class: u16) -> Vec<u8> {
        let mut msg = id.to_be_bytes().to_vec();
        msg.extend_from_slice(&[0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in labels {
            msg.push(u8::try_from(label.len()).expect("label length"));
            msg.extend_from_slice(label);
        }
        msg.push(0);
        msg.extend_from_slice(&kind.to_be_bytes());
        msg.extend_from_slice(&class.to_be_bytes());
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::testing::query;
    use super::*;

    #[test]
    fn parses_a_query() {
        let mut msg = query(0x1234, &[b"GitHub", b"com"], 28, 1);
        let end = msg.len();
        msg.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]); // EDNS, which is not looked at
        let q = Query::parse(&msg).expect("valid query");
        assert_eq!(
            (q.name.as_str(), q.kind, q.kind_name().as_str()),
            ("GitHub.com", 28, "AAAA")
        );
        assert!(q.is_internet() && !q.wants_ipv4());
        let mut want = vec![0x12, 0x34, 0x85, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
        want.extend_from_slice(&msg[HEADER..end]);
        assert_eq!(q.reply(Rcode::NxDomain), want);
    }

    #[test]
    fn answers_with_an_address() {
        let msg = query(1, &[b"a", b"example"], TYPE_A, 1);
        let q = Query::parse(&msg).expect("valid query");
        let reply = q.reply_address(Ipv4Addr::new(198, 18, 0, 1), 60);
        assert_eq!(reply[..12], [0, 1, 0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(reply[12..msg.len()], msg[12..]);
        assert_eq!(
            reply[msg.len()..],
            [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 1]
        );
    }

    #[test]
    fn escapes_names() {
        for (labels, want) in [
            (&[][..], ""),
            (&[&b"a.b"[..], b"example"][..], "a\\.b.example"),
            (&[b"a\\", b"example"], "a\\\\.example"),
            (&[b"a\n\x1b\0 \xff", b"example"], "a\\010\\027\\000\\032\\255.example"),
        ] {
            let msg = query(1, labels, TYPE_A, 1);
            assert_eq!(Query::parse(&msg).expect("valid query").name, want);
        }
    }

    #[test]
    fn rejects_what_is_not_a_query() {
        let good = query(1, &[b"a", b"example"], TYPE_A, 1);
        let with = |at: usize, byte: u8| {
            let mut msg = good.clone();
            msg[at] = byte;
            msg
        };
        let rcode = |msg: &[u8]| match Query::parse(msg) {
            Err(Invalid { reply, .. }) => reply.map(|reply| {
                assert_eq!(reply.len(), HEADER);
                reply[3] & 0x0f
            }),
            Ok(query) => panic!("{query:?}"),
        };
        assert_eq!(rcode(&[]), None);
        assert_eq!(rcode(&good[..11]), None, "cut off header");
        assert_eq!(rcode(&with(2, 0x81)), None, "a response");
        assert_eq!(rcode(&with(2, 0x28)), Some(4), "an update");
        assert_eq!(rcode(&with(5, 0)), Some(1), "no question");
        assert_eq!(rcode(&with(5, 2)), Some(1), "two questions");
        assert_eq!(rcode(&with(4, 1)), Some(1), "257 questions");
        assert_eq!(rcode(&good[..good.len() - 1]), Some(1), "cut off question");
        assert_eq!(rcode(&good[..14]), Some(1), "cut off name");
        assert_eq!(rcode(&with(12, 0xc0)), Some(1), "compressed name");
        assert_eq!(rcode(&with(12, 0x40)), Some(1), "reserved label type");
        let long: Vec<&[u8]> = vec![b"abcdefg"; 32];
        assert_eq!(rcode(&query(1, &long, TYPE_A, 1)), Some(1), "257 bytes of name");
        assert!(
            Query::parse(&query(1, &long[1..], TYPE_A, 1)).is_ok(),
            "249 bytes of name"
        );
    }

    /// Any bytes give a query or an error, never a panic, and never an answer longer than a question and one record.
    #[test]
    fn survives_noise() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200_000 {
            let mut msg = query(1, &[b"registry", b"npmjs", b"org"], TYPE_A, 1);
            for _ in 0..random() % 6 {
                let at = random() as usize % msg.len();
                msg[at] = random() as u8;
            }
            msg.truncate(random() as usize % (msg.len() + 1));
            if let Ok(q) = Query::parse(&msg) {
                assert!(q.reply_address(Ipv4Addr::LOCALHOST, 60).len() <= msg.len() + 16);
            }
        }
    }
}
