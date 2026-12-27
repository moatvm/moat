//! Requests as a test wants them, also such as no browser sends.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::Value;

pub struct Answer {
    pub status: u16,
    /// The names in lower case.
    pub headers: Vec<(String, String)>,
    body: BufReader<TcpStream>,
    is_chunked: bool,
    rest: Vec<u8>,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        let header = self.headers.iter().find(|(other, _)| other == name)?;
        Some(&header.1)
    }

    /// The next piece of the body. Empty at its end.
    fn piece(&mut self) -> Vec<u8> {
        let mut size = String::new();
        if !self.is_chunked {
            let mut all = Vec::new();
            let _ = self.body.read_to_end(&mut all);
            return all;
        }
        if self.body.read_line(&mut size).is_err() {
            return Vec::new();
        }
        let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        let mut piece = vec![0; size + 2];
        if self.body.read_exact(&mut piece).is_err() {
            return Vec::new();
        }
        piece.truncate(size);
        piece
    }

    pub fn text(mut self) -> String {
        let mut all = std::mem::take(&mut self.rest);
        loop {
            let piece = self.piece();
            if piece.is_empty() {
                return String::from_utf8(all).expect("text");
            }
            all.extend(piece);
        }
    }

    pub fn json(self) -> Value {
        let text = self.text();
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    /// The next line that says something, of an answer that goes on. `None` at its end.
    pub fn line(&mut self) -> Option<Value> {
        loop {
            if let Some(end) = self.rest.iter().position(|&b| b == b'\n') {
                let line: Vec<_> = self.rest.drain(..=end).collect();
                if line.len() > 1 {
                    return Some(serde_json::from_slice(&line).expect("JSON"));
                }
                continue;
            }
            let piece = self.piece();
            if piece.is_empty() {
                return None;
            }
            self.rest.extend(piece);
        }
    }

    /// Lines until one is as wanted.
    pub fn until(&mut self, what: &str, is: impl Fn(&Value) -> bool) -> Value {
        loop {
            let line = self.line().unwrap_or_else(|| panic!("no {what} until the end"));
            if is(&line) {
                return line;
            }
        }
    }
}

/// Sends exactly this and reads the start of the answer. `None` if there is none.
pub fn send(to: SocketAddr, request: &[u8]) -> Option<Answer> {
    let mut stream = TcpStream::connect(to).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(40))).expect("timeout");
    let _ = stream.write_all(request);
    let mut body = BufReader::new(stream);
    let mut line = String::new();
    body.read_line(&mut line).ok()?;
    let status = line.split(' ').nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        body.read_line(&mut line).ok()?;
        let Some((name, value)) = line.trim_end().split_once(':') else {
            break;
        };
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    let is_chunked = headers.iter().any(|(name, _)| name == "transfer-encoding");
    Some(Answer {
        status,
        headers,
        body,
        is_chunked,
        rest: Vec::new(),
    })
}

/// A request with these headers besides those that every one has. One that is given replaces them.
pub fn request(to: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Answer {
    let host = to.to_string();
    let length = body.len().to_string();
    let usual = [
        ("Host", host.as_str()),
        ("Content-Type", "application/json"),
        ("Content-Length", &length),
        ("Connection", "close"),
    ];
    let mut text = format!("{method} {path} HTTP/1.1\r\n");
    let is_given = |name: &str| headers.iter().any(|(other, _)| other.eq_ignore_ascii_case(name));
    let kept = usual.iter().filter(|(name, _)| !is_given(name));
    for (name, value) in kept.chain(headers) {
        text += &format!("{name}: {value}\r\n");
    }
    text += "\r\n";
    text += body;
    send(to, text.as_bytes()).expect("an answer")
}
