//! The host's side: [`Guest`] runs operations in one VM.
//!
//! The calls block. Every wait for the guest has a deadline, except on the streams of a [`Process`] and a tunnel.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::frame::{self, Kind, MAX_DATA};
use crate::{Error, Exec, Exit, INPUT_WINDOW, PORT, Reply, Request, VERSION, WinSize, tunnel};

/// How long the guest may take to answer a request.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long it may take to start a program with [`Guest::run`]. A guest that is out of memory needs a while, but one that
/// says nothing at all must not take all the time the program would have.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one attempt of [`Guest::wait_ready`] may take, and the pause before the next one.
const READY_ATTEMPT: Duration = Duration::from_secs(1);
const READY_PAUSE: Duration = Duration::from_millis(5);
/// How much of what a program says to standard error [`Guest::run_into`] keeps.
const MAX_SAID: u64 = 64 << 10;

/// Opens connections into one VM.
///
/// `dial` returns a stream to the vsock port of the guest, or fails soon if nobody listens there yet:
/// [`Guest::wait_ready`] tries again.
pub trait Dial {
    fn dial(&self, port: u32) -> io::Result<UnixStream>;
}

impl<F: Fn(u32) -> io::Result<UnixStream>> Dial for F {
    fn dial(&self, port: u32) -> io::Result<UnixStream> {
        self(port)
    }
}

/// How much a guest may send and how long it may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub time: Duration,
}

/// When the guest's parts were ready, as it says itself: in microseconds since its kernel started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootTimes {
    pub started_us: u64,
    pub ready_us: u64,
}

/// What a program run with [`Guest::run`] left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed {
    pub exit: Exit,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// One VM, seen from the host.
#[derive(Debug)]
pub struct Guest<D> {
    dialer: D,
}

impl<D: Dial> Guest<D> {
    pub fn new(dialer: D) -> Self {
        Self { dialer }
    }

    /// Waits until `moat-init` answers. Call it once after the VM was started.
    pub fn wait_ready(&self, timeout: Duration) -> Result<BootTimes, Error> {
        let until = Instant::now() + timeout;
        loop {
            let attempt = until.min(Instant::now() + READY_ATTEMPT);
            match self.request(&Request::Hello, attempt) {
                Ok((
                    _,
                    Reply::Hello {
                        version: VERSION,
                        started_us,
                        ready_us,
                    },
                )) => {
                    return Ok(BootTimes { started_us, ready_us });
                }
                Ok((_, Reply::Hello { version, .. })) => return Err(Error::Version(version)),
                Ok(_) => return Err(Error::Unexpected(Kind::Reply)),
                Err(err @ (Error::Io(_) | Error::Closed | Error::TimedOut)) => {
                    if Instant::now() + READY_PAUSE >= until {
                        return Err(err);
                    }
                    thread::sleep(READY_PAUSE);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Starts a program. It is killed when its [`Output`] is dropped.
    pub fn exec(&self, exec: &Exec) -> Result<Process, Error> {
        self.start(exec, Instant::now() + REPLY_TIMEOUT)
    }

    /// Runs a program without input and collects its output.
    pub fn run(&self, exec: &Exec, limits: Limits) -> Result<Completed, Error> {
        let mut stdout = Vec::new();
        let (exit, stderr) = self.collect(exec, limits, limits.bytes, &mut stdout)?;
        Ok(Completed { exit, stdout, stderr })
    }

    /// Runs a program without input and writes its output to `to` as it comes. Returns how it ended, and the start of
    /// what it said to standard error. If it fails, `to` may have got a part.
    pub fn run_into(&self, exec: &Exec, mut to: impl Write, limits: Limits) -> Result<(Exit, Vec<u8>), Error> {
        self.collect(exec, limits, MAX_SAID, &mut to)
    }

    /// Both streams count towards the limit, also what is not kept of standard error.
    fn collect(&self, exec: &Exec, limits: Limits, said: u64, to: &mut dyn Write) -> Result<(Exit, Vec<u8>), Error> {
        let start = Instant::now();
        let until = start + limits.time;
        let Process { mut output, stdin, .. } = self.start(exec, until.min(start + START_TIMEOUT))?;
        output.until = Some(until);
        stdin.close_by(Some(until))?;
        let (mut stderr, mut size) = (Vec::new(), 0);
        loop {
            let (bytes, is_output) = match output.next()? {
                Event::Stdout(bytes) => (bytes, true),
                Event::Stderr(bytes) => (bytes, false),
                Event::Exit(exit) => return Ok((exit, stderr)),
            };
            size += bytes.len() as u64;
            if size > limits.bytes {
                return Err(Error::LimitExceeded(limits.bytes));
            }
            if is_output {
                to.write_all(&bytes)?;
            } else {
                let room = said.saturating_sub(stderr.len() as u64);
                stderr.extend(bytes.into_iter().take(usize::try_from(room).unwrap_or(usize::MAX)));
            }
        }
    }

    /// Sends a signal, by its Linux number, to the main process of a running program.
    pub fn signal(&self, process: u64, signal: u8) -> Result<(), Error> {
        self.simple(&Request::Signal { process, signal })
    }

    /// Changes the size of the terminal of a running program.
    pub fn resize(&self, process: u64, size: WinSize) -> Result<(), Error> {
        self.simple(&Request::Resize { process, size })
    }

    /// Writes a file with what `content` yields. See [`Request::PutFile`].
    pub fn put_file(
        &self,
        path: &str,
        mode: u32,
        user: &str,
        mut content: impl Read,
        timeout: Duration,
    ) -> Result<(), Error> {
        let until = Instant::now() + timeout;
        let request = Request::PutFile {
            path: path.to_owned(),
            mode,
            user: user.to_owned(),
        };
        let stream = self.expect_ok(&request, until)?;
        let mut timed = Timed { stream: &stream, until };
        let mut buf = vec![0; MAX_DATA];
        loop {
            match content.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => frame::write(&mut timed, Kind::Data, &buf[..n])?,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err.into()),
            }
        }
        frame::write(&mut timed, Kind::Eof, &[])?;
        ok(frame::receive(&mut timed)?)
    }

    /// Reads a file into `to` and returns its size. If it fails, `to` may have got a part of the file.
    pub fn get_file(&self, path: &str, mut to: impl Write, limits: Limits) -> Result<u64, Error> {
        let until = Instant::now() + limits.time;
        let stream = self.expect_ok(&Request::GetFile { path: path.to_owned() }, until)?;
        let mut timed = Timed { stream: &stream, until };
        let mut size = 0;
        loop {
            let frame = frame::read(&mut timed)?.ok_or(Error::Closed)?;
            match frame.kind {
                Kind::Data => {
                    size += frame.payload.len() as u64;
                    if size > limits.bytes {
                        return Err(Error::LimitExceeded(limits.bytes));
                    }
                    to.write_all(&frame.payload)?;
                }
                Kind::Eof => return Ok(size),
                Kind::Reply => return Err(refusal(frame::decode(&frame)?)),
                kind => return Err(Error::Unexpected(kind)),
            }
        }
    }

    /// Connects `tcp` to a TCP port on the guest's loopback interface and copies until both directions are done.
    pub fn forward(&self, port: u16, tcp: &TcpStream) -> Result<(), Error> {
        let stream = self.expect_ok(&Request::Connect { port }, Instant::now() + REPLY_TIMEOUT)?;
        no_deadline(&stream)?;
        tunnel::splice(&stream, tcp)
    }

    /// Tells the guest what time it is: `now` is since 1970.
    pub fn set_clock(&self, now: Duration, timeout: Duration) -> Result<(), Error> {
        let unix_ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        self.expect_ok(&Request::SetClock { unix_ms }, Instant::now() + timeout)
            .map(drop)
    }

    /// Asks the guest to end. It does so shortly after `grace`; the caller waits for the VM and kills it if not.
    pub fn shutdown(&self, grace: Duration) -> Result<(), Error> {
        let grace_ms = u32::try_from(grace.as_millis()).unwrap_or(u32::MAX);
        self.simple(&Request::Shutdown { grace_ms })
    }

    fn start(&self, exec: &Exec, until: Instant) -> Result<Process, Error> {
        match self.request(&Request::Exec(exec.clone()), until)? {
            (stream, Reply::Started { process }) => {
                no_deadline(&stream)?;
                let credit = Arc::new(Credit::default());
                Ok(Process {
                    id: process,
                    output: Output {
                        stream: stream.try_clone()?,
                        until: None,
                        credit: Arc::clone(&credit),
                    },
                    stdin: Stdin { stream, credit },
                })
            }
            (_, reply) => Err(refusal(reply)),
        }
    }

    fn simple(&self, request: &Request) -> Result<(), Error> {
        self.expect_ok(request, Instant::now() + REPLY_TIMEOUT).map(drop)
    }

    fn expect_ok(&self, request: &Request, until: Instant) -> Result<UnixStream, Error> {
        let (stream, reply) = self.request(request, until)?;
        ok(reply)?;
        Ok(stream)
    }

    /// Opens a connection, sends the request and reads the first reply.
    fn request(&self, request: &Request, until: Instant) -> Result<(UnixStream, Reply), Error> {
        let stream = self.dialer.dial(PORT)?;
        let mut timed = Timed { stream: &stream, until };
        frame::send(&mut timed, request)?;
        let reply = frame::receive(&mut timed)?;
        Ok((stream, reply))
    }
}

fn ok(reply: Reply) -> Result<(), Error> {
    match reply {
        Reply::Ok => Ok(()),
        reply => Err(refusal(reply)),
    }
}

/// The error for a reply that is not the one that was expected.
fn refusal(reply: Reply) -> Error {
    match reply {
        Reply::Error { message } => Error::guest(&message),
        _ => Error::Unexpected(Kind::Reply),
    }
}

/// A program that runs in the guest.
///
/// The parts are separate so that input and output can be handled by different threads.
#[derive(Debug)]
pub struct Process {
    /// Names the program in [`Guest::signal`] and [`Guest::resize`].
    pub id: u64,
    pub output: Output,
    pub stdin: Stdin,
}

/// Something a program did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Output, or everything the terminal shows. The bytes come from the guest unchanged.
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// The program ended, as the guest says. Nothing comes after it.
    Exit(Exit),
}

/// What a program writes and how it ends. Dropping it closes the connection, which kills the program.
#[derive(Debug)]
pub struct Output {
    stream: UnixStream,
    until: Option<Instant>,
    credit: Arc<Credit>,
}

/// Closes the connection of a program from any thread. See [`Output::closer`].
#[derive(Debug)]
pub struct Closer(UnixStream);

impl Closer {
    pub fn close(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

impl Output {
    /// For a guest that does not say that the program has ended, whatever it is asked: closing the connection ends the
    /// wait in [`Output::next`] and a blocked write to [`Stdin`], both with an error.
    pub fn closer(&self) -> Result<Closer, Error> {
        Ok(Closer(self.stream.try_clone()?))
    }

    /// Waits for the next event. After [`Event::Exit`] or an error there is no other.
    ///
    /// It has to be called for [`Stdin`] to go on, because it also receives how much input the program has taken.
    #[allow(
        clippy::should_implement_trait,
        reason = "an iterator would hide that it ends with Exit or an error"
    )]
    pub fn next(&mut self) -> Result<Event, Error> {
        let event = self.receive();
        if !matches!(event, Ok(Event::Stdout(_) | Event::Stderr(_))) {
            self.credit.close();
        }
        event
    }

    fn receive(&self) -> Result<Event, Error> {
        loop {
            let frame = match self.until {
                Some(until) => frame::read(Timed {
                    stream: &self.stream,
                    until,
                }),
                None => frame::read(&self.stream),
            }?
            .ok_or(Error::Closed)?;
            match frame.kind {
                Kind::Data => return Ok(Event::Stdout(frame.payload)),
                Kind::Stderr => return Ok(Event::Stderr(frame.payload)),
                Kind::Exit => return Ok(Event::Exit(frame::decode(&frame)?)),
                Kind::Credit => self.credit.add(frame::decode_credit(&frame)?),
                kind => return Err(Error::Unexpected(kind)),
            }
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.credit.close();
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// How much input may be sent. [`Output`] receives it, [`Stdin`] spends it.
#[derive(Debug)]
struct Credit {
    /// `None` when the program can take no more, because it or the connection has ended.
    bytes: Mutex<Option<u32>>,
    changed: Condvar,
}

impl Default for Credit {
    fn default() -> Self {
        Self {
            bytes: Mutex::new(Some(INPUT_WINDOW)),
            changed: Condvar::new(),
        }
    }
}

impl Credit {
    fn add(&self, more: u32) {
        let mut bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        // The guest cannot have taken more than was sent. If it says so, it does not get more either.
        *bytes = bytes.map(|bytes| bytes.saturating_add(more).min(INPUT_WINDOW));
        self.changed.notify_all();
    }

    fn close(&self) {
        *self.bytes.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.changed.notify_all();
    }

    /// Takes up to `most` bytes, and waits while there are none.
    fn take(&self, most: usize) -> io::Result<usize> {
        let bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        let mut bytes = self
            .changed
            .wait_while(bytes, |bytes| *bytes == Some(0))
            .unwrap_or_else(PoisonError::into_inner);
        let left = bytes.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let taken = u32::try_from(most).unwrap_or(u32::MAX).min(*left);
        *left -= taken;
        Ok(taken as usize)
    }
}

/// The standard input of a program, or the keys pressed at its terminal.
///
/// A write blocks while the program does not read. That it has read comes in with [`Output::next`], so another thread
/// has to call that meanwhile. Dropping it leaves the input open.
#[derive(Debug)]
pub struct Stdin {
    stream: UnixStream,
    credit: Arc<Credit>,
}

impl Stdin {
    /// Ends the input. A program at a terminal does not notice.
    pub fn close(self) -> Result<(), Error> {
        self.close_by(None)
    }

    /// The guest may have stopped reading, so even this small frame can block.
    fn close_by(&self, until: Option<Instant>) -> Result<(), Error> {
        let stream = &self.stream;
        let result = match until {
            Some(until) => frame::write(Timed { stream, until }, Kind::Eof, &[]),
            None => frame::write(stream, Kind::Eof, &[]),
        };
        match result {
            // The program has ended already, which its output says better.
            Err(Error::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            result => result,
        }
    }
}

impl Write for Stdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.credit.take(buf.len().min(MAX_DATA))?;
        match frame::write(&self.stream, Kind::Data, &buf[..n]) {
            Ok(()) => Ok(n),
            Err(Error::Io(err)) => Err(err),
            Err(err) => Err(io::Error::other(err)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A stream on which everything has to be done by `until`, however slowly the bytes come.
struct Timed<'a> {
    stream: &'a UnixStream,
    until: Instant,
}

impl Timed<'_> {
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Some(left))
    }
}

/// A read or write that ran into its timeout fails with `WouldBlock`.
fn timed_out(err: io::Error) -> io::Error {
    match err.kind() {
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => err,
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        unless_closed(self.stream.set_read_timeout(self.left()?))?;
        self.stream.read(buf).map_err(timed_out)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        unless_closed(self.stream.set_write_timeout(self.left()?))?;
        self.stream.write(buf).map_err(timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn no_deadline(stream: &UnixStream) -> io::Result<()> {
    unless_closed(stream.set_read_timeout(None))?;
    unless_closed(stream.set_write_timeout(None))
}

/// Passes on how setting a timeout went, except that the other side has closed the connection.
///
/// macOS refuses with `EINVAL` then. What the guest sent before is still there to be read, and nothing blocks any more.
fn unless_closed(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Limits = Limits {
        bytes: 1000,
        time: Duration::from_millis(300),
    };

    /// A guest that reads the request and then does what `answer` says, whatever was asked.
    fn hostile(answer: impl Fn(&mut UnixStream) + Clone + Send + 'static) -> Guest<impl Dial> {
        Guest::new(move |port| {
            assert_eq!(port, PORT);
            let (ours, mut theirs) = UnixStream::pair()?;
            let answer = answer.clone();
            thread::spawn(move || {
                let _ = frame::read(&theirs);
                answer(&mut theirs);
            });
            Ok(ours)
        })
    }

    fn says(replies: Vec<Raw>) -> Guest<impl Dial> {
        hostile(move |stream| {
            for (kind, payload) in &replies {
                let _ = frame::write(&mut *stream, *kind, payload);
            }
        })
    }

    type Raw = (Kind, &'static [u8]);
    const OK: Raw = (Kind::Reply, br#"{"reply":"ok"}"#);
    const STARTED: Raw = (Kind::Reply, br#"{"reply":"started","process":1}"#);

    #[test]
    fn refusals_and_nonsense_are_errors() {
        #[rustfmt::skip]
        let cases: [(Vec<Raw>, &str); 6] = [
            (vec![], "the guest closed the connection"),
            (vec![(Kind::Reply, br#"{"reply":"error","message":"no\u001b[2J"}"#)], "guest: no\\u{1b}[2J"),
            (vec![(Kind::Reply, b"{")], "malformed Reply frame"),
            (vec![(Kind::Reply, br#"{"reply":"launch"}"#)], "malformed Reply frame"),
            (vec![(Kind::Data, b"x")], "unexpected Data frame"),
            (vec![STARTED], "unexpected Reply frame"),
        ];
        for (replies, want) in cases {
            let err = says(replies.clone()).signal(1, 15).expect_err(want);
            assert_eq!(err.to_string(), want, "{replies:?}");
        }
    }

    #[test]
    fn another_version_is_refused_at_once() {
        let guest = says(vec![(
            Kind::Reply,
            br#"{"reply":"hello","version":3,"started_us":0,"ready_us":0}"#,
        )]);
        let err = guest.wait_ready(Duration::from_secs(60)).expect_err("version 3");
        assert!(matches!(err, Error::Version(3)), "{err}");
    }

    #[test]
    fn wait_ready_gives_up() {
        let nobody = Guest::new(|_| Err(io::ErrorKind::ConnectionRefused.into()));
        let start = Instant::now();
        nobody.wait_ready(Duration::from_millis(100)).expect_err("nobody there");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_silent_or_slow_guest_does_not_hold_up_the_host() {
        let silent = hostile(|_| thread::sleep(Duration::from_secs(20)));
        let slow = hostile(|stream| {
            let _ = frame::write(&mut *stream, OK.0, OK.1);
            let _ = stream.write_all(&[Kind::Data as u8, 0, 0, 0xff, 0xff]);
            while stream.write_all(b"x").is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        for (name, result) in [
            ("silent", silent.get_file("/f", io::sink(), SHORT)),
            ("slow", slow.get_file("/f", io::sink(), SHORT)),
        ] {
            assert!(matches!(result, Err(Error::TimedOut)), "{name}: {result:?}");
        }
    }

    #[test]
    fn a_guest_that_does_not_read_does_not_hold_up_the_host() {
        let guest = hostile(|stream| {
            let _ = frame::write(&mut *stream, OK.0, OK.1);
            thread::sleep(Duration::from_secs(20));
        });
        let result = guest.put_file("/f", 0o644, "", io::repeat(0), SHORT.time);
        assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");
    }

    #[test]
    fn a_guest_that_stops_reading_does_not_hold_up_a_run() {
        let guest = Guest::new(|_| {
            let (ours, theirs) = UnixStream::pair()?;
            let mut to_guest = ours.try_clone()?;
            thread::spawn(move || {
                let _ = frame::read(&theirs);
                let mut started = Vec::new();
                frame::write(&mut started, STARTED.0, STARTED.1).expect("encode");
                let (last, first) = started.split_last().expect("not empty");
                let _ = (&theirs).write_all(first);
                // While the host waits for the last byte, fill the connection, so that not even an Eof fits.
                thread::sleep(Duration::from_millis(100));
                let _ = to_guest.set_nonblocking(true);
                for size in [4096, 1] {
                    while to_guest.write(&vec![0; size]).is_ok() {}
                }
                let _ = to_guest.set_nonblocking(false);
                let _ = (&theirs).write_all(&[*last]);
                thread::sleep(Duration::from_secs(20));
            });
            Ok(ours)
        });
        let start = Instant::now();
        let result = guest.run(&Exec::default(), SHORT);
        assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn closing_a_connection_ends_every_wait_on_it() {
        // The guest allows more and more input, but does not read it.
        let guest = hostile(|stream| {
            let _ = frame::write(&mut *stream, STARTED.0, STARTED.1);
            while frame::send_credit(&mut *stream, INPUT_WINDOW).is_ok() {
                thread::sleep(Duration::from_millis(1));
            }
        });
        let Process {
            mut output, mut stdin, ..
        } = guest.exec(&Exec::default()).expect("start");
        let closer = output.closer().expect("closer");
        let writer = thread::spawn(move || while stdin.write_all(&[0; 4096]).is_ok() {});
        let reader = thread::spawn(move || output.next().is_err());
        thread::sleep(Duration::from_millis(200));
        assert!(!writer.is_finished() && !reader.is_finished());
        closer.close();
        writer.join().expect("writer");
        assert!(reader.join().expect("reader"));
    }

    /// On macOS a timeout can no longer be set then.
    #[test]
    fn what_came_before_the_connection_closed_is_read() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        (&theirs).write_all(b"last words").expect("write");
        drop(theirs);
        no_deadline(&ours).expect("no deadline");
        let mut timed = Timed {
            stream: &ours,
            until: Instant::now() + Duration::from_secs(5),
        };
        let mut got = String::new();
        timed.read_to_string(&mut got).expect("read");
        assert_eq!(got, "last words");
        let err = timed.write(b"x").expect_err("closed");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn endless_output_is_cut_off() {
        let flood = |first: Raw| {
            hostile(move |stream| {
                let _ = frame::write(&mut *stream, first.0, first.1);
                while frame::write(&mut *stream, Kind::Data, &[0; 100]).is_ok() {}
            })
        };
        let result = flood(OK).get_file("/f", io::sink(), SHORT);
        assert!(matches!(result, Err(Error::LimitExceeded(1000))), "{result:?}");
        let result = flood(STARTED).run(&Exec::default(), SHORT);
        assert!(matches!(result, Err(Error::LimitExceeded(1000))), "{result:?}");
        let mut to = Vec::new();
        let result = flood(STARTED).run_into(&Exec::default(), &mut to, SHORT);
        assert!(matches!(result, Err(Error::LimitExceeded(1000))), "{result:?}");
        assert_eq!(to.len(), 1000);
    }

    /// What is dropped counts as well, or a guest could send for ever that way.
    #[test]
    fn little_is_kept_of_what_a_program_says() {
        let guest = hostile(|stream| {
            let _ = frame::write(&mut *stream, STARTED.0, STARTED.1);
            let _ = frame::write(&mut *stream, Kind::Data, b"out");
            for _ in 0..3 {
                let _ = frame::write(&mut *stream, Kind::Stderr, &[b'x'; 40 << 10]);
            }
            let _ = frame::write(&mut *stream, Kind::Exit, br#"{"code":2,"signal":null}"#);
        });
        let limits = |bytes| Limits { bytes, ..SHORT };
        let mut to = Vec::new();
        let (exit, said) = guest.run_into(&Exec::default(), &mut to, limits(1 << 20)).expect("run");
        assert_eq!((exit.code, to.as_slice(), said.len()), (2, &b"out"[..], 64 << 10));
        let result = guest.run_into(&Exec::default(), io::sink(), limits(100 << 10));
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
    }

    #[test]
    fn a_file_that_fails_halfway_is_an_error() {
        let guest = says(vec![
            OK,
            (Kind::Data, b"part"),
            (Kind::Reply, br#"{"reply":"error","message":"read error"}"#),
        ]);
        let err = guest.get_file("/f", io::sink(), SHORT).expect_err("read error");
        assert_eq!(err.to_string(), "guest: read error");
        let guest = says(vec![OK, (Kind::Data, b"part")]);
        let err = guest.get_file("/f", io::sink(), SHORT).expect_err("no Eof");
        assert!(matches!(err, Error::Closed), "{err}");
    }

    #[test]
    fn input_waits_for_credit() {
        const WINDOW: usize = INPUT_WINDOW as usize;
        // The guest allows 5 bytes more, then claims to have taken far more than it got, and ends after 200 ms.
        let guest = hostile(|stream| {
            let _ = frame::write(&mut *stream, STARTED.0, STARTED.1);
            let mut from = stream.try_clone().expect("clone");
            thread::spawn(move || io::copy(&mut from, &mut io::sink()));
            for bytes in [5, u32::MAX, u32::MAX] {
                thread::sleep(Duration::from_millis(100));
                let _ = frame::send_credit(&mut *stream, bytes);
                let _ = frame::write(&mut *stream, Kind::Data, b"x");
            }
            thread::sleep(Duration::from_millis(200));
            let _ = stream.shutdown(Shutdown::Both);
        });
        let Process {
            mut output, mut stdin, ..
        } = guest.exec(&Exec::default()).expect("exec");
        let reader = thread::spawn(move || while output.next().is_ok() {});
        let mut sent = Vec::new();
        let err = loop {
            match stdin.write(&[0; 2 * WINDOW]) {
                Ok(n) => sent.push(n),
                Err(err) => break err,
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(sent[..5], [MAX_DATA, MAX_DATA, MAX_DATA, MAX_DATA, 5]);
        assert!(sent.iter().sum::<usize>() <= 3 * WINDOW + 5, "{sent:?}");
        reader.join().expect("reader");

        for payload in [&[0, 0, 0, 0][..], &[1], &[]] {
            let result = says(vec![STARTED, (Kind::Credit, payload)]).run(&Exec::default(), SHORT);
            assert!(matches!(result, Err(Error::Malformed(Kind::Credit))), "{result:?}");
        }
    }

    #[test]
    fn exit_needs_a_valid_code() {
        for (payload, ok) in [
            (&br#"{"code":0,"signal":null}"#[..], true),
            (br#"{"code":256,"signal":null}"#, false),
            (br#"{"code":-1,"signal":null}"#, false),
            (b"", false),
        ] {
            let result = says(vec![STARTED, (Kind::Exit, payload)]).run(&Exec::default(), SHORT);
            assert_eq!(result.is_ok(), ok, "{result:?}");
        }
    }
}
