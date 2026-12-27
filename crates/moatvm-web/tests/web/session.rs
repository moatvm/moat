//! A session process that does what a test tells it, and `moat-web` in front of it.

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use moatvm_proto::frame::{self, Kind};
use moatvm_web::{Web, serve};
use serde_json::{Value, json};

/// The name of the session.
pub const NAME: &str = "3f9a2c";

/// Waits until something is so.
pub fn wait_for(what: &str, mut is: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(30);
    while !is() {
        assert!(Instant::now() < until, "waiting until {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Moat's directory for a test, a session in it, and `moat-web`.
pub struct Setup {
    state: PathBuf,
    pub fake: Arc<Fake>,
    pub web: Arc<Web>,
    pub address: SocketAddr,
    pub signed_in: Arc<AtomicUsize>,
    runtime: Option<tokio::runtime::Runtime>,
}

#[derive(Default)]
pub struct Fake(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    /// The connection of the one that sees the session, and how many there were.
    view: Option<UnixStream>,
    views: usize,
    /// Shown somewhere else, as far as [`Fake`] says.
    elsewhere: bool,
    questions: usize,
    /// Takes its time before it says that somebody has the session.
    is_slow: bool,
    typed: Vec<u8>,
    controls: Vec<Value>,
    stops: usize,
}

impl Fake {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn serve(&self, stream: UnixStream) {
        let Ok(Some(first)) = frame::read(&stream) else { return };
        let open: Value = serde_json::from_slice(&first.payload).expect("JSON");
        match open["op"].as_str().expect("an operation") {
            "info" => send(&stream, &self.info()),
            "stop" => self.lock().stops += 1,
            "attach" => {
                let mut inner = self.lock();
                inner.controls.push(json!({"control": "attach", "size": open["size"]}));
                inner.views += 1;
                let before = inner.view.replace(stream.try_clone().expect("a stream"));
                if let Some(before) = before {
                    send(
                        &before,
                        &json!({"event": "detached", "why": "the session is shown somewhere else now"}),
                    );
                    let _ = before.shutdown(std::net::Shutdown::Both);
                }
                drop(inner);
                while self.lock().is_slow {
                    thread::sleep(Duration::from_millis(10));
                }
                send(&stream, &json!({"event": "started", "session": NAME}));
                while let Ok(Some(frame)) = frame::read(&stream) {
                    let mut inner = self.lock();
                    match frame.kind {
                        Kind::Data => inner.typed.extend(&frame.payload),
                        _ => inner
                            .controls
                            .push(serde_json::from_slice(&frame.payload).expect("JSON")),
                    }
                }
                let mut inner = self.lock();
                let is_mine = |view: &UnixStream| view.peer_addr().is_err() || is_closed(view);
                inner.view.take_if(|view| is_mine(view));
            }
            op => panic!("{op}"),
        }
    }

    fn info(&self) -> Value {
        let inner = self.lock();
        let is_attached = inner.view.is_some() || inner.elsewhere;
        json!({
            "event": "info",
            "name": NAME,
            "agent": "claude",
            "state": if is_attached { "attached" } else { "detached" },
            "questions": inner.questions,
            "seconds": 65,
            "repository": "/home/jane/<b>app\u{202e}",
            "base": "",
            "object_format": "sha1",
            "exec": {"args": [], "env": {"SECRET": "hunter2"}, "cwd": "", "user": "", "tty": null},
            "usage": null,
        })
    }

    /// Sends something to whoever sees the session.
    pub fn event(&self, event: &Value) {
        if let Some(view) = &self.lock().view {
            send(view, event);
        }
    }

    pub fn output(&self, bytes: impl AsRef<[u8]>) {
        // Not under the lock: it waits when nobody takes it.
        let view = self
            .lock()
            .view
            .as_ref()
            .map(|view| view.try_clone().expect("a stream"));
        if let Some(view) = view {
            for part in bytes.as_ref().chunks(frame::MAX_DATA) {
                let _ = frame::write(&view, Kind::Data, part);
            }
        }
    }

    pub fn exit(&self, code: u8) {
        if let Some(view) = &self.lock().view {
            let exit = json!({"code": code, "signal": null}).to_string();
            let _ = frame::write(view, Kind::Exit, exit.as_bytes());
        }
    }

    /// Asks for `host`. Only the first question counts for the page.
    pub fn ask(&self, question: u64, request: impl Into<Option<u64>>, host: &str, url: &str) {
        self.lock().questions = 1;
        let request = request.into();
        let about = json!({"destination": {"host": host, "encrypted": true, "sends": false, "rule": null}});
        let question = json!({
            "id": question, "request": request, "method": "GET", "url": url, "hidden": 0, "length": 0, "about": about,
        });
        self.event(&json!({"event": "questions", "open": [question]}));
    }

    /// The session gets lost without a word.
    pub fn cut(&self) {
        if let Some(view) = self.lock().view.take() {
            let _ = view.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Whether another terminal shows it.
    pub fn set_elsewhere(&self, elsewhere: bool) {
        self.lock().elsewhere = elsewhere;
    }

    pub fn set_slow(&self, slow: bool) {
        self.lock().is_slow = slow;
    }

    pub fn is_seen(&self) -> bool {
        self.lock().view.is_some()
    }

    /// How often somebody has opened the session.
    pub fn views(&self) -> usize {
        self.lock().views
    }

    pub fn stops(&self) -> usize {
        self.lock().stops
    }

    /// What the agent got so far.
    pub fn typed(&self) -> String {
        self.lock().typed.escape_ascii().to_string()
    }

    /// The same, and forgets it.
    pub fn take_typed(&self) -> String {
        std::mem::take(&mut self.lock().typed).escape_ascii().to_string()
    }

    /// The messages of this kind.
    pub fn controls(&self, kind: &str) -> Vec<Value> {
        let inner = self.lock();
        let controls = inner.controls.iter();
        controls.filter(|control| control["control"] == kind).cloned().collect()
    }
}

fn is_closed(stream: &UnixStream) -> bool {
    // Nobody sends anything of no length, so this only says whether the other side is there.
    let mut stream = stream;
    stream.write_all(&[]).is_err() || stream.take_error().ok().flatten().is_some() || {
        let mut buffer = [0; 1];
        let _ = stream.set_nonblocking(true);
        let read = std::io::Read::read(&mut stream, &mut buffer);
        let _ = stream.set_nonblocking(false);
        matches!(read, Ok(0))
    }
}

fn send(stream: &UnixStream, message: &Value) {
    let _ = frame::write(stream, Kind::Request, message.to_string().as_bytes());
}

impl Setup {
    pub fn new(test: &str) -> Self {
        let state = std::env::temp_dir().join(format!("moat-web-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        for dir in ["run", "sessions"] {
            fs::create_dir_all(state.join(dir)).expect("mkdir");
            fs::set_permissions(state.join(dir), fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("chmod");

        let fake = Arc::new(Fake::default());
        let listener = UnixListener::bind(state.join("run").join(NAME)).expect("a socket");
        let session = Arc::clone(&fake);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let session = Arc::clone(&session);
                thread::spawn(move || session.serve(stream));
            }
        });

        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let address = listener.local_addr().expect("an address");
        let signed_in = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&signed_in);
        let web = Web::new(state.clone(), address.port(), move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        runtime.spawn(serve(listener, Arc::clone(&web)));
        Self {
            state,
            fake,
            web,
            address,
            signed_in,
            runtime: Some(runtime),
        }
    }

    /// Writes the log of a session, one event in each line.
    pub fn write_log(&self, name: &str, lines: &[&str]) {
        let log = lines
            .iter()
            .map(|line| format!("{{\"time\":\"2026-12-26T20:00:03.456Z\",{line}}}\n"));
        let path = self.state.join("sessions").join(name).with_extension("jsonl");
        fs::write(path, log.collect::<String>()).expect("write");
    }

    /// What a session said that has ended.
    pub fn write_words(&self, name: &str, words: &str) {
        let path = self.state.join("sessions").join(name).with_extension("txt");
        fs::write(path, words).expect("write");
    }

    /// The session is gone.
    pub fn end(&self) {
        fs::remove_file(self.state.join("run").join(NAME)).expect("remove");
    }

    /// `moat-web` is gone, the session is not.
    pub fn stop_web(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.stop_web();
        let _ = fs::remove_dir_all(&self.state);
    }
}
