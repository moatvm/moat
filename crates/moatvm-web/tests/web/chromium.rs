//! A real browser, driven over a pair of pipes with the protocol of Chromium's developer tools. No Node, no driver, and
//! no port that somebody else could connect to.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The browser listens at 3 and answers at 4, which is what we have as its input and output. As root, which is only so
/// in containers, it does not start with its sandbox.
const START: &str = r#"
[ "$(id -u)" != 0 ] || set -- --no-sandbox "$@"
exec "$0" "$@" 3<&0 4>&1 </dev/null >/dev/null 2>&1
"#;
/// Where a Mac has it. On Linux it is in the `PATH` under one of a few names.
const ON_MAC: &str = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

pub const ALT: u8 = 1;
pub const CTRL: u8 = 2;
pub const SHIFT: u8 = 8;

pub struct Browser {
    process: Child,
    to: ChildStdin,
    from: Receiver<Value>,
    profile: PathBuf,
    last: u64,
    /// The tab that everything goes to.
    tab: Option<String>,
    /// What the browser has reported so far.
    events: Vec<Value>,
}

/// `MOAT_TEST_BROWSER`, or a Chromium or Chrome that is installed.
fn program() -> String {
    if let Ok(program) = std::env::var("MOAT_TEST_BROWSER") {
        return program;
    }
    let is_there = |name: &&str| {
        let found = Command::new("sh").args(["-c", "command -v \"$0\"", name]).output();
        found.is_ok_and(|found| found.status.success())
    };
    [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        ON_MAC,
    ]
    .into_iter()
    .find(is_there)
    .expect("no Chromium found: set MOAT_TEST_BROWSER to the program")
    .to_owned()
}

impl Browser {
    pub fn new(test: &str) -> Self {
        let profile = std::env::temp_dir().join(format!("moat-browser-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&profile);
        let mut process = Command::new("sh")
            .args(["-c", START])
            .arg(program())
            .args([
                "--headless=new",
                "--remote-debugging-pipe",
                "--no-first-run",
                "--disable-gpu",
            ])
            // Otherwise it talks to its maker, and on a Mac it asks for the keychain.
            .args([
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
            ])
            .args(["--use-mock-keychain", "--password-store=basic", "--no-proxy-server"])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("about:blank")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("a shell");
        let to = process.stdin.take().expect("a pipe");
        let mut answers = BufReader::new(process.stdout.take().expect("a pipe"));
        let (send, from) = channel();
        thread::spawn(move || {
            loop {
                let mut message = Vec::new();
                if answers.read_until(0, &mut message).unwrap_or(0) == 0 {
                    return;
                }
                message.pop();
                if send.send(serde_json::from_slice(&message).expect("JSON")).is_err() {
                    return;
                }
            }
        });
        let mut browser = Self {
            process,
            to,
            from,
            profile,
            last: 0,
            tab: None,
            events: Vec::new(),
        };
        browser.new_tab(None);
        browser
    }

    /// Opens a tab and goes on in it. In a `context` of its own it knows nothing of the other tabs.
    fn new_tab(&mut self, context: Option<&str>) {
        self.tab = None;
        let mut wanted = json!({"url": "about:blank"});
        if let Some(context) = context {
            wanted["browserContextId"] = context.into();
        }
        let target = self.call("Target.createTarget", &wanted)["targetId"].clone();
        let tab = self.call("Target.attachToTarget", &json!({"targetId": target, "flatten": true}));
        self.tab = tab["sessionId"].as_str().map(str::to_owned);
        for domain in ["Page", "Runtime", "Network", "Log"] {
            self.call(&format!("{domain}.enable"), &json!({}));
        }
        self.call("Emulation.setFocusEmulationEnabled", &json!({"enabled": true}));
        self.size(1100, 700);
    }

    /// Another browser, as far as a website can see. Returns the tab before.
    pub fn stranger(&mut self) -> Option<String> {
        let before = self.tab.take();
        let context = self.call("Target.createBrowserContext", &json!({}))["browserContextId"].clone();
        self.new_tab(context.as_str());
        before
    }

    pub fn go_back_to(&mut self, tab: Option<String>) {
        self.tab = tab;
    }

    pub fn call(&mut self, method: &str, params: &Value) -> Value {
        self.last += 1;
        let mut message = json!({"id": self.last, "method": method, "params": params});
        if let Some(tab) = &self.tab {
            message["sessionId"] = tab.as_str().into();
        }
        let mut bytes = message.to_string().into_bytes();
        bytes.push(0);
        self.to.write_all(&bytes).expect("the browser is there");
        loop {
            let answer = self
                .from
                .recv_timeout(Duration::from_secs(60))
                .unwrap_or_else(|e| panic!("{method}: {e}"));
            if answer["id"] == self.last {
                assert!(answer["error"].is_null(), "{method}: {}", answer["error"]);
                return answer["result"].clone();
            }
            self.events.push(answer);
        }
    }

    /// What this is in the page. Waits if it is a promise.
    pub fn eval(&mut self, script: &str) -> Value {
        let wanted = json!({"expression": script, "awaitPromise": true, "returnByValue": true});
        let answer = self.call("Runtime.evaluate", &wanted);
        assert!(answer["exceptionDetails"].is_null(), "{script}: {answer}");
        answer["result"]["value"].clone()
    }

    pub fn text(&mut self, selector: &str) -> String {
        let text = self.eval(&format!("document.querySelector({}).innerText", json!(selector)));
        text.as_str().unwrap_or_default().to_owned()
    }

    /// Waits until this is true in the page.
    pub fn wait(&mut self, script: &str) {
        let until = Instant::now() + Duration::from_secs(20);
        while self.eval(&format!("Boolean({script})")) != true {
            if Instant::now() > until {
                let page = self.text("body");
                panic!("waiting for {script}, but the page has {page}\n{:?}", self.problems());
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn wait_text(&mut self, selector: &str, text: &str) {
        let shown = format!("document.querySelector({})", json!(selector));
        self.wait(&format!(
            "{shown}?.checkVisibility() && {shown}.innerText.includes({})",
            json!(text)
        ));
    }

    pub fn open(&mut self, url: &str) {
        self.call("Page.navigate", &json!({ "url": url }));
        self.wait("document.readyState === 'complete'");
    }

    /// Lets nothing through, and ends what is going on.
    pub fn offline(&mut self, offline: bool) {
        let how = json!({"offline": offline, "latency": 0, "downloadThroughput": -1, "uploadThroughput": -1});
        self.call("Network.emulateNetworkConditions", &how);
    }

    pub fn size(&mut self, width: u32, height: u32) {
        let size = json!({"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false});
        self.call("Emulation.setDeviceMetricsOverride", &size);
    }

    /// The middle of the first visible element with this text, or that this selector finds.
    pub fn place(&mut self, what: &str) -> (f64, f64) {
        let place = self.eval(&format!(
            "(() => {{
                const what = {};
                const buttons = [...document.querySelectorAll('button')];
                const found = buttons.find((button) => button.textContent === what && button.checkVisibility())
                    ?? document.querySelector(what);
                const {{ x, y, width, height }} = found.getBoundingClientRect();
                return [x + width / 2, y + height / 2];
            }})()",
            json!(what)
        ));
        (place[0].as_f64().expect("a place"), place[1].as_f64().expect("a place"))
    }

    pub fn mouse(&mut self, kind: &str, (x, y): (f64, f64), more: &Value) {
        let mut event = json!({"type": kind, "x": x, "y": y});
        for (name, value) in more.as_object().into_iter().flatten() {
            event[name] = value.clone();
        }
        self.call("Input.dispatchMouseEvent", &event);
    }

    pub fn click(&mut self, what: &str) {
        let place = self.place(what);
        self.click_at(place);
    }

    pub fn click_at(&mut self, place: (f64, f64)) {
        let left = json!({"button": "left", "clickCount": 1});
        self.mouse("mousePressed", place, &left);
        self.mouse("mouseReleased", place, &left);
    }

    /// Presses the button at the first place and lets it go at the second.
    pub fn drag(&mut self, from: (f64, f64), to: (f64, f64)) {
        self.mouse("mousePressed", from, &json!({"button": "left", "clickCount": 1}));
        self.mouse("mouseMoved", to, &json!({"button": "left", "buttons": 1}));
        self.mouse("mouseReleased", to, &json!({"button": "left", "clickCount": 1}));
    }

    /// Presses a key. `text` is what it writes.
    pub fn key(&mut self, key: &str, modifiers: u8, text: &str) {
        let code = match key {
            "Enter" => 13,
            "Tab" => 9,
            "Escape" => 27,
            "ArrowUp" => 38,
            "PageUp" => 33,
            "PageDown" => 34,
            _ => key.to_uppercase().bytes().next().unwrap_or(0).into(),
        };
        let mut event = json!({
            "type": if text.is_empty() { "rawKeyDown" } else { "keyDown" },
            "key": key, "modifiers": modifiers, "windowsVirtualKeyCode": code,
        });
        if !text.is_empty() {
            event["text"] = text.into();
        }
        self.call("Input.dispatchKeyEvent", &event);
        event["type"] = "keyUp".into();
        self.call("Input.dispatchKeyEvent", &event);
    }

    pub fn write(&mut self, text: &str) {
        for character in text.chars() {
            self.key(&character.to_string(), 0, &character.to_string());
        }
    }

    /// A picture of the page, if `MOAT_TEST_PICTURES` says where to put it.
    pub fn picture(&mut self, name: &str) {
        let Some(dir) = std::env::var_os("MOAT_TEST_PICTURES") else {
            return;
        };
        let picture = self.call("Page.captureScreenshot", &json!({"format": "png"}));
        let picture = picture["data"].as_str().expect("a picture").to_owned();
        let path = PathBuf::from(dir).join(name).with_extension("png.base64");
        fs::write(path, picture).expect("write");
    }

    /// Where the page has asked for something, whether it got it or not.
    pub fn asked(&mut self) -> Vec<String> {
        self.eval("0");
        let of = |event: &Value| match event["method"].as_str()? {
            "Network.requestWillBeSent" => Some(event["params"]["request"]["url"].as_str()?.to_owned()),
            "Network.webSocketCreated" => Some(event["params"]["url"].as_str()?.to_owned()),
            _ => None,
        };
        self.events.iter().filter_map(of).collect()
    }

    /// Exceptions and what the browser has complained about.
    pub fn problems(&self) -> Vec<String> {
        let of = |event: &Value| match event["method"].as_str()? {
            "Runtime.exceptionThrown" => Some(event["params"]["exceptionDetails"].to_string()),
            "Log.entryAdded" => Some(event["params"]["entry"]["text"].as_str()?.to_owned()),
            _ => None,
        };
        self.events.iter().filter_map(of).collect()
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // Its children end with it.
        let _ = self.process.kill();
        let _ = self.process.wait();
        // They may still write for a moment.
        for _ in 0..50 {
            if fs::remove_dir_all(&self.profile).is_ok() || !self.profile.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}
