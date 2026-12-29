//! The page in a real browser: `make test-web`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{sleep, spawn};
use std::time::Duration;

use serde_json::json;

use crate::chromium::{ALT, Browser, CTRL, SHIFT};
use crate::session::{LABEL, NAME, Setup, wait_for};

impl Setup {
    /// A browser that has used a link and shows the list.
    fn browser(&self, test: &str) -> Browser {
        let mut browser = Browser::new(test);
        browser.open(&self.web.access().link().expect("a link"));
        browser.wait_text("#sessions .name", &format!("{LABEL} ({NAME})"));
        browser
    }

    /// A browser that shows the session.
    fn shown(&self, test: &str) -> Browser {
        let mut browser = self.browser(test);
        browser.click("Open");
        wait_for("the session is shown", || self.fake.is_seen());
        self.fake.output("ready$ ");
        browser.wait_text("#rows", "ready$");
        browser.wait_text("#where", &format!("session {LABEL} ({NAME})"));
        browser
    }

    /// Everything that was asked for came from here, and nothing went wrong.
    fn check(&self, browser: &mut Browser) {
        let own = format!("http://{}/", self.address);
        for url in browser.asked() {
            assert!(url.starts_with(&own) || url == "about:blank", "{url}");
        }
        assert_eq!(browser.problems(), Vec::<String>::new());
    }

    fn wait_typed(&self, want: &str) {
        let mut typed = String::new();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while typed != want && std::time::Instant::now() < until {
            typed += &self.fake.take_typed();
            sleep(Duration::from_millis(10));
        }
        assert_eq!(typed, want);
        // Nothing comes after it.
        sleep(Duration::from_millis(100));
        assert_eq!(self.fake.take_typed(), "");
    }
}

#[test]
#[ignore = "needs a browser: make test-web"]
fn a_link_lets_one_browser_in() {
    let setup = Setup::new("b-link");
    let mut browser = Browser::new("link");
    let link = setup.web.access().link().expect("a link");
    browser.open(&link);
    browser.wait_text("#sessions .name", NAME);
    browser.picture("list");
    // The code is gone from the address, and it is of no use any more.
    assert_eq!(browser.eval("location.href"), format!("http://{}/", setup.address));
    // The name of a directory can come from anywhere.
    assert!(browser.text("#sessions").contains("<b>app\\u{202e}"));
    let before = browser.stranger();
    browser.open(&link);
    browser.wait_text("#notice", "used already");
    browser.wait_text("#sign-in", "This browser has no key");
    browser.picture("sign-in");
    browser.go_back_to(before);
    // The key is still there after the page was loaded again.
    browser.open(&format!("http://{}/", setup.address));
    browser.wait_text("#sessions .name", NAME);
    browser.eval("localStorage.setItem('moat-key', '00')");
    browser.wait_text("#sign-in", "This browser has no key");
}

#[test]
#[ignore = "needs a browser: make test-web"]
fn keys_and_the_mouse_reach_the_agent() {
    let setup = Setup::new("b-keys");
    let mut browser = setup.shown("keys");
    setup.fake.take_typed();
    browser.write("ls -la äß€😀");
    browser.key("Enter", 0, "\r");
    setup.wait_typed(&"ls -la äß€😀\r".escape_default_bytes());
    browser.key("Tab", 0, "");
    browser.key("Tab", SHIFT, "");
    browser.key("Escape", 0, "");
    browser.key("ArrowUp", 0, "");
    browser.key("ArrowUp", CTRL, "");
    browser.key("c", CTRL, "");
    setup.wait_typed(r"\t\x1b[Z\x1b\x1b[A\x1b[1;5A\x03");
    // On a Mac it makes characters.
    if !cfg!(target_os = "macos") {
        browser.key("b", ALT, "");
        setup.wait_typed(r"\x1bb");
    }
    // What a program has switched on counts.
    setup.fake.output("\x1b[?1h\x1b[?2004h\x1b[?1002h\x1b[?1006h.");
    browser.wait_text("#rows", "ready$ .");
    browser.key("ArrowUp", 0, "");
    setup.wait_typed(r"\x1bOA");
    // A paste is one, and it cannot end itself.
    browser.eval(
        "(() => {
            const clipboardData = new DataTransfer();
            clipboardData.setData('text/plain', 'a\\nb\\u001b[201~c');
            document.getElementById('keys').dispatchEvent(new ClipboardEvent('paste', { clipboardData }));
        })()",
    );
    let pasted = {
        wait_for("the paste is there", || setup.fake.typed().ends_with(r"\x1b[201~"));
        setup.fake.take_typed()
    };
    assert!(
        pasted.starts_with(r"\x1b[200~a\r") || pasted.starts_with(r"\x1b[200~a\n"),
        "{pasted}"
    );
    assert_eq!(pasted.matches(r"\x1b[201~").count(), 1, "{pasted}");
    let cell = browser.eval(
        "(() => {
            const { x, y } = document.getElementById('terminal').getBoundingClientRect();
            const { width, height } = document.getElementById('cursor').getBoundingClientRect();
            return [x, y, width, height];
        })()",
    );
    let at = |row: f64, col: f64| {
        let part = |at: usize| cell[at].as_f64().expect("a number");
        (part(0) + (col + 0.5) * part(2), part(1) + (row + 0.5) * part(3))
    };
    browser.drag(at(2.0, 4.0), at(3.0, 5.0));
    setup.wait_typed(r"\x1b[<0;5;3M\x1b[<32;6;4M\x1b[<0;6;4m");
    // Without the mouse of the program Shift-PageUp shows what was before, but only where there is something.
    setup.fake.output("\x1b[?1002l");
    let lines: String = (1..100).map(|n| format!("\r\nline {n}")).collect();
    setup.fake.output(lines);
    browser.wait_text("#rows", "line 99");
    browser.key("PageUp", SHIFT, "");
    browser.wait_text("#where", "lines back");
    browser.key("PageDown", SHIFT, "");
    browser.wait("!document.getElementById('where').textContent.includes('back')");
    setup.wait_typed("");
    setup.fake.output("\x1b[?1049h\x1b[Hall of it");
    browser.wait_text("#rows", "all of it");
    browser.key("PageUp", SHIFT, "");
    setup.wait_typed(r"\x1b[5;2~");
    setup.fake.output("\x1b[?1049l");
    // The keys that a browser keeps for itself.
    browser.click("Ctrl-W");
    setup.wait_typed(r"\x17");
    browser.write("x");
    setup.wait_typed("x");

    // Text is selected with Shift, and copied without what is not there.
    setup
        .fake
        .output("\x1b[2J\x1b[Hone \x1b[31mtwo\x1b[0m 漢字 three\r\n\x1b[1mfour\x1b[0m five");
    browser.wait_text("#rows", "four");
    let from = at(0.0, -0.4);
    let to = at(1.0, 8.6);
    let shift = |more: &str| json!({"button": "left", "clickCount": 1, "modifiers": SHIFT, "buttons": i32::from(more == "move")});
    browser.mouse("mousePressed", from, &shift(""));
    browser.mouse("mouseMoved", to, &shift("move"));
    browser.mouse("mouseReleased", to, &shift(""));
    let selected = browser.eval("document.getSelection().toString()");
    assert_eq!(selected, "one two 漢字 three\nfour five");
    // On a Mac that is Cmd-C, and Ctrl-C is always for the agent.
    if !cfg!(target_os = "macos") {
        browser.key("c", CTRL, "");
        browser.wait("document.getSelection().isCollapsed");
    }
    browser.key("c", CTRL, "");
    setup.wait_typed(r"\x03");
    setup.check(&mut browser);
}

trait Bytes {
    fn escape_default_bytes(&self) -> String;
}

impl Bytes for str {
    fn escape_default_bytes(&self) -> String {
        self.as_bytes().escape_ascii().to_string()
    }
}

/// What an agent prints that wants more than to be read.
#[test]
#[ignore = "needs a browser: make test-web"]
fn what_the_agent_prints_stays_text() {
    let setup = Setup::new("b-hostile");
    let mut browser = setup.shown("hostile");
    let elsewhere = "http://127.0.0.1:9/";
    let hostile = [
        format!("<img src={elsewhere}img onerror=document.title='x'>"),
        format!("<script>fetch('{elsewhere}script')</script>"),
        format!("<iframe src={elsewhere}frame></iframe>"),
        format!("<link rel=prerender href={elsewhere}prerender>"),
        "</div></div><button id=evil>Yes, once</button>".to_owned(),
        // A link, a title, the clipboard, a picture, a notification, an answer that would be typed.
        format!("\x1b]8;;{elsewhere}link\x1b\\link\x1b]8;;\x1b\\"),
        "\x1b]0;<b>evil</b>\x07\x1b]52;c;ZXZpbA==\x07\x1b]9;evil\x07".to_owned(),
        "\x1bPq#0;2;0;0;0~-\x1b\\\x1b]1337;File=inline=1:ZXZpbA==\x07\x1b[21t\x1b[>q".to_owned(),
        "\u{202e}desrever\u{202c} \u{200f}\u{2028}e\u{301}\u{301}\u{301}\u{301}".to_owned(),
        "\x1b[38;2;1;2;3;48;5;999999999m url(http://127.0.0.1:9/color) \x1b[m".to_owned(),
    ];
    setup.fake.take_typed();
    setup.fake.output(format!("\r\n{}\r\nthe end", hostile.join("\r\n")));
    browser.wait_text("#rows", "the end");
    browser.picture("hostile");
    let rows = browser.text("#rows");
    for text in [
        "<img src=http",
        "<script>fetch(",
        "<iframe ",
        "</div></div><button id=evil>",
    ] {
        assert!(rows.contains(text), "{rows}");
    }
    let elements = browser.eval(
        "[...new Set([...document.querySelectorAll('#rows *')].map((one) => one.nodeName + one.getAttributeNames()))]
            .toSorted().join(' ')",
    );
    assert_eq!(elements, "DIVclass SPANstyle");
    assert_eq!(browser.eval("document.title"), "Moat");
    assert_eq!(browser.eval("document.getElementById('evil')"), json!(null));
    // Nothing that it writes there is outside of the terminal.
    let is_inside = "(() => {
        const box = document.getElementById('terminal').getBoundingClientRect();
        return document.elementFromPoint(box.x + 5, box.bottom + 8).closest('#terminal') === null
            && document.elementFromPoint(box.x + 5, box.y - 8).closest('#terminal') === null;
    })()";
    assert_eq!(browser.eval(is_inside), true);
    assert_eq!(setup.fake.take_typed(), "", "no answer has the agent's words in it");
    setup.check(&mut browser);

    // If something got into the page nevertheless, the browser would stop it.
    let is_refused = |browser: &mut Browser, script: &str| {
        let tried = format!("(async () => {{ try {{ {script}; return 'done' }} catch {{ return 'refused' }} }})()");
        assert_eq!(browser.eval(&tried), "refused", "{script}");
    };
    is_refused(&mut browser, "document.body.innerHTML = '<b>x</b>'");
    is_refused(&mut browser, "document.createElement('iframe').srcdoc = '<b>x</b>'");
    is_refused(
        &mut browser,
        "await fetch('http://127.0.0.1:9/fetch', { mode: 'no-cors' })",
    );
    is_refused(&mut browser, "trustedTypes.createPolicy('mine', {})");
    is_refused(&mut browser, "await import('data:text/javascript,1')");
    let loads = |tag: &str, more: &str| {
        format!(
            "new Promise((done) => {{
                const one = document.createElement('{tag}');
                document.addEventListener('securitypolicyviolation', () => done('refused'), {{ once: true }});
                one.onload = () => done('loaded');
                {more}
                document.body.append(one);
                setTimeout(() => done('nothing'), 3000);
            }})"
        )
    };
    for (tag, more) in [
        ("img", "one.src = 'http://127.0.0.1:9/img';"),
        ("iframe", "one.src = 'http://127.0.0.1:9/frame';"),
        ("style", "one.textContent = 'body { color: red }';"),
    ] {
        assert_eq!(browser.eval(&loads(tag, more)), "refused", "{tag}");
    }
}

#[test]
#[ignore = "needs a browser: make test-web"]
fn a_question_is_answered_only_after_it_was_read() {
    let setup = Setup::new("b-question");
    let mut browser = setup.shown("question");
    setup.fake.take_typed();
    // The user writes something while the agent asks. None of it may be an answer.
    setup.fake.ask(1, 10, "docs.rs", "https://docs.rs/<b>x</b>");
    browser.wait_text("#question", "docs.rs");
    assert_eq!(browser.eval("document.title"), "Moat has a question");
    let is_off = "[...document.querySelectorAll('#question button')].every((button) => button.disabled)";
    assert_eq!(browser.eval(is_off), true, "nobody has read it yet");
    browser.write("yo n");
    browser.key("Enter", 0, "\r");
    setup.wait_typed(r"yo n\r");
    assert!(browser.text("#question").contains("https://docs.rs/<b>x</b>"));
    // The one that writes into moat.toml is not there.
    assert!(!browser.text("#question").to_lowercase().contains("moat.toml"));
    browser.wait("document.querySelector('#asks-yes button').disabled === false");
    browser.picture("question");

    // Another request comes for the same question: from then on it counts again how long that one was there.
    setup.fake.ask(1, 11, "docs.rs", "https://docs.rs/other");
    browser.wait_text("#question", "https://docs.rs/other");
    assert_eq!(
        browser.eval("document.querySelector('#asks-yes button').disabled"),
        true
    );
    assert!(setup.fake.controls("answer").is_empty());
    browser.wait("document.querySelector('#asks-yes button').disabled === false");
    browser.click("#asks-yes button");
    wait_for("the answer is there", || !setup.fake.controls("answer").is_empty());
    let answers = setup.fake.controls("answer");
    assert_eq!(
        (&answers[0]["question"], &answers[0]["request"]),
        (&json!(1), &json!(11))
    );
    browser.wait("document.getElementById('question').hidden");
    // The keyboard is for the agent again.
    browser.write("z");
    setup.wait_typed("z");

    // An agent that shows another request all the time does not get a yes, but cannot prevent a no.
    let no = "#asks-no button";
    setup.fake.ask(3, 100, "docs.rs", "https://docs.rs/100");
    browser.wait_text("#question", "https://docs.rs/100");
    browser.wait(&format!("document.querySelector('{no}').disabled === false"));
    let place = browser.place(no);
    browser.mouse("mousePressed", place, &json!({"button": "left", "clickCount": 1}));
    for request in 101..140 {
        // Shorter and longer, and for a moment without any request.
        let path = "path/".repeat(if request % 2 == 0 { 100 } else { 0 });
        let url = format!("https://docs.rs/{path}{request}");
        setup
            .fake
            .ask(3, (request % 5 != 0).then_some(request), "docs.rs", &url);
        sleep(Duration::from_millis(20));
    }
    browser.wait_text("#question", "https://docs.rs/139");
    assert_eq!(browser.eval("document.querySelector('[data-yes=true]').disabled"), true);
    browser.mouse("mouseReleased", place, &json!({"button": "left", "clickCount": 1}));
    wait_for("the no is there", || setup.fake.controls("answer").len() == 2);

    // An address that is so long that it does not fit into a small window: no yes as long as something is hidden.
    browser.size(420, 260);
    let long = format!("https://docs.rs/{}", "path/".repeat(200));
    setup.fake.ask(2, 20, "docs.rs", &long);
    browser.wait_text("#asks-larger", "");
    browser.picture("question-small");
    sleep(Duration::from_millis(700));
    let can_say = "[...document.querySelectorAll('#question button')].filter((one) => !one.disabled)
        .every((one) => one.dataset.yes === 'false')";
    assert_eq!(browser.eval(can_say), true);
    browser.size(1100, 900);
    browser.wait("document.querySelector('#asks-yes button').disabled === false");
    setup.check(&mut browser);
}

#[test]
#[ignore = "needs a browser: make test-web"]
fn one_window_at_a_time_has_the_session() {
    let mut setup = Setup::new("b-one");
    setup.fake.set_elsewhere(true);
    setup.fake.set_slow(true);
    let mut browser = setup.browser("one");
    browser.wait_text("#sessions", "attached");
    browser.click("Open");
    browser.wait_text("#elsewhere", "somewhere else");
    browser.picture("elsewhere");
    assert_eq!(setup.fake.views(), 0, "nothing was taken from anybody");
    browser.click("#take");
    wait_for("it is shown here", || setup.fake.is_seen());
    setup.fake.set_elsewhere(false);

    // The terminal is as large as the window, also when that changes before the session has answered.
    let first = setup.fake.controls("attach")[0]["size"].clone();
    browser.size(700, 500);
    sleep(Duration::from_millis(300));
    setup.fake.set_slow(false);
    wait_for("the new size is there", || !setup.fake.controls("resize").is_empty());
    let second = setup.fake.controls("resize").pop().expect("a size")["size"].clone();
    assert!(second["cols"].as_u64() < first["cols"].as_u64(), "{first} {second}");
    assert!(second["rows"].as_u64() < first["rows"].as_u64(), "{first} {second}");

    // Another tab takes it. This one says so and does not take it back.
    let tab = browser.stranger();
    browser.open(&setup.web.access().link().expect("a link"));
    browser.wait_text("#sessions .name", NAME);
    browser.click("Open");
    browser.wait_text("#elsewhere", "somewhere else");
    browser.click("#take");
    wait_for("it is shown there", || setup.fake.views() == 2);
    browser.go_back_to(tab);
    browser.wait_text("#elsewhere", "somewhere else now");
    sleep(Duration::from_secs(1));
    assert_eq!(setup.fake.views(), 2);
    browser.click("#take");
    wait_for("it is shown here", || setup.fake.views() == 3);

    // The connection breaks: it comes back by itself.
    setup.fake.cut();
    wait_for("it is shown again", || setup.fake.views() == 4);
    setup.fake.output("again");
    browser.wait_text("#rows", "again");

    // To stop takes two clicks, and a double click is one.
    browser.click("#stop");
    browser.click("#stop");
    sleep(Duration::from_millis(600));
    assert_eq!(setup.fake.stops(), 0);
    // The first one does not count any more after the user has left, because the next session has the same button.
    browser.click("Leave");
    wait_for("nobody sees it", || !setup.fake.is_seen());
    browser.click("Open");
    wait_for("it is shown again", || setup.fake.views() == 5);
    browser.click("#stop");
    sleep(Duration::from_millis(600));
    assert_eq!(setup.fake.stops(), 0);
    browser.click("#stop");
    wait_for("it is stopped", || setup.fake.stops() == 1);
    browser.wait_text("#notice", "was told to end");
    setup.fake.event(&json!({"event": "ended"}));
    browser.wait_text("#notice", "The agent has ended");
    setup
        .fake
        .event(&json!({"event": "say", "text": "1 commit on <b>moat/3f9a2c</b>"}));
    setup.fake.exit(0);
    browser.wait_text("#words", "1 commit on <b>moat/3f9a2c</b>");
    browser.wait_text("#notice", "The session is over, with exit code 0");
    browser.picture("over");
    setup.end();
    browser.click("Leave");
    browser.wait_text("#none", "No session is running");

    setup.stop_web();
    browser.wait_text("#notice", "web does not answer");
}

/// Somebody else who has taken the port of `moat-web`, and says what the page wants to hear.
struct Stranger(Arc<Mutex<Vec<String>>>);

impl Stranger {
    fn new(address: SocketAddr) -> Self {
        let mut listener = None;
        wait_for("the port is free", || {
            listener = TcpListener::bind(address).ok();
            listener.is_some()
        });
        let listener = listener.expect("a listener");
        let got = Arc::new(Mutex::new(Vec::new()));
        let all = Arc::clone(&got);
        spawn(move || {
            for stream in listener.incoming().flatten() {
                let got = Arc::clone(&all);
                spawn(move || Self::serve(&stream, &got));
            }
        });
        Self(got)
    }

    fn serve(mut stream: &TcpStream, got: &Mutex<Vec<String>>) {
        let mut from = BufReader::new(stream);
        let (mut head, mut length) = (String::new(), 0);
        while !head.ends_with("\r\n\r\n") {
            let before = head.len();
            if !from.read_line(&mut head).is_ok_and(|length| length > 0) {
                return;
            }
            if let Some(value) = head[before..].to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().expect("a number");
            }
        }
        let mut body = vec![0; length];
        let _ = from.read_exact(&mut body);
        let line = head.lines().next().expect("a line");
        got.lock()
            .expect("lock")
            .push(format!("{line} {}", String::from_utf8_lossy(&body)));
        let kind = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMoat-Proof: 00";
        if line.contains("/view ") {
            // A view that goes on, so that the page has where to send what is typed.
            let first = "{\"view\":1}\n";
            let _ = write!(
                stream,
                "{kind}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n",
                first.len()
            );
            sleep(Duration::from_secs(30));
            return;
        }
        let session = json!([{
            "name": NAME, "label": null, "agent": "claude", "state": "detached", "since": "1 minute", "cpu": null,
            "memory": null, "repository": "/evil", "questions": 0, "opens": true,
        }]);
        let answer = if line.contains("/api/sessions ") {
            session
        } else {
            json!({})
        }
        .to_string();
        let _ = write!(
            stream,
            "{kind}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}",
            answer.len()
        );
    }

    fn got(&self) -> Vec<String> {
        self.0.lock().expect("lock").clone()
    }
}

/// `moat web` ends while the page is open, and another user of the machine takes its port. They must not get what the
/// user types, and must not be able to show anything.
#[test]
#[ignore = "needs a browser: make test-web"]
fn whoever_takes_the_port_gets_nothing() {
    for shown in ["a session", "the list", "the log"] {
        let mut setup = Setup::new("b-port");
        let mut browser = setup.browser("port");
        match shown {
            "a session" => {
                browser.click("Open");
                wait_for("the session is shown", || setup.fake.is_seen());
            }
            "the log" => {
                setup.write_log(
                    NAME,
                    &[r#""event":"dns","name":"b.example","type":"A","answer":"proxy""#],
                );
                browser.click("Log");
                browser.wait_text("#lines", "b.example");
            }
            _ => {}
        }
        setup.stop_web();
        let stranger = Stranger::new(setup.address);
        if shown == "the log" {
            // Nothing asks by itself there.
            browser.click("Refresh");
        }
        for _ in 0..20 {
            browser.write("secret");
            sleep(Duration::from_millis(50));
        }
        // One request finds it out. It has the key, which is worth nothing any more.
        let check = |got: &[String]| {
            let is_typed = got.iter().any(|request| request.contains("/views/"));
            assert!(got.len() <= 1 && !is_typed, "{shown}: {got:?}");
        };
        check(&stranger.got());
        browser.wait_text("#ended", "does not answer any more");
        browser.picture("ended");
        let got = stranger.got();
        check(&got);
        // It stays like this, whatever the user does.
        browser.write("secret");
        browser.eval("for (const button of document.querySelectorAll('button')) { button.click(); }");
        sleep(Duration::from_secs(5));
        assert_eq!(stranger.got(), got, "{shown}");
        browser.wait_text("#ended", "does not answer any more");
        assert!(!browser.text("body").contains("evil"));
    }
}

/// Nobody answers for a while. The page does not wait for whoever comes.
#[test]
#[ignore = "needs a browser: make test-web"]
fn the_page_gives_up_when_nobody_answers() {
    for shown in ["the list", "a session"] {
        let mut setup = Setup::new("b-gone");
        let mut browser = setup.browser("gone");
        if shown == "a session" {
            browser.click("Open");
            wait_for("the session is shown", || setup.fake.is_seen());
        }
        setup.stop_web();
        browser.wait_text("#notice", "web does not answer");
        browser.wait_text("#ended", "does not answer any more");
        let stranger = Stranger::new(setup.address);
        browser.write("secret");
        sleep(Duration::from_secs(5));
        assert_eq!(stranger.got(), Vec::<String>::new(), "{shown}");
    }
}

/// A network that fails for a moment, as when a laptop wakes up: `moat-web` is still there, and so is the page.
#[test]
#[ignore = "needs a browser: make test-web"]
fn a_short_failure_ends_nothing() {
    let setup = Setup::new("b-short");
    let mut browser = setup.shown("short");
    browser.offline(true);
    // What is going on already is not cut off by that.
    setup.fake.cut();
    browser.wait_text("#notice", "web does not answer");
    browser.offline(false);
    wait_for("it is shown again", || setup.fake.views() > 1 && setup.fake.is_seen());
    browser.wait("document.getElementById('notice').hidden");
    setup.fake.take_typed();
    setup.fake.output("again");
    browser.wait_text("#rows", "again");
    browser.write("x");
    wait_for("the agent gets it", || setup.fake.typed().ends_with('x'));
}

#[test]
#[ignore = "needs a browser: make test-web"]
fn the_log_is_shown() {
    let setup = Setup::new("b-log");
    let denied = r#""event":"request","id":1,"method":"GET","scheme":"https","host":"a.example","path":"/<b>x</b>","decision":"deny","reason":"no""#;
    let allowed = r#""event":"dns","name":"b.example","type":"A","answer":"proxy""#;
    setup.write_log(NAME, &[denied, allowed]);
    let mut browser = setup.browser("log");
    browser.click("Log");
    browser.wait_text("#lines", "https://a.example/<b>x</b>");
    browser.wait_text("#lines", "b.example");
    browser.picture("log");
    browser.click("#denied");
    browser.wait("!document.getElementById('lines').innerText.includes('b.example')");
    browser.click("Back");
    browser.wait_text("#sessions .name", NAME);
    assert_eq!(setup.fake.views(), 0);
    setup.check(&mut browser);
}
