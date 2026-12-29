//! The server without a browser: who gets in, and what happens to a session.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::http::{Answer, request, send};
use crate::session::{LABEL, NAME, Setup, wait_for};

impl Setup {
    /// A key, as the page gets it.
    fn key(&self) -> String {
        let link = self.web.access().link().expect("a link");
        let code = link.split_once('#').expect("a code").1;
        let answer = request(
            self.address,
            "POST",
            "/api/key",
            &[],
            &json!({ "code": code }).to_string(),
        );
        assert_eq!(answer.status, 200);
        answer.json()["key"].as_str().expect("a key").to_owned()
    }

    /// What the page asks. With a body it is a `POST`.
    fn ask(&self, key: &str, path: &str, body: Option<&Value>) -> Answer {
        let bearer = format!("Bearer {key}");
        let origin = format!("http://{}", self.address);
        let headers = [
            ("Authorization", bearer.as_str()),
            ("Origin", &origin),
            ("Sec-Fetch-Site", "same-origin"),
        ];
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.map_or_default(Value::to_string);
        request(self.address, method, &format!("/api/{path}"), &headers, &body)
    }

    /// Opens the session. Returns the answer and the number of the view.
    fn open(&self, key: &str, take: bool) -> (Answer, u64) {
        let mut view = self.ask(key, &format!("sessions/{NAME}/view"), Some(&open(24, 80, take)));
        assert_eq!(view.status, 200);
        let number = view.line().expect("a line")["view"].as_u64().expect("a number");
        (view, number)
    }

    fn type_in(&self, key: &str, view: u64, typed: &Value) -> u16 {
        self.ask(key, &format!("views/{view}/input"), Some(&json!({ "typed": typed })))
            .status
    }
}

fn open(rows: u16, cols: u16, take: bool) -> Value {
    json!({"size": {"rows": rows, "cols": cols}, "take": take})
}

/// All paths below `/api/` and how they are asked, but the one that gives out keys.
const ALL: [(&str, &str); 9] = [
    ("GET", "/api/sessions"),
    ("GET", "/api/sessions/3f9a2c/log"),
    ("GET", "/api/sessions/3f9a2c/words"),
    ("POST", "/api/sessions/3f9a2c/stop"),
    ("POST", "/api/sessions/3f9a2c/view"),
    ("POST", "/api/views/1/input"),
    ("POST", "/api/views/1/size"),
    ("POST", "/api/views/1/answer"),
    ("GET", "/api/anything"),
];

#[test]
fn nothing_but_the_page_is_there_without_a_key() {
    let setup = Setup::new("key");
    let key = setup.key();
    assert_eq!(setup.signed_in.load(Ordering::Relaxed), 1);
    for path in ["/", "/moat.js", "/terminal.js", "/moat.css"] {
        let answer = request(setup.address, "GET", path, &[], "");
        assert_eq!(answer.status, 200, "{path}");
        let policy = answer.header("content-security-policy").expect("a policy");
        assert!(policy.starts_with("default-src 'none';"), "{policy}");
        assert_eq!(answer.header("x-frame-options"), Some("DENY"));
        assert_eq!(answer.header("cross-origin-resource-policy"), Some("same-origin"));
        assert!(!answer.text().contains("3f9a2c"));
    }
    let bearer = format!("Bearer {key}");
    for (method, path) in ALL {
        for authorization in ["", "Bearer ", "Bearer 00", key.as_str(), &bearer.to_uppercase()] {
            let answer = request(setup.address, method, path, &[("Authorization", authorization)], "{}");
            assert_eq!(answer.status, 401, "{method} {path} with {authorization:?}");
        }
        // Not in the address either, where it would be written down.
        let answer = request(setup.address, method, &format!("{path}?key={key}"), &[], "{}");
        assert_eq!(answer.status, 401);
    }
    assert_eq!((setup.fake.views(), setup.fake.stops()), (0, 0));
    for code in ["", "0", &"0".repeat(32)] {
        let body = json!({ "code": code }).to_string();
        assert_eq!(request(setup.address, "POST", "/api/key", &[], &body).status, 403);
    }
    assert_eq!(setup.signed_in.load(Ordering::Relaxed), 1);
}

/// By its proof the page knows that it still talks to the same `moat-web`. Nobody else may find it out from this one.
#[test]
fn every_answer_to_a_key_has_its_proof() {
    let setup = Setup::new("proof");
    let keys = [(); 2].map(|()| {
        let link = setup.web.access().link().expect("a link");
        let code = json!({ "code": link.split_once('#').expect("a code").1 }).to_string();
        let answer = request(setup.address, "POST", "/api/key", &[], &code);
        assert_eq!(answer.header("moat-proof"), None);
        let answer = answer.json();
        ["key", "proof"].map(|name| answer[name].as_str().expect(name).to_owned())
    });
    assert_ne!(keys[0][1], keys[1][1]);
    for (method, path) in ALL {
        for [key, proof] in &keys {
            let bearer = format!("Bearer {key}");
            // Also with an answer that is an error.
            let answer = request(setup.address, method, path, &[("Authorization", &bearer)], "{}");
            assert_eq!(answer.header("moat-proof"), Some(proof.as_str()), "{method} {path}");
            for wrong in ["", "Bearer 00", &format!("Bearer {proof}")] {
                let answer = request(setup.address, method, path, &[("Authorization", wrong)], "{}");
                assert_eq!(
                    (answer.status, answer.header("moat-proof")),
                    (401, None),
                    "{method} {path}"
                );
            }
        }
    }
}

/// A website the user has open, one whose name leads to `127.0.0.1`, and another server on this machine.
#[test]
fn other_websites_get_nothing_not_even_with_a_key() {
    let setup = Setup::new("websites");
    let key = setup.key();
    let bearer = format!("Bearer {key}");
    let own = format!("http://{}", setup.address);
    let port = setup.address.port();
    let link = setup.web.access().link().expect("a link");
    let code = json!({ "code": link.split_once('#').expect("a code").1 }).to_string();
    for (header, value, status) in [
        ("Host", format!("evil.example:{port}"), 421),
        ("Host", format!("localhost:{port}"), 421),
        ("Host", "127.0.0.1".to_owned(), 421),
        ("Origin", "https://evil.example".to_owned(), 403),
        ("Origin", format!("http://127.0.0.1:{}", port ^ 1), 403),
        ("Origin", "null".to_owned(), 403),
        ("Sec-Fetch-Site", "cross-site".to_owned(), 403),
        ("Sec-Fetch-Site", "same-site".to_owned(), 403),
    ] {
        for (method, path) in ALL.into_iter().chain([("POST", "/api/key")]) {
            let body = if path == "/api/key" { &code } else { "{}" };
            let headers = [("Authorization", bearer.as_str()), (header, &value)];
            let answer = request(setup.address, method, path, &headers, body);
            assert_eq!(answer.status, status, "{method} {path} with {header}: {value}");
            let allows = |(name, _): &&(String, String)| name.starts_with("access-control-");
            assert_eq!(answer.headers.iter().find(allows), None);
        }
        if header == "Host" {
            assert_eq!(request(setup.address, "GET", "/", &[(header, &value)], "").status, 421);
        }
    }
    // What a browser asks before it sends JSON or a key for another website.
    let headers = [
        ("Origin", "https://evil.example"),
        ("Access-Control-Request-Method", "POST"),
        ("Access-Control-Request-Headers", "authorization,content-type"),
    ];
    let answer = request(setup.address, "OPTIONS", "/api/sessions", &headers, "");
    assert_eq!(answer.status, 403);
    // What it sends without asking.
    for kind in ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data"] {
        let headers = [("Content-Type", kind), ("Origin", &own)];
        assert_eq!(request(setup.address, "POST", "/api/key", &headers, &code).status, 415);
    }
    assert_eq!((setup.fake.views(), setup.fake.stops()), (0, 0));
    // The code was not used up by all that.
    assert_eq!(request(setup.address, "POST", "/api/key", &[], &code).status, 200);
    assert_eq!(request(setup.address, "POST", "/api/key", &[], &code).status, 403);
}

#[test]
fn nonsense_does_no_harm() {
    let setup = Setup::new("nonsense");
    let key = setup.key();
    let (_view, number) = setup.open(&key, false);
    for (path, body, status) in [
        (format!("views/{number}/input"), r#"{"typed":[{"fly":1}]}"#, 400),
        (format!("views/{number}/input"), "{", 400),
        (format!("views/{number}/size"), r#"{"rows":-1,"cols":70000}"#, 400),
        (format!("views/{number}/answer"), r#"{"question":1,"key":"yy"}"#, 400),
        ("views/99999999999999999999/size".to_owned(), "{}", 410),
        ("views/7/size".to_owned(), "{}", 410),
        ("views/x/size".to_owned(), "{}", 410),
        ("sessions/../view".to_owned(), "{}", 400),
        ("sessions/000000/stop".to_owned(), "{}", 404),
        ("sessions/%2e%2e/stop".to_owned(), "{}", 404),
        ("sessions".to_owned(), "{}", 405),
        ("views/1/fly".to_owned(), "{}", 404),
    ] {
        let bearer = format!("Bearer {key}");
        let answer = request(
            setup.address,
            "POST",
            &format!("/api/{path}"),
            &[("Authorization", &bearer)],
            body,
        );
        assert_eq!(answer.status, status, "{path}: {body}");
    }
    // More than there is room for.
    let long = json!({ "typed": [{ "text": "x".repeat(3 << 20) }] });
    assert_eq!(
        setup.ask(&key, &format!("views/{number}/input"), Some(&long)).status,
        413
    );
    for raw in [
        "GET / HTTP/1.1\r\n\r\n".to_owned(),
        format!(
            "GET / HTTP/1.1\r\nHost: {0}\r\nHost: evil.example\r\n\r\n",
            setup.address
        ),
        format!(
            "GET /{} HTTP/1.1\r\nHost: {}\r\n\r\n",
            "x".repeat(1 << 20),
            setup.address
        ),
        "\x16\x03\x01\x02\x00".to_owned(),
        "\0".repeat(1000),
    ] {
        let status = send(setup.address, raw.as_bytes()).map(|answer| answer.status);
        assert!(status.is_none_or(|status| status >= 400), "{status:?}");
    }
    assert_eq!(setup.type_in(&key, number, &json!([{"text": "a"}])), 200);
    wait_for("it goes on", || setup.fake.typed() == "a");
}

#[test]
fn the_list_and_the_log_are_text_without_secrets() {
    let setup = Setup::new("list");
    let key = setup.key();
    let list = setup.ask(&key, "sessions", None).text();
    assert!(!list.contains("hunter2"), "{list}");
    let list: Value = serde_json::from_str(&list).expect("JSON");
    let want = json!([{
        "name": NAME, "label": LABEL, "agent": "claude", "state": "detached", "opens": true, "attached": false, "questions": 0,
        "since": "1m", "cpu": null, "memory": null, "repository": "/home/jane/<b>app\\u{202e}",
    }]);
    assert_eq!(list, want);
    assert_eq!(setup.fake.views(), 0, "to look at the list takes nothing from anybody");

    let request = r#""event":"request","id":1,"method":"GET","scheme":"https","host":"a.example","path":"/\u001b[2J\u202e<b>","decision":"deny","reason":"no""#;
    let allowed = r#""event":"dns","name":"b.example","type":"A","answer":"proxy""#;
    setup.write_log(NAME, &[request, allowed]);
    let lines = |path: &str| {
        let log = setup.ask(&key, path, None).json();
        let lines = log["lines"].as_array().expect("lines").clone();
        lines
            .iter()
            .map(|line| line.as_str().expect("a line").to_owned())
            .collect::<Vec<_>>()
    };
    let all = lines("sessions/3f9a2c/log");
    assert_eq!(all.len(), 5, "{all:#?}");
    assert!(all[1].contains("https://a.example/%1B[2J%E2%80%AE<b>"), "{all:#?}");
    assert_eq!(lines("sessions/3f9a2c/log?denied").len(), 4);
    let many: Vec<_> = (0..2500).map(|_| allowed).collect();
    setup.write_log("aaaaaa", &many);
    let log = setup.ask(&key, "sessions/aaaaaa/log", None).json();
    assert_eq!(log["lines"].as_array().map(Vec::len), Some(2000));
    assert_eq!(log["left_out"], 503);
    setup.write_words("aaaaaa", "1 commit on the branch\n");
    assert_eq!(
        setup.ask(&key, "sessions/aaaaaa/words", None).json(),
        "1 commit on the branch\n"
    );
    assert_eq!(setup.ask(&key, "sessions/bbbbbb/words", None).json(), Value::Null);
    assert_eq!(setup.ask(&key, "sessions/bbbbbb/log", None).status, 502);

    assert_eq!(setup.ask(&key, "sessions/3f9a2c/stop", Some(&json!({}))).status, 200);
    wait_for("it is stopped", || setup.fake.stops() == 1);
}

#[test]
fn a_session_is_shown_in_one_place() {
    let setup = Setup::new("one");
    let key = setup.key();
    setup.fake.set_elsewhere(true);
    let path = format!("sessions/{NAME}/view");
    assert_eq!(setup.ask(&key, &path, Some(&open(24, 80, false))).status, 409);
    assert_eq!(setup.fake.views(), 0);
    let (mut first, number) = setup.open(&key, true);
    setup.fake.output("hello \x1b[31m<b>\x1b[0m\x1b]52;c;aGk=\x07");
    let line = first.until("text", |line| line["screen"]["rows"][0][1][0]["text"] == "hello ");
    let red = json!({"text": "<b>", "width": 3, "color": 1});
    assert_eq!(line["screen"]["rows"][0][1][1], red);
    assert!(!line.to_string().contains("aGk"), "{line}");

    // The program wants to know whether anybody looks at it, but only later than the page has said so.
    assert_eq!(setup.type_in(&key, number, &json!([{"focus": true}])), 200);
    setup.fake.output("\x1b[?1004h");
    wait_for("it knows", || setup.fake.take_typed() == r"\x1b[I");

    assert_eq!(
        setup.type_in(&key, number, &json!([{"text": "a"}, {"key": {"key": "ArrowUp"}}])),
        200
    );
    wait_for("the keys are there", || setup.fake.typed() == r"a\x1b[A");
    let size = json!({"rows": 30, "cols": 90});
    assert_eq!(
        setup.ask(&key, &format!("views/{number}/size"), Some(&size)).status,
        200
    );
    wait_for("the size is there", || {
        setup.fake.controls("resize") == [json!({"control": "resize", "size": size})]
    });

    // Somebody else takes it: another browser here, or `moat attach`.
    setup.fake.set_elsewhere(false);
    let (mut second, other) = setup.open(&setup.key(), true);
    let end = first.until("end", |line| !line["end"].is_null());
    assert_eq!(end["end"]["how"], "displaced");
    assert_eq!(first.line(), None);
    wait_for("the number is gone", || {
        setup.type_in(&key, number, &json!([{"text": "b"}])) == 410
    });
    assert_eq!(setup.type_in(&key, other, &json!([{"text": "c"}])), 200);
    wait_for("the key is there", || setup.fake.typed() == r"a\x1b[Ac");

    // The end of a session, and what it says about the work.
    setup.fake.event(&json!({"event": "ended"}));
    setup.fake.event(&json!({"event": "say", "text": "1 commit\nmore"}));
    setup.fake.exit(3);
    let mut words = Vec::new();
    let end = loop {
        let line = second.line().expect("a line");
        words.extend(line["words"].as_array().cloned().unwrap_or_default());
        if !line["end"].is_null() {
            break line;
        }
    };
    assert_eq!(words, ["1 commit", "more"]);
    assert_eq!(end["end"], json!({"how": "over", "code": 3}));
}

#[test]
fn a_question_gets_an_answer_from_the_page() {
    let setup = Setup::new("question");
    let key = setup.key();
    let (mut view, number) = setup.open(&key, false);
    setup.fake.ask(7, 70, "docs.rs", "https://docs.rs/<b>");
    let line = view.until("question", |line| !line["question"].is_null());
    let (question, open) = (&line["question"][0], &line["question"][1]);
    assert_eq!((question["name"].as_str(), open.as_u64()), (Some("docs.rs"), Some(1)));
    assert_eq!(question["url"], "https://docs.rs/<b>");
    let say = |request: u64, key_: &str| {
        let body = json!({"question": 7, "request": request, "key": key_});
        setup.ask(&key, &format!("views/{number}/answer"), Some(&body)).json()["counts"].clone()
    };
    assert_eq!(say(70, "y"), false, "too early");
    std::thread::sleep(Duration::from_millis(600));
    // This one would write a file.
    assert_eq!(say(70, "p"), false);
    assert_eq!(say(71, "y"), false);
    // Now it is another request, which nobody has seen yet.
    setup.fake.ask(7, 71, "docs.rs", "https://docs.rs/other");
    view.until("question", |line| line["question"][0]["request"] == 71);
    assert_eq!(say(70, "y"), false);
    assert_eq!(say(71, "y"), false);
    assert!(setup.fake.controls("answer").is_empty());
    assert_eq!(say(71, "n"), true, "a no is about the question");
    let answer = json!({"control": "answer", "question": 7, "request": 71, "answer": "deny"});
    wait_for("the answer is there", || {
        setup.fake.controls("answer") == [answer.clone()]
    });
    view.until("no question", |line| line.get("question") == Some(&Value::Null));
}

#[test]
fn a_browser_that_goes_away_leaves_the_session() {
    let setup = Setup::new("gone");
    let key = setup.key();
    // There is one session, so each one displaces the one before, and its room is free again.
    let mut last = setup.open(&key, true).0;
    for _ in 0..8 {
        let next = setup.open(&key, true).0;
        last.until("end", |line| !line["end"].is_null());
        assert_eq!(last.line(), None);
        last = next;
    }
    drop(last);
    wait_for("nobody sees it", || !setup.fake.is_seen());
    setup.open(&key, false);
    // The other way round: nothing says why, so the page finds out for itself.
    wait_for("nobody sees it", || !setup.fake.is_seen());
    let (mut view, _) = setup.open(&key, false);
    setup.fake.cut();
    assert_eq!(view.until("end", |line| !line["end"].is_null())["end"]["how"], "lost");
}

/// Another user of the machine can connect, too, as often as they like.
#[test]
fn connections_without_a_key_keep_nobody_out() {
    let setup = Setup::new("flood");
    let key = setup.key();
    let (mut view, _) = setup.open(&key, false);
    let get = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", setup.address);
    let mut flood = Vec::new();
    for _ in 0..200 {
        let mut stream = TcpStream::connect(setup.address).expect("connect");
        stream.write_all(get.as_bytes()).expect("write");
        flood.push(stream);
    }
    assert_eq!(setup.ask(&key, "sessions", None).status, 200);
    // The one that was there before is not in the way, but goes on.
    setup.fake.output("still here");
    view.until("text", |line| line.to_string().contains("still here"));
    let first = &mut flood[0];
    first.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut all = Vec::new();
    // Reset or closed.
    let end = first.read_to_end(&mut all).map_err(|e| e.kind());
    assert!(
        end.is_ok() || end == Err(std::io::ErrorKind::ConnectionReset),
        "{end:?}"
    );
}

/// For example a tab that the browser has stopped. The agent goes on, and so does everybody else.
#[test]
fn a_browser_that_takes_nothing_loses_the_session() {
    let setup = Setup::new("stuck");
    let key = setup.key();
    let body = open(500, 1000, true).to_string();
    let bearer = format!("Bearer {key}");
    let mut stream = TcpStream::connect(setup.address).expect("connect");
    let head = format!(
        "POST /api/sessions/{NAME}/view HTTP/1.1\r\nHost: {}\r\nAuthorization: {bearer}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        setup.address,
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write");
    stream.read_exact(&mut [0; 20]).expect("read");
    let start = Instant::now();
    let mut color = 0_u8;
    while setup.fake.is_seen() {
        assert!(start.elapsed() < Duration::from_secs(40), "it still has the session");
        // Many cells that all look different, again and again.
        color = color.wrapping_add(1);
        let cells: String = (0..2000_u32)
            .map(|at| format!("\x1b[38;5;{}m#", (at + u32::from(color)) % 256))
            .collect();
        setup.fake.output(format!("\x1b[H{}", cells.repeat(20)));
    }
    assert!(
        start.elapsed() > Duration::from_secs(5),
        "too impatient: {:?}",
        start.elapsed()
    );
    assert_eq!(setup.ask(&key, "sessions", None).status, 200);
}
