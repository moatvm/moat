//! The sessions that are shown in a browser at the moment.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use moatvm_session::remote::{Cursor, End, Look, Picture, Remote, Run, Words};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

/// Each view keeps a connection, and a browser makes only about six to one server, for all its tabs together. The
/// others are for keys, answers and the list.
pub const MAX_VIEWS: usize = 4;
/// How long a browser may take nothing before the session goes on without it. As for any terminal.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// The least time between two pictures. What the agent draws in between is seen only in the next one.
const FRAME: Duration = Duration::from_millis(20);
/// Something is sent at least this often. Otherwise nobody would notice that a browser is gone.
const SIGN: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Views {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    last: u64,
    /// `None` as long as the session has not answered.
    open: HashMap<u64, Option<Arc<Remote>>>,
}

/// A view, or room for one. It ends when this is dropped.
pub struct Slot {
    views: Arc<Views>,
    pub number: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.views.lock().open.remove(&self.number);
    }
}

impl Views {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` if there are too many.
    pub fn reserve(self: &Arc<Self>) -> Option<Slot> {
        let mut inner = self.lock();
        if inner.open.len() >= MAX_VIEWS {
            return None;
        }
        inner.last += 1;
        let number = inner.last;
        inner.open.insert(number, None);
        drop(inner);
        Some(Slot {
            views: Arc::clone(self),
            number,
        })
    }

    pub fn get(&self, number: u64) -> Option<Arc<Remote>> {
        self.lock().open.get(&number)?.clone()
    }
}

/// Shows the session in the answer to a request, until it ends, somebody else takes it or the browser goes.
pub fn show(slot: Slot, remote: Remote) -> mpsc::Receiver<Bytes> {
    let remote = Arc::new(remote);
    slot.views.lock().open.insert(slot.number, Some(Arc::clone(&remote)));
    // One at a time: what the browser has not taken yet is not replaced by something newer.
    let (to, from) = mpsc::channel(1);
    tokio::spawn(async move {
        let _ = send(&slot, &remote, &to).await;
    });
    from
}

/// Returns `None` if the browser is gone.
async fn send(slot: &Slot, remote: &Remote, to: &mpsc::Sender<Bytes>) -> Option<()> {
    let give = async |line: Vec<u8>| timeout(PATIENCE, to.send(line.into())).await.ok()?.ok();
    give(line(&First { view: slot.number })).await?;
    let mut last = None;
    loop {
        let look = remote.look();
        let is_end = look.end.is_some();
        if let Some(news) = News::new(last.as_ref(), &look) {
            give(line(&news)).await?;
        }
        if is_end {
            return Some(());
        }
        last = Some(look);
        sleep(FRAME).await;
        tokio::select! {
            () = remote.changed() => {}
            () = to.closed() => return None,
            () = sleep(SIGN) => give(b"\n".to_vec()).await?,
        }
    }
}

fn line(news: &impl Serialize) -> Vec<u8> {
    // It fails only for things that are not in here, such as a map with keys that are no text.
    let mut line = serde_json::to_vec(news).unwrap_or_default();
    line.push(b'\n');
    line
}

/// The first line: which number the page has to use for this view.
#[derive(Serialize)]
struct First {
    view: u64,
}

/// What has changed since the last line.
#[derive(Debug, Serialize)]
struct News<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    screen: Option<Screen<'a>>,
    /// The first question and how many there are, `null` if there is none any more.
    #[serde(skip_serializing_if = "Option::is_none")]
    question: Option<Option<&'a (Words, usize)>>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    words: &'a [String],
    has_terminal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    end: Option<Ended<'a>>,
}

#[derive(Debug, Serialize)]
struct Screen<'a> {
    size: (u16, u16),
    /// The rows that are different, and their numbers.
    rows: Vec<(usize, &'a [Run])>,
    cursor: Option<Cursor>,
    above: usize,
    below: usize,
    mouse: Option<u16>,
    reverse: bool,
    alternate: bool,
}

#[derive(Debug, Serialize)]
#[serde(tag = "how", rename_all = "snake_case")]
enum Ended<'a> {
    Over { code: u8 },
    Displaced { why: &'a str },
    Lost,
}

impl<'a> News<'a> {
    /// `None` if nothing has changed.
    fn new(last: Option<&Look>, look: &'a Look) -> Option<Self> {
        let is_new = last.is_none_or(|last| {
            last.picture != look.picture
                || last.question != look.question
                || !look.words.is_empty()
                || last.has_terminal != look.has_terminal
                || look.end.is_some()
        });
        is_new.then(|| Self {
            screen: Screen::new(last.map(|last| &last.picture), &look.picture),
            question: last
                .is_none_or(|last| last.question != look.question)
                .then_some(look.question.as_ref()),
            words: &look.words,
            has_terminal: look.has_terminal,
            end: look.end.as_ref().map(|end| match end {
                End::Over(code) => Ended::Over { code: *code },
                End::Displaced(why) => Ended::Displaced { why },
                End::Lost => Ended::Lost,
            }),
        })
    }
}

impl<'a> Screen<'a> {
    fn new(last: Option<&Picture>, picture: &'a Picture) -> Option<Self> {
        if last == Some(picture) {
            return None;
        }
        // The page begins again with another size.
        let last = last.filter(|last| last.size == picture.size);
        let rows = picture.rows.iter().enumerate();
        Some(Self {
            size: (picture.size.rows, picture.size.cols),
            rows: rows
                .filter(|(at, row)| last.is_none_or(|last| last.rows.get(*at) != Some(row)))
                .map(|(at, row)| (at, row.as_slice()))
                .collect(),
            cursor: picture.cursor,
            above: picture.above,
            below: picture.below,
            mouse: picture.mouse,
            reverse: picture.reverse,
            alternate: picture.alternate,
        })
    }
}

#[cfg(test)]
mod tests {
    use moatvm_proto::WinSize;

    use super::*;

    fn look(rows: &[&str]) -> Look {
        let run = |text: &&str| Run {
            text: (*text).to_owned(),
            width: text.len(),
            color: None,
            behind: Some(3),
            style: 0,
        };
        Look {
            picture: Picture {
                size: WinSize { rows: 2, cols: 80 },
                rows: rows.iter().map(|text| vec![run(text)]).collect(),
                cursor: None,
                above: 0,
                below: 0,
                mouse: None,
                reverse: false,
                alternate: false,
            },
            question: None,
            words: Vec::new(),
            has_terminal: true,
            end: None,
        }
    }

    fn news(last: Option<&Look>, look: &Look) -> String {
        let news = News::new(last, look);
        news.map_or_default(|news| String::from_utf8(line(&news)).expect("text"))
    }

    #[test]
    fn only_what_has_changed_is_sent() {
        let first = look(&["a", "<b>"]);
        let row = |text: &str| format!(r#"[{{"text":"{text}","width":{},"behind":3}}]"#, text.len());
        let rest = r#""cursor":null,"above":0,"below":0,"mouse":null,"reverse":false,"alternate":false}"#;
        assert_eq!(
            news(None, &first),
            format!(
                r#"{{"screen":{{"size":[2,80],"rows":[[0,{}],[1,{}]],{rest},"question":null,"has_terminal":true}}"#,
                row("a"),
                row("<b>")
            ) + "\n"
        );
        assert_eq!(news(Some(&first), &first), "");
        assert_eq!(
            news(Some(&first), &look(&["a", "c"])),
            format!(
                r#"{{"screen":{{"size":[2,80],"rows":[[1,{}]],{rest},"has_terminal":true}}"#,
                row("c")
            ) + "\n"
        );
        let mut larger = first.clone();
        larger.picture.size.cols = 81;
        assert!(news(Some(&first), &larger).contains(r#""rows":[[0,"#));
        let end = Look {
            words: vec!["bye".to_owned()],
            has_terminal: false,
            end: Some(End::Over(3)),
            ..first.clone()
        };
        assert_eq!(
            news(Some(&first), &end),
            "{\"words\":[\"bye\"],\"has_terminal\":false,\"end\":{\"how\":\"over\",\"code\":3}}\n"
        );
    }

    #[test]
    fn there_is_room_for_only_so_many() {
        let views = Arc::new(Views::default());
        let mut slots: Vec<_> = (0..MAX_VIEWS).map(|_| views.reserve().expect("room")).collect();
        assert!(views.reserve().is_none());
        let number = slots.pop().expect("a slot").number;
        // A number is never used again, so nobody types into the view of somebody else.
        assert_ne!(views.reserve().expect("room").number, number);
        assert!(views.get(number).is_none());
    }
}
