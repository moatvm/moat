//! The server: which requests there are, and who may send them.

use std::convert::Infallible;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use moatvm_proto::WinSize;
use moatvm_session::Error;
use moatvm_session::remote::Typed;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::access::{Access, Refusal};
use crate::connections::{Connection, Connections};
use crate::page;
use crate::sessions::{self, Usages};
use crate::views::{self, MAX_VIEWS, Views};

/// How long a request may take to arrive, a connection may do nothing, and one without a key may last.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });
/// How large a request can be. The large one is for what is pasted.
const MAX_BODY: usize = 4 << 10;
const MAX_INPUT: usize = 2 << 20;

/// Says with every answer to somebody with a key that it is still this server.
const PROOF: HeaderName = HeaderName::from_static("moat-proof");

/// Everything the server needs.
pub struct Web {
    /// Where the sessions are.
    state: PathBuf,
    access: Access,
    views: Arc<Views>,
    connections: Connections,
    usages: Usages,
    /// Called when somebody has used a link.
    signed_in: Box<dyn Fn() + Send + Sync>,
}

impl Web {
    /// `port` is the one that the server listens at.
    pub fn new(state: PathBuf, port: u16, signed_in: impl Fn() + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            state,
            access: Access::new(port),
            views: Arc::default(),
            connections: Connections::default(),
            usages: Usages::default(),
            signed_in: Box::new(signed_in),
        })
    }

    pub fn access(&self) -> &Access {
        &self.access
    }
}

/// Answers whoever connects, for as long as the process runs.
pub async fn serve(listener: TcpListener, web: Arc<Web>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // Such as too many open files. That can pass.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Keys are short, and nobody wants to wait for them.
        let _ = stream.set_nodelay(true);
        let web = Arc::clone(&web);
        tokio::spawn(async move {
            let connection = web.connections.add();
            let service = service_fn(|request| {
                let (web, connection) = (Arc::clone(&web), Arc::clone(&connection));
                async move { Ok::<_, Infallible>(web.answer(request, &connection).await) }
            });
            let mut http = http1::Builder::new();
            http.timer(TokioTimer::new()).header_read_timeout(PATIENCE);
            tokio::select! {
                // It fails when the browser goes away.
                _ = http.serve_connection(TokioIo::new(stream), service) => {}
                () = web.connections.until_closed(&connection, PATIENCE) => {}
            }
            web.connections.remove(&connection);
        });
    }
}

/// An answer: something short, or lines as they come.
enum Content {
    Whole(Option<Bytes>),
    Lines(mpsc::Receiver<Bytes>),
}

impl Body for Content {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Whole(bytes) => Poll::Ready(bytes.take().map(|bytes| Ok(Frame::data(bytes)))),
            Self::Lines(lines) => lines
                .poll_recv(context)
                .map(|bytes| bytes.map(|bytes| Ok(Frame::data(bytes)))),
        }
    }
}

type Answer = Response<Content>;

/// Why there is no answer: a status and something for the user.
struct Failure(StatusCode, String);

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        // The text is made for a terminal, so nothing in it does any harm.
        Self(StatusCode::BAD_GATEWAY, error.to_string())
    }
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        let (status, why) = match refusal {
            Refusal::Host => (StatusCode::MISDIRECTED_REQUEST, "this server has another address"),
            Refusal::Site => (StatusCode::FORBIDDEN, "only the page itself may ask this"),
            Refusal::Key => (
                StatusCode::UNAUTHORIZED,
                "this browser has no key. moat web prints a link",
            ),
        };
        Self(status, why.to_owned())
    }
}

fn failure<T>(status: StatusCode, why: &str) -> Result<T, Failure> {
    Err(Failure(status, why.to_owned()))
}

fn respond(status: StatusCode, kind: &'static str, content: Content) -> Answer {
    let mut answer = Response::new(content);
    *answer.status_mut() = status;
    answer
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    answer
}

fn json(status: StatusCode, value: &impl Serialize) -> Answer {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    respond(status, "application/json", Content::Whole(Some(bytes.into())))
}

#[derive(Deserialize)]
struct Code {
    code: String,
}

#[derive(Deserialize)]
struct Open {
    size: WinSize,
    /// Also if the session is shown somewhere else.
    take: bool,
}

#[derive(Deserialize)]
struct Input {
    typed: Vec<Typed>,
}

#[derive(Deserialize)]
struct Said {
    question: u64,
    request: Option<u64>,
    key: char,
}

/// An error, as the page gets it.
#[derive(Serialize)]
struct Problem<'a> {
    error: &'a str,
}

#[derive(Serialize)]
struct Counts {
    counts: bool,
}

#[derive(Serialize)]
struct Done {}

impl Web {
    async fn answer(self: Arc<Self>, request: Request<Incoming>, connection: &Arc<Connection>) -> Answer {
        let proof = self.access.check_key(request.headers()).ok();
        let mut answer = match self.handle(request, connection).await {
            Ok(answer) => answer,
            Err(Failure(status, error)) => json(status, &Problem { error: &error }),
        };
        page::protect(answer.headers_mut());
        if let Some(proof) = proof.and_then(|proof| proof.parse().ok()) {
            answer.headers_mut().insert(PROOF, proof);
        }
        answer
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        connection: &Arc<Connection>,
    ) -> Result<Answer, Failure> {
        let headers = request.headers();
        self.access.check_host(headers)?;
        let (method, path) = (request.method().clone(), request.uri().path().to_owned());
        let Some(path) = path.strip_prefix("/api/") else {
            let Some((text, kind)) = page::file(&path) else {
                return failure(StatusCode::NOT_FOUND, "there is nothing here");
            };
            return match method {
                Method::GET => Ok(respond(StatusCode::OK, kind, Content::Whole(Some(text.into())))),
                _ => Ok(not_allowed("GET")),
            };
        };
        self.access.check_site(headers)?;
        if path != "key" {
            self.access.check_key(headers)?;
            self.connections.know(connection);
        }
        let parts: Vec<_> = path.split('/').collect();
        let wanted = match parts.as_slice() {
            ["sessions"] | ["sessions", _, "log" | "words"] => Method::GET,
            ["key"] | ["sessions", _, "stop" | "view"] | ["views", _, "input" | "size" | "answer"] => Method::POST,
            _ => return failure(StatusCode::NOT_FOUND, "there is nothing here"),
        };
        if method != wanted {
            return Ok(not_allowed(if wanted == Method::GET { "GET" } else { "POST" }));
        }
        match parts.as_slice() {
            ["key"] => {
                let Code { code } = read(request, MAX_BODY).await?;
                let failed = |_| {
                    Failure(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "there is no random number".to_owned(),
                    )
                };
                let Some(key) = self.access.key(&code).map_err(failed)? else {
                    return failure(StatusCode::FORBIDDEN, "the link was used already, or it is too old");
                };
                self.connections.know(connection);
                (self.signed_in)();
                Ok(json(StatusCode::OK, &key))
            }
            ["sessions"] => self.blocking(|web| Ok(sessions::list(&web.state, &web.usages))).await,
            ["sessions", name, "log"] => {
                let (name, denied) = ((*name).to_owned(), request.uri().query() == Some("denied"));
                self.blocking(move |web| Ok(sessions::log(&web.state, &name, denied)?))
                    .await
            }
            ["sessions", name, "words"] => {
                let name = (*name).to_owned();
                self.blocking(move |web| Ok(sessions::words(&web.state, &name))).await
            }
            ["sessions", name, "stop"] => {
                let name = (*name).to_owned();
                let _: serde::de::IgnoredAny = read(request, MAX_BODY).await?;
                self.blocking(move |web| {
                    web.running(&name)?.stop_soon()?;
                    Ok(Done {})
                })
                .await
            }
            ["sessions", name, "view"] => {
                let name = (*name).to_owned();
                self.view(name, read(request, MAX_BODY).await?).await
            }
            ["views", number, action] => {
                let view = number.parse().ok().and_then(|number| self.views.get(number));
                let Some(view) = view else {
                    return failure(StatusCode::GONE, "the session is not shown here any more");
                };
                match *action {
                    "input" => {
                        let Input { typed } = read(request, MAX_INPUT).await?;
                        // One after the other, and nothing after something that was lost.
                        if !typed.iter().all(|typed| view.type_in(typed)) {
                            return failure(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "the agent takes no input at the moment",
                            );
                        }
                        Ok(json(StatusCode::OK, &Done {}))
                    }
                    "size" => {
                        view.resize(read(request, MAX_BODY).await?);
                        Ok(json(StatusCode::OK, &Done {}))
                    }
                    _ => {
                        let Said { question, request, key } = read(request, MAX_BODY).await?;
                        let counts = view.answer(question, request, key);
                        Ok(json(StatusCode::OK, &Counts { counts }))
                    }
                }
            }
            _ => failure(StatusCode::NOT_FOUND, "there is nothing here"),
        }
    }

    /// Runs something that waits for a session or a disk.
    async fn blocking<T: Serialize + Send + 'static>(
        self: Arc<Self>,
        run: impl FnOnce(&Self) -> Result<T, Failure> + Send + 'static,
    ) -> Result<Answer, Failure> {
        Ok(json(StatusCode::OK, &wait_for(move || run(&self)).await?))
    }

    fn running(&self, name: &str) -> Result<moatvm_session::client::Running, Failure> {
        sessions::running(&self.state, name).ok_or_else(|| {
            let why = "this session does not run any more";
            Failure(StatusCode::NOT_FOUND, why.to_owned())
        })
    }

    async fn view(self: Arc<Self>, name: String, Open { size, take }: Open) -> Result<Answer, Failure> {
        let Some(slot) = self.views.reserve() else {
            let why = format!("{MAX_VIEWS} sessions are open in browsers already. Leave one of them first");
            return Err(Failure(StatusCode::TOO_MANY_REQUESTS, why));
        };
        let remote = wait_for(move || Ok(self.running(&name)?.show(size, take)?)).await?;
        let Some(remote) = remote else {
            return failure(StatusCode::CONFLICT, "the session is shown somewhere else");
        };
        let lines = Content::Lines(views::show(slot, remote));
        Ok(respond(StatusCode::OK, "application/x-ndjson", lines))
    }
}

async fn wait_for<T: Send + 'static>(run: impl FnOnce() -> Result<T, Failure> + Send + 'static) -> Result<T, Failure> {
    let broken = |_| Failure(StatusCode::INTERNAL_SERVER_ERROR, "moat-web has failed".to_owned());
    spawn_blocking(run).await.map_err(broken)?
}

fn not_allowed(method: &'static str) -> Answer {
    let mut answer = json(
        StatusCode::METHOD_NOT_ALLOWED,
        &Problem {
            error: "not in this way",
        },
    );
    answer.headers_mut().insert(ALLOW, HeaderValue::from_static(method));
    answer
}

/// Reads what a request brings. Only what says that it is JSON is taken: a browser asks this server before it sends that
/// for another website, and never gets a yes.
async fn read<T: DeserializeOwned>(request: Request<Incoming>, limit: usize) -> Result<T, Failure> {
    if request.headers().get(CONTENT_TYPE).map(HeaderValue::as_bytes) != Some(b"application/json") {
        return failure(StatusCode::UNSUPPORTED_MEDIA_TYPE, "this is not JSON");
    }
    let body = Limited::new(request.into_body(), limit).collect();
    let Ok(body) = timeout(PATIENCE, body).await else {
        return failure(StatusCode::REQUEST_TIMEOUT, "the request took too long");
    };
    let Ok(body) = body else {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, "this is too much at once");
    };
    let malformed = |_| Failure(StatusCode::BAD_REQUEST, "the request makes no sense".to_owned());
    serde_json::from_slice(&body.to_bytes()).map_err(malformed)
}
