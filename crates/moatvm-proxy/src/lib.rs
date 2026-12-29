//! The policy proxy of a session, the only way out of the VM.
//!
//! It terminates TLS with a certificate authority made for the session, decides about every request by the policy, puts
//! in the credentials the VM only has placeholders for, and opens its own verified connection to the destination. The
//! design is in `docs/proxy.md`.
//!
//! Everything a guest sends is hostile. Three rules hold throughout: the address the guest connected to means nothing,
//! only the name in SNI and `Host` counts; what is allowed is written to the log before it happens; and errors for the
//! guest and the log never contain a credential.

mod ask;
mod body;
mod ca;
mod guard;
mod limit;
mod messages;
mod replay;
mod responses;
mod secret;
mod upstream;

use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::{Body as _, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri, server};
use hyper_util::rt::{TokioIo, TokioTimer};
use moatvm_log::{Event, Log};
use moatvm_net::Listener;
use moatvm_policy::{Body, Credentials, Decision, Grant, HostName, Mode, Policy, RequestPath, Source};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;

use crate::ask::{Destination, Shown, Subject, Verdict};
use crate::body::{Checked, Exchange, FromGuest, RequestBody, ResponseBody, Sending, Watched};
use crate::ca::SessionCa;
use crate::limit::{Allowed, Budget, Budgets, head_size};
use crate::replay::Replay;
use crate::secret::Secrets;
use crate::upstream::{Connection, Failure, Upstream};

pub use ask::{About, Answer, Question, Questions};
pub use secret::Secret;

/// What no request comes near. Whoever announces more only wants a limit to overflow.
const MAX_SIZE: u64 = 1 << 40;

/// Connections of the guest at a time, on each listener. More have to wait.
const MAX_CONNECTIONS: usize = 512;
/// From the start of a connection to its first byte, and from there to the end of the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// For the head of a request, and between two requests on one connection.
const HEAD_TIMEOUT: Duration = Duration::from_secs(120);
/// The head of a request in bytes. A connection never buffers more than this.
const MAX_HEAD: usize = 64 * 1024;
/// Path and query.
const MAX_TARGET: usize = 8 * 1024;
/// A body that is read before it is sent on. The Messages API takes at most 32 MB, the Responses API more.
const MAX_INSPECTED: usize = 32 * 1024 * 1024;
const INSPECT_TIMEOUT: Duration = Duration::from_secs(120);
/// How many of those there can be at a time, from the first byte until the destination has taken the last one, so that
/// the guest cannot fill the memory of the host.
const MAX_INSPECTIONS: usize = 8;

/// Headers with which a client can ask some servers for another method, path or host than the one the policy saw. For
/// [`remove`].
const OVERRIDES: [&str; 7] = [
    "forwarded",
    "x-forwarded-host",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

/// Headers that are only about one connection (RFC 9110, 7.6.1). For [`remove`].
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Why a proxy could not be made.
#[derive(Debug)]
pub enum Error {
    Certificate(rcgen::Error),
    Tls(rustls::Error),
    /// The system has no trusted certificate authorities, so no destination could be verified.
    NoRoots,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(err) => write!(f, "proxy: making a certificate: {err}"),
            Self::Tls(err) => write!(f, "proxy: TLS: {err}"),
            Self::NoRoots => f.write_str("proxy: the system has no trusted certificate authorities"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Certificate(err) => Some(err),
            Self::Tls(err) => Some(err),
            Self::NoRoots => None,
        }
    }
}

/// The proxy of one session.
pub struct Proxy {
    policy: Arc<Policy>,
    log: Arc<Log>,
    secrets: Secrets,
    ca: SessionCa,
    upstream: Upstream,
    requests: AtomicU64,
    inspections: Arc<Semaphore>,
    budgets: Budgets,
    questions: Option<Arc<Questions>>,
}

/// How the guest reached us, as far as a request can rely on it.
enum Channel {
    /// Over TLS that ended here, with this name in SNI.
    Tls(HostName),
    /// Unencrypted: a redirected connection to port 80, or a client that uses us as its HTTP proxy.
    Plain,
}

/// One connection of the guest with HTTP on it.
struct Session {
    channel: Channel,
    /// The connection to the destination of the last request. HTTP/1.1 has one request at a time.
    upstream: Mutex<Option<Connection>>,
    /// Set by a `CONNECT` that was accepted: what comes next is TLS for this host.
    tunnel: Mutex<Option<(OnUpgrade, HostName)>>,
}

/// A request that goes no further.
#[derive(Debug)]
struct Refusal {
    status: StatusCode,
    reason: String,
}

impl Refusal {
    fn denied(reason: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            reason: reason.into(),
        }
    }

    fn invalid(reason: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            reason: reason.into(),
        }
    }

    fn response(&self) -> Response<ResponseBody> {
        let text = format!("moat: {}\n", self.reason);
        let body = Full::new(Bytes::from(text))
            .map_err(|never| match never {})
            .boxed_unsync();
        let mut response = Response::new(body);
        *response.status_mut() = self.status;
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        headers.insert(HeaderName::from_static("x-moat"), HeaderValue::from_static("refused"));
        response
    }
}

/// A request that may go, as it is sent.
struct Cleared {
    request: Request<RequestBody>,
    /// What has allowed it, for the log.
    reason: String,
    /// Whether it may hold no credentials but the session's.
    sealed: bool,
    /// What the body counts for if its length was not known in advance.
    metered: Option<Arc<Budget>>,
}

/// Where a request goes.
struct Target {
    host: HostName,
    path: RequestPath,
}

impl Proxy {
    /// A proxy with a new certificate authority. It trusts the certificate authorities of the host's system. Without
    /// `questions` nobody can be asked, and what the policy wants to ask about is denied.
    pub fn new(
        policy: Arc<Policy>,
        log: Arc<Log>,
        secrets: Vec<Secret>,
        questions: Option<Arc<Questions>>,
    ) -> Result<Self, Error> {
        Self::with_roots(policy, log, secrets, questions, None)
    }

    fn with_roots(
        policy: Arc<Policy>,
        log: Arc<Log>,
        secrets: Vec<Secret>,
        questions: Option<Arc<Questions>>,
        roots: Option<rustls::RootCertStore>,
    ) -> Result<Self, Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(Self {
            budgets: Budgets::new(Arc::clone(&policy)),
            questions,
            policy,
            log,
            secrets: Secrets(secrets),
            ca: SessionCa::new(Arc::clone(&provider))?,
            upstream: Upstream::new(provider, roots)?,
            requests: AtomicU64::new(0),
            inspections: Arc::new(Semaphore::new(MAX_INSPECTIONS)),
        })
    }

    /// The certificate of the session's certificate authority, for the trust store of the VM.
    pub fn ca_pem(&self) -> &str {
        self.ca.pem()
    }

    /// Serves the guest on `listeners` until the future is dropped.
    ///
    /// All of them take the same: TLS, HTTP, and HTTP for a proxy (`CONNECT` and absolute URLs). The caller makes them,
    /// because they belong into the network of the VM, while the connections to the outside are made where this runs.
    /// **Only the guest may reach them:** whoever does can send requests with the session's credentials.
    pub async fn serve(self, listeners: Vec<impl Listener>) {
        let proxy = Arc::new(self);
        let mut accepting = JoinSet::new();
        for listener in listeners {
            accepting.spawn(Arc::clone(&proxy).accept(listener));
        }
        while accepting.join_next().await.is_some() {}
    }

    async fn accept(self: Arc<Self>, mut listener: impl Listener) {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => match accepted {
                    Ok(stream) => {
                        connections.spawn(Arc::clone(&self).connection(stream));
                    }
                    // For example no file descriptors left. Wait, so that this does not become a busy loop.
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                },
                Some(_) = connections.join_next() => {}
            }
        }
    }

    async fn connection(self: Arc<Self>, stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static) {
        match timeout(HANDSHAKE_TIMEOUT, Replay::new(stream)).await {
            // The type of a TLS handshake record. No HTTP method starts with it.
            Ok(Ok((0x16, stream))) => self.tls(stream, None).await,
            Ok(Ok((_, stream))) => {
                if let Some((upgrade, host)) = Arc::clone(&self).http(stream, Channel::Plain).await
                    && let Ok(upgraded) = upgrade.await
                {
                    self.tls(TokioIo::new(upgraded), Some(host)).await;
                }
            }
            _ => {}
        }
    }

    /// Ends TLS and serves what is in it. `wanted` is the host of the `CONNECT` before it, if there was one.
    async fn tls(
        self: Arc<Self>,
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        wanted: Option<HostName>,
    ) {
        let deny = |host: Option<&HostName>, reason: &str| {
            // If this fails, the log stays failed and lets nothing through any more.
            let _ = self.log.record(&Event::ConnectionDenied {
                host: host.map(HostName::as_str),
                reason,
            });
        };
        let hello = match timeout(HANDSHAKE_TIMEOUT, LazyConfigAcceptor::new(Default::default(), stream)).await {
            Ok(Ok(hello)) => hello,
            Ok(Err(_)) => return deny(wanted.as_ref(), "not a TLS handshake"),
            Err(_) => return,
        };
        let Some(host) = hello.client_hello().server_name().and_then(HostName::parse) else {
            return deny(wanted.as_ref(), "TLS without a host name (SNI)");
        };
        if let Some(wanted) = wanted.filter(|wanted| *wanted != host) {
            return deny(Some(&host), &format!("CONNECT to {wanted}, but SNI for another host"));
        }
        // The request would be denied anyway. This way there is no certificate for every name the guest comes up with.
        if !self.policy.resolves(&host) {
            return deny(Some(&host), "the policy does not allow this host");
        }
        let config = match self.ca.server_config(&host) {
            Ok(config) => config,
            Err(err) => return deny(Some(&host), &err.to_string()),
        };
        match timeout(HANDSHAKE_TIMEOUT, hello.into_stream(config)).await {
            Ok(Ok(stream)) => {
                self.http(stream, Channel::Tls(host)).await;
            }
            Ok(Err(err)) => deny(Some(&host), &format!("TLS handshake: {err}")),
            Err(_) => {}
        }
    }

    /// Serves HTTP/1.1 until the connection ends, or until a `CONNECT` turns it into something else.
    async fn http(
        self: Arc<Self>,
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        channel: Channel,
    ) -> Option<(OnUpgrade, HostName)> {
        let session = Arc::new(Session {
            channel,
            upstream: Mutex::default(),
            tunnel: Mutex::default(),
        });
        let service = service_fn(|request: Request<Incoming>| {
            let request = request.map(FromGuest::new);
            let (proxy, session) = (Arc::clone(&self), Arc::clone(&session));
            async move {
                let ended = request.body().ended();
                let mut response = proxy.answer(&session, request).await;
                if !ended.load(Ordering::Relaxed) {
                    // A guest that waits to be told to send the body will not do so any more. What it sent next on this
                    // connection would be taken for the body.
                    let close = HeaderValue::from_static("close");
                    response.headers_mut().insert(header::CONNECTION, close);
                }
                Ok::<_, Infallible>(response)
            }
        });
        let served = server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEAD_TIMEOUT)
            .max_buf_size(MAX_HEAD)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
        // An error is a guest that went away or sent something that is not HTTP; hyper has answered that.
        served.ok()?;
        session.tunnel.lock().await.take()
    }

    async fn answer(&self, session: &Session, request: Request<FromGuest>) -> Response<ResponseBody> {
        let id = self.requests.fetch_add(1, Ordering::Relaxed) + 1;
        if request.method() == Method::CONNECT {
            return self.tunnel(id, session, request).await;
        }
        let method = request.method().clone();
        let target = target(&session.channel, &request);
        let decided = match &target {
            Ok(target) => self.check(id, session, target, request).await,
            Err(refusal) => Err(Refusal {
                status: refusal.status,
                reason: refusal.reason.clone(),
            }),
        };
        let reason = match &decided {
            Ok(cleared) => cleared.reason.clone(),
            Err(refusal) => refusal.reason.clone(),
        };
        let recorded = self.log.record(&Event::Request {
            id,
            method: method.as_str(),
            scheme: session.channel.scheme(),
            host: match (&target, &session.channel) {
                (Ok(target), _) => Some(target.host.as_str()),
                (Err(_), Channel::Tls(host)) => Some(host.as_str()),
                (Err(_), Channel::Plain) => None,
            },
            path: target.as_ref().ok().map(|target| target.path.as_str()),
            decision: if decided.is_ok() {
                moatvm_log::Decision::Allow
            } else {
                moatvm_log::Decision::Deny
            },
            reason: &reason,
        });
        if recorded.is_err() {
            return log_failed().response();
        }
        match (decided, target) {
            (Ok(cleared), Ok(target)) => self.forward(id, session, target.host, cleared).await,
            (Err(refusal), Ok(target)) => {
                let (scheme, host, path) = (session.channel.scheme(), target.host, target.path.as_str());
                let reason = format!("{method} {scheme}://{host}{path} is denied: {}", refusal.reason);
                Refusal { reason, ..refusal }.response()
            }
            (_, Err(refusal)) => refusal.response(),
        }
    }

    /// Accepts `CONNECT host:443` if the policy could allow something there. What comes through is looked at like any
    /// other TLS connection.
    async fn tunnel(&self, id: u64, session: &Session, mut request: Request<FromGuest>) -> Response<ResponseBody> {
        let host = request
            .uri()
            .authority()
            .and_then(|authority| host_with_port(authority.as_str(), 443, false));
        let refusal = match (&session.channel, &host) {
            (Channel::Tls(_), _) => Some("CONNECT inside of TLS"),
            (Channel::Plain, None) => Some("CONNECT is possible only to a host name and port 443"),
            (Channel::Plain, Some(host)) if !self.policy.resolves(host) => Some("the policy does not allow this host"),
            (Channel::Plain, Some(_)) => None,
        };
        if let Some(reason) = refusal {
            let recorded = self.log.record(&Event::Request {
                id,
                method: "CONNECT",
                scheme: session.channel.scheme(),
                host: host.as_ref().map(HostName::as_str),
                path: None,
                decision: moatvm_log::Decision::Deny,
                reason,
            });
            return if recorded.is_err() {
                log_failed()
            } else {
                Refusal::denied(reason)
            }
            .response();
        }
        // Nothing has been allowed yet, so there is nothing to log: the requests in the tunnel will be.
        if let Some(host) = host {
            *session.tunnel.lock().await = Some((hyper::upgrade::on(&mut request), host));
        }
        Response::new(empty())
    }

    /// Whether requests to `host` may hold no credentials but the session's.
    fn sealed(&self, host: &HostName, grant: &Grant) -> bool {
        self.secrets.has(host) || grant.credentials == Credentials::Sealed
    }

    /// Decides about a request and makes the one that is sent instead.
    async fn check(
        &self,
        id: u64,
        session: &Session,
        target: &Target,
        request: Request<FromGuest>,
    ) -> Result<Cleared, Refusal> {
        let encrypted = matches!(session.channel, Channel::Tls(_));
        let scheme = session.channel.scheme();
        let length = request.body().size_hint().exact();
        let shown = || Shown::new(id, request.method(), scheme, &target.host, request.uri(), length);
        let (grant, allowed, reason) = match self.policy.decide(&moatvm_policy::Request {
            host: &target.host,
            encrypted,
            method: request.method().as_str(),
            path: &target.path,
            query: request.uri().query(),
        }) {
            Decision::Allow(grant) => (grant, Allowed::Policy(grant.by), grant.by.to_string()),
            Decision::Deny(by) => return Err(Refusal::denied(by.to_string())),
            Decision::Ask(by) => {
                let Some(questions) = &self.questions else {
                    return Err(Refusal::denied(format!("{by}; nobody can be asked in this session")));
                };
                let reads = matches!(*request.method(), Method::GET | Method::HEAD) && request.body().is_end_stream();
                let to = Destination {
                    by,
                    host: target.host.clone(),
                    encrypted,
                };
                let how = match questions.ask(Subject::Destination { to, sends: !reads }, shown()).await {
                    Verdict::Allowed(how) => how,
                    Verdict::Denied(why) => return Err(Refusal::denied(why)),
                    Verdict::Extended | Verdict::Counted => {
                        return Err(Refusal::denied("the answer was about something else"));
                    }
                };
                let allowed = match by {
                    Source::Mode => Allowed::User(target.host.clone()),
                    Source::Rule(_) | Source::Preset(_) => Allowed::Policy(by),
                };
                (Grant::as_sent(by), allowed, how.to_owned())
            }
        };
        let shown = shown();

        let (head, body) = request.into_parts();
        let mut headers = head.headers;
        let has_length = headers.contains_key(header::CONTENT_LENGTH);
        remove_hop_by_hop(&mut headers);
        remove(&mut headers, &OVERRIDES);
        remove(&mut headers, &["content-length", "expect"]);
        let sealed = self.sealed(&target.host, &grant);
        if sealed {
            if !encrypted && self.secrets.has(&target.host) {
                return Err(Refusal::denied("credentials for this host are only used over HTTPS"));
            }
            self.secrets.seal(&mut headers, &target.host).map_err(Refusal::denied)?;
        }
        for &(name, value) in grant.headers {
            remove(&mut headers, &[name]);
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }

        let body = match grant.body {
            Body::Any => body.map_err(Into::into).boxed_unsync(),
            Body::None if body.is_end_stream() => empty(),
            Body::None => return Err(Refusal::denied(format!("{}; it may not have a body", grant.by))),
            Body::AnthropicMessages => self.inspect(&headers, body, messages::check).await?,
            Body::OpenAiResponses => self.inspect(&headers, body, responses::check).await?,
        };

        // Set from the body that is sent, so the destination cannot see another length than we do. Without it, hyper
        // would leave out the length of an empty body, which some servers insist on, and the body of a GET in chunks.
        match body.size_hint().exact() {
            Some(0) if !has_length => {}
            Some(length) => {
                headers.insert(header::CONTENT_LENGTH, length.into());
            }
            None => {
                headers.insert(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            }
        }

        let path_and_query = if grant.respell_path {
            let query = head.uri.query().map_or_default(|query| format!("?{query}"));
            format!("{}{query}", target.path.encode())
        } else {
            head.uri.path_and_query().map_or("/", |path| path.as_str()).to_owned()
        };
        let host = HeaderValue::from_str(target.host.as_str()).map_err(|_| Refusal::invalid("invalid host"))?;
        headers.insert(header::HOST, host);
        let mut request = Request::new(body);
        *request.method_mut() = head.method;
        *request.uri_mut() = path_and_query
            .parse::<Uri>()
            .map_err(|_| Refusal::invalid("invalid URL"))?;
        *request.headers_mut() = headers;
        let length = request.body().size_hint().exact();
        let metered = self.count(head_size(&request), length, &allowed, shown).await?;
        Ok(Cleared {
            request,
            reason,
            sealed,
            metered,
        })
    }

    /// Counts a request for the limit of what has `allowed` it. If it does not fit, the user may allow more.
    async fn count(
        &self,
        head: u64,
        length: Option<u64>,
        allowed: &Allowed,
        shown: Shown,
    ) -> Result<Option<Arc<Budget>>, Refusal> {
        let Some(budget) = self.budgets.of(allowed) else {
            return Ok(None);
        };
        let size = head.saturating_add(length.unwrap_or(0));
        if size > MAX_SIZE {
            return Err(Refusal::denied("no request is that large"));
        }
        while !budget.take(size) {
            let asking = self.questions.as_ref().filter(|_| self.policy.mode == Mode::Ask);
            let Some(questions) = asking else {
                return Err(Refusal::denied(budget.reason()));
            };
            let subject = Subject::Upload(Arc::clone(&budget));
            match questions.ask(subject, shown.clone().with_size(size)).await {
                Verdict::Denied(why) => return Err(Refusal::denied(format!("{}: {why}", budget.reason()))),
                Verdict::Counted => break,
                Verdict::Extended | Verdict::Allowed(_) => {}
            }
        }
        Ok(length.is_none().then_some(budget))
    }

    /// Reads a body to the end and checks it before any of it is sent.
    async fn inspect(
        &self,
        headers: &HeaderMap,
        body: FromGuest,
        check: fn(&[u8]) -> Result<(), String>,
    ) -> Result<RequestBody, Refusal> {
        // The destination may look at any of several, and undo a list of them one after the other.
        let is_compressed = headers
            .iter()
            .any(|(name, encoding)| plain(name) == "content-encoding" && encoding != "identity");
        if is_compressed {
            return Err(Refusal::denied(
                "the body is compressed and cannot be checked (Claude Code: set CLAUDE_CODE_GZIP_REQUEST_BODIES=0, \
                 Codex: turn the feature enable_request_compression off)",
            ));
        }
        let permit = Arc::clone(&self.inspections)
            .acquire_owned()
            .await
            .map_err(|_| Refusal::invalid("the proxy is stopping"))?;
        let body = match timeout(INSPECT_TIMEOUT, Limited::new(body, MAX_INSPECTED).collect()).await {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(err)) if err.is::<LengthLimitError>() => {
                return Err(Refusal {
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                    reason: "the body is too long to be checked".into(),
                });
            }
            Ok(Err(_)) | Err(_) => return Err(Refusal::invalid("the body did not arrive")),
        };
        check(&body).map_err(Refusal::denied)?;
        Ok(Checked::new(body, permit).boxed_unsync())
    }

    /// Sends a request that was allowed and passes on the response.
    async fn forward(&self, id: u64, session: &Session, host: HostName, cleared: Cleared) -> Response<ResponseBody> {
        let Cleared {
            request,
            sealed,
            metered,
            ..
        } = cleared;
        let exchange = Arc::new(Exchange::new(Arc::clone(&self.log), id));
        let request = request.map(|inner| {
            let sending = Sending {
                inner,
                exchange: Arc::clone(&exchange),
                budget: metered.clone(),
            };
            sending.boxed_unsync()
        });
        match self.send(session, &host, request).await {
            Ok(response) => {
                exchange.answered(response.status().as_u16());
                let (mut head, body) = response.into_parts();
                remove_hop_by_hop(&mut head.headers);
                // It would offer the client HTTP/3, which cannot get out.
                head.headers.remove(header::ALT_SVC);
                if sealed {
                    // The client would send it back and be refused, because a cookie is a credential.
                    head.headers.remove(header::SET_COOKIE);
                }
                let body = Watched { inner: body, exchange };
                Response::from_parts(head, body.boxed_unsync())
            }
            Err(_)
                if let Some(budget) = &metered
                    && exchange.cut_off.load(Ordering::Relaxed) =>
            {
                Refusal::denied(budget.reason()).response()
            }
            Err(Failure { reason, detail }) => {
                match detail {
                    Some(refused) => exchange.deny(refused),
                    None => exchange.fail(reason.clone()),
                }
                Refusal {
                    status: StatusCode::BAD_GATEWAY,
                    reason,
                }
                .response()
            }
        }
    }

    async fn send(
        &self,
        session: &Session,
        host: &HostName,
        mut request: Request<RequestBody>,
    ) -> Result<Response<Incoming>, Failure> {
        let encrypted = matches!(session.channel, Channel::Tls(_));
        let mut upstream = session.upstream.lock().await;
        // The destination may have closed the connection since the last request. Then the request comes back unsent.
        if let Some(connection) = upstream.as_mut().filter(|connection| connection.host == *host)
            && connection.sender.ready().await.is_ok()
        {
            match connection.sender.try_send_request(request).await {
                Ok(response) => return Ok(response),
                Err(mut err) => match err.take_message() {
                    Some(unsent) => request = unsent,
                    None => return Err(format!("{host}: {}", err.into_error()).into()),
                },
            }
        }
        *upstream = None;
        let connection = upstream.insert(self.upstream.connect(host, encrypted).await?);
        connection
            .sender
            .send_request(request)
            .await
            .map_err(|err| format!("{host}: {err}").into())
    }
}

impl Channel {
    fn scheme(&self) -> &'static str {
        match self {
            Self::Tls(_) => "https",
            Self::Plain => "http",
        }
    }
}

/// Finds out where a request goes. Everything that names a host has to name the same one.
fn target(channel: &Channel, request: &Request<FromGuest>) -> Result<Target, Refusal> {
    // Methods are case-sensitive, but a server that does not care would do what a rule for `PUT` denies.
    if !request
        .method()
        .as_str()
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b == b'-')
    {
        return Err(Refusal::invalid("the method is not in upper case"));
    }
    // A server that answers these sends the request back, with the real credentials in it.
    if matches!(request.method().as_str(), "TRACE" | "TRACK") {
        return Err(Refusal::denied("the methods TRACE and TRACK are never allowed"));
    }
    let uri = request.uri();
    if uri
        .path_and_query()
        .is_some_and(|target| target.as_str().len() > MAX_TARGET)
    {
        return Err(Refusal {
            status: StatusCode::URI_TOO_LONG,
            reason: "the URL is too long".into(),
        });
    }
    let port = match channel {
        Channel::Tls(_) => 443,
        Channel::Plain => 80,
    };
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err(Refusal::invalid("not exactly one Host header"));
    };
    let Some(host) = host.to_str().ok().and_then(|host| host_with_port(host, port, true)) else {
        return Err(Refusal::denied(format!(
            "the Host header is not a host name, or has another port than {port}"
        )));
    };
    if let Channel::Tls(sni) = channel
        && *sni != host
    {
        return Err(Refusal::denied(format!("the Host header names {host}, but SNI {sni}")));
    }
    // An absolute URL, as clients send it to a proxy.
    if let Some(authority) = uri.authority() {
        if uri.scheme_str() != Some(channel.scheme()) {
            return Err(Refusal::denied(
                "the scheme of the URL is not the one of the connection (use CONNECT for HTTPS)",
            ));
        }
        if host_with_port(authority.as_str(), port, true).as_ref() != Some(&host) {
            return Err(Refusal::denied("the URL and the Host header name different hosts"));
        }
    }
    let Some(path) = RequestPath::parse(uri.path()) else {
        return Err(Refusal::denied(
            "the path has . or .. segments, control characters or invalid encoding",
        ));
    };
    Ok(Target { host, path })
}

/// Parses `host` or `host:port`, where the port has to be `port`, and may be left out if `optional`.
fn host_with_port(text: &str, port: u16, optional: bool) -> Option<HostName> {
    match text.rsplit_once(':') {
        Some((host, given)) => (given == port.to_string()).then(|| HostName::parse(host)).flatten(),
        None if optional => HostName::parse(text),
        None => None,
    }
}

/// The name of a header as some servers see it: whatever is not a letter or a digit is the same to those that pass
/// headers on as variables (CGI, WSGI, Rack, PHP). So `X_Method_Override` is `X-Method-Override` there. Names that the
/// guest chooses are compared like this, because we do not know which kind of server the destination is.
fn plain(name: &HeaderName) -> String {
    name.as_str().replace(|c: char| !c.is_ascii_alphanumeric(), "-")
}

/// Removes the headers with these names, which are as [`plain`] returns them, in every spelling.
fn remove(headers: &mut HeaderMap, names: &[&str]) {
    let found: Vec<HeaderName> = headers
        .keys()
        .filter(|name| names.contains(&plain(name).as_str()))
        .cloned()
        .collect();
    for name in found {
        headers.remove(name);
    }
}

/// Removes the headers that are only about the connection to the guest or to the destination. Without `Upgrade`,
/// WebSockets do not work: nobody would look at what goes through them.
fn remove_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    remove(headers, &HOP_BY_HOP);
}

fn empty<E: 'static>() -> UnsyncBoxBody<Bytes, E> {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn log_failed() -> Refusal {
    Refusal {
        status: StatusCode::SERVICE_UNAVAILABLE,
        reason: "the session log cannot be written, so nothing is allowed any more".into(),
    }
}

#[cfg(test)]
mod tests;
