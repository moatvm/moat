//! The DNS resolver of a session. It is the only name server the VM can reach.
//!
//! It answers names the policy allows with the address of the proxy, and all others with NXDOMAIN. It never sends a
//! query anywhere: this crate opens no socket, it only answers on the two it is given. That is what closes the DNS
//! tunnel (attack 3 in `docs/threat-model.md`). The design is in `docs/dns.md`.

mod limit;
mod message;

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use moatvm_log::{DnsAnswer, Event, Log};
use moatvm_policy::{HostName, Policy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, timeout};

use crate::limit::Limiter;
use crate::message::{Query, Rcode};

/// How long the guest may keep an answer. The address never changes; what a session may reach can.
const TTL: u32 = 60;
/// Queries a second, and at once. Far more than an install of a large project needs.
const RATE: u32 = 200;
/// Connections over TCP at a time. Clients use TCP only for answers that do not fit into UDP, which ours always do.
const MAX_TCP: usize = 16;
const TCP_IDLE: Duration = Duration::from_secs(10);
/// How often dropped queries are logged if no query comes after them.
const REPORT: Duration = Duration::from_secs(1);
/// The longest query taken. A question is at most 271 bytes; the rest is room for EDNS options.
const MAX_QUERY: usize = 4096;

/// The resolver of one session.
pub struct Resolver {
    policy: Arc<Policy>,
    log: Arc<Log>,
    proxy: Ipv4Addr,
    limit: Mutex<Limiter>,
}

impl Resolver {
    /// A resolver that answers allowed names with `proxy`, the address under which the VM reaches the proxy.
    pub fn new(policy: Arc<Policy>, log: Arc<Log>, proxy: Ipv4Addr) -> Self {
        Self {
            policy,
            log,
            proxy,
            limit: Mutex::new(Limiter::new(RATE, Instant::now())),
        }
    }

    /// Answers queries on the two sockets until the future is dropped. Returns only if a socket cannot be used.
    ///
    /// The caller binds the sockets, because they belong into the network namespace of the VM, while this runs outside
    /// of it. They must be non-blocking.
    pub async fn serve(self, udp: std::net::UdpSocket, tcp: std::net::TcpListener) -> io::Result<()> {
        let udp = UdpSocket::from_std(udp)?;
        let tcp = TcpListener::from_std(tcp)?;
        let resolver = Arc::new(self);
        let mut connections = JoinSet::new();
        let mut report = tokio::time::interval(REPORT);
        report.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut buf = [0; MAX_QUERY];
        loop {
            tokio::select! {
                received = udp.recv_from(&mut buf) => match received {
                    Ok((len, from)) => resolver.answer_udp(&udp, &buf[..len], from),
                    Err(_) => pause().await,
                },
                accepted = tcp.accept(), if connections.len() < MAX_TCP => match accepted {
                    Ok((stream, _)) => {
                        connections.spawn(Arc::clone(&resolver).answer_tcp(stream));
                    }
                    Err(_) => pause().await,
                },
                Some(_) = connections.join_next() => {}
                _ = report.tick() => resolver.report_dropped(),
            }
        }
    }

    fn answer_udp(&self, udp: &UdpSocket, msg: &[u8], from: SocketAddr) {
        if self.admit()
            && let Some(reply) = self.answer(msg)
        {
            // Never wait here: a guest that does not answer ARP keeps the send buffer full for seconds, and nobody
            // would be answered in the meantime. If the reply cannot be sent now, it is lost, and the guest asks again.
            let _ = udp.try_send_to(&reply, from);
        }
    }

    /// Answers the queries on one connection, each with its length in front (RFC 7766), until the guest closes it, is
    /// silent for too long or sends something that is not a query.
    async fn answer_tcp(self: Arc<Self>, mut stream: TcpStream) {
        let mut buf = [0; MAX_QUERY];
        loop {
            let query = async {
                let len = usize::from(stream.read_u16().await.ok()?);
                if let Some(msg) = buf.get_mut(..len) {
                    stream.read_exact(msg).await.ok()?;
                }
                Some(len)
            };
            let Ok(Some(len)) = timeout(TCP_IDLE, query).await else {
                return;
            };
            if !self.admit() {
                return;
            }
            if len > MAX_QUERY {
                // The connection ends either way. If this fails, the log stays failed and nothing is answered any more.
                let _ = self.log.record(&Event::DnsInvalid { reason: "too long" });
                return;
            }
            let Some(reply) = self.answer(&buf[..len]) else {
                return;
            };
            let Ok(reply_len) = u16::try_from(reply.len()) else {
                return;
            };
            let framed = [&reply_len.to_be_bytes(), reply.as_slice()].concat();
            if !matches!(timeout(TCP_IDLE, stream.write_all(&framed)).await, Ok(Ok(()))) {
                return;
            }
        }
    }

    /// Whether the guest may ask another query now.
    fn admit(&self) -> bool {
        let taken = self
            .limit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(Instant::now());
        match taken {
            None => false,
            Some(0) => true,
            Some(queries) => self.log.record(&Event::DnsDropped { queries }).is_ok(),
        }
    }

    /// Logs how many queries were dropped, if no query since then has done it.
    fn report_dropped(&self) {
        let queries = self.limit.lock().unwrap_or_else(PoisonError::into_inner).take_dropped();
        if queries > 0 {
            // If this fails, the log stays failed and nothing is answered any more.
            let _ = self.log.record(&Event::DnsDropped { queries });
        }
    }

    /// The answer to one message. `None`: send nothing.
    fn answer(&self, msg: &[u8]) -> Option<Vec<u8>> {
        let query = match Query::parse(msg) {
            Ok(query) => query,
            Err(invalid) => {
                let event = Event::DnsInvalid { reason: invalid.reason };
                return match self.log.record(&event) {
                    Ok(()) => invalid.reply,
                    Err(_) => invalid.servfail(),
                };
            }
        };
        let answer = self.decide(&query);
        let event = Event::Dns {
            name: &query.name,
            kind: &query.kind_name(),
            answer,
        };
        if self.log.record(&event).is_err() {
            return Some(query.reply(Rcode::ServFail)); // what cannot be logged does not happen
        }
        Some(match answer {
            DnsAnswer::Proxy => query.reply_address(self.proxy, TTL),
            DnsAnswer::Empty => query.reply(Rcode::NoError),
            DnsAnswer::Denied => query.reply(Rcode::NxDomain),
            DnsAnswer::Refused => query.reply(Rcode::Refused),
        })
    }

    fn decide(&self, query: &Query<'_>) -> DnsAnswer {
        if !query.is_internet() {
            return DnsAnswer::Refused;
        }
        match HostName::parse(&query.name) {
            Some(host) if self.policy.resolves(&host) => {
                if query.wants_ipv4() {
                    DnsAnswer::Proxy
                } else {
                    DnsAnswer::Empty
                }
            }
            _ => DnsAnswer::Denied,
        }
    }
}

/// The last dropped queries of the session.
impl Drop for Resolver {
    fn drop(&mut self) {
        self.report_dropped();
    }
}

/// After an error on a socket, so that one that stays does not turn into a busy loop.
async fn pause() {
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use moatvm_policy::Mode;

    use super::*;
    use crate::message::TYPE_A;
    use crate::message::testing::query;

    const PROXY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const AAAA: u16 = 28;
    const TXT: u16 = 16;
    const HTTPS: u16 = 65;

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Shared {
        fn events(&self) -> Vec<serde_json::Value> {
            let bytes = self.0.lock().expect("lock");
            bytes
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice(l).expect("JSON"))
                .collect()
        }
    }

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn resolver(mode: Mode, max_log: u64) -> (Resolver, Shared) {
        let policy = r#"
            [network]
            presets = ["npm"]
            [[network.rule]]
            host = "*.docs.example"
            action = "allow"
        "#;
        let policy = Policy::from_toml(policy, mode).expect("valid policy");
        let out = Shared::default();
        let log = Log::new(out.clone(), max_log);
        (Resolver::new(Arc::new(policy), Arc::new(log), PROXY), out)
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Got {
        Address(Ipv4Addr),
        Empty,
        Rcode(u8),
    }

    fn read(reply: &[u8]) -> Got {
        match (reply[3] & 0x0f, reply[7]) {
            (0, 0) => Got::Empty,
            (0, 1) => {
                let octets: [u8; 4] = *reply.last_chunk().expect("address");
                Got::Address(octets.into())
            }
            (rcode, 0) => Got::Rcode(rcode),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    const NXDOMAIN: Got = Got::Rcode(3);

    #[test]
    fn answers_only_what_the_policy_allows() {
        let (resolver, out) = resolver(Mode::Deny, u64::MAX);
        for (labels, kind, class, want, logged) in [
            (
                &[&b"registry"[..], b"npmjs", b"org"][..],
                TYPE_A,
                1,
                Got::Address(PROXY),
                "proxy",
            ),
            (
                &[b"Registry", b"NPMjs", b"ORG"],
                TYPE_A,
                1,
                Got::Address(PROXY),
                "proxy",
            ),
            (&[b"registry", b"npmjs", b"org"], 255, 1, Got::Address(PROXY), "proxy"),
            (&[b"registry", b"npmjs", b"org"], AAAA, 1, Got::Empty, "empty"),
            // No HTTPS record: it could point the client to HTTP/3 or an encrypted ClientHello.
            (&[b"registry", b"npmjs", b"org"], HTTPS, 1, Got::Empty, "empty"),
            (&[b"registry", b"npmjs", b"org"], TXT, 1, Got::Empty, "empty"),
            (&[b"registry", b"npmjs", b"org"], TYPE_A, 3, Got::Rcode(5), "refused"),
            (
                &[b"a", b"b", b"docs", b"example"],
                TYPE_A,
                1,
                Got::Address(PROXY),
                "proxy",
            ),
            (&[b"docs", b"example"], TYPE_A, 1, NXDOMAIN, "denied"),
            // Data in a name: below an allowed host, below a foreign one, and in a label that only looks like one.
            (
                &[b"c2VjcmV0", b"registry", b"npmjs", b"org"],
                TYPE_A,
                1,
                NXDOMAIN,
                "denied",
            ),
            (&[b"c2VjcmV0", b"attacker", b"example"], TXT, 1, NXDOMAIN, "denied"),
            (&[b"registry.npmjs.org"], TYPE_A, 1, NXDOMAIN, "denied"),
            (&[b"registry.npmjs", b"org"], TYPE_A, 1, NXDOMAIN, "denied"),
            (&[b"registry", b"npmjs", b"org\0"], TYPE_A, 1, NXDOMAIN, "denied"),
            (&[b"localhost"], TYPE_A, 1, NXDOMAIN, "denied"),
            (&[], 2, 1, NXDOMAIN, "denied"),
            (
                &[b"1", b"0", b"18", b"198", b"in-addr", b"arpa"],
                12,
                1,
                NXDOMAIN,
                "denied",
            ),
        ] {
            let reply = resolver.answer(&query(7, labels, kind, class)).expect("an answer");
            assert_eq!(read(&reply), want, "{labels:?} {kind}");
            assert_eq!(reply[..2], [0, 7]);
            let events = out.events();
            assert_eq!(events.last().expect("logged")["answer"], logged, "{labels:?} {kind}");
        }
        assert_eq!(out.events().len(), 17, "every query is in the log");
    }

    /// In the other modes every name gets the proxy's address, still without a query to anyone.
    #[test]
    fn answers_every_host_name_in_ask_and_allow_mode() {
        for mode in [Mode::Ask, Mode::Allow] {
            let (resolver, _) = resolver(mode, u64::MAX);
            let ask = |labels: &[&[u8]]| read(&resolver.answer(&query(1, labels, TYPE_A, 1)).expect("an answer"));
            assert_eq!(ask(&[b"anything", b"example"]), Got::Address(PROXY));
            assert_eq!(ask(&[b"localhost"]), NXDOMAIN);
            assert_eq!(ask(&[b"a b", b"example"]), NXDOMAIN);
        }
    }

    #[test]
    fn does_not_answer_what_it_cannot_log() {
        let (resolver, out) = resolver(Mode::Deny, 150);
        let msg = query(1, &[b"registry", b"npmjs", b"org"], TYPE_A, 1);
        assert_eq!(read(&resolver.answer(&msg).expect("an answer")), Got::Address(PROXY));
        assert_eq!(read(&resolver.answer(&msg).expect("an answer")), Got::Rcode(2));
        assert_eq!(out.events().len(), 1);
    }

    /// Probing the parser is visible, and goes unanswered like everything else when it cannot be logged.
    #[test]
    fn logs_what_is_not_a_query() {
        let good = query(1, &[b"registry", b"npmjs", b"org"], TYPE_A, 1);
        let with = |at: usize, byte: u8| {
            let mut msg = good.clone();
            msg[at] = byte;
            msg
        };
        for (msg, rcode, reason) in [
            (good[..11].to_vec(), None, "shorter than a header"),
            (with(2, 0x81), None, "a response"),
            (with(2, 0x28), Some(4), "not a standard query"),
            (with(5, 2), Some(1), "not exactly one question"),
            (with(12, 0xc0), Some(1), "an invalid name"),
            (good[..good.len() - 1].to_vec(), Some(1), "a question that is cut off"),
        ] {
            let (logging, out) = resolver(Mode::Deny, u64::MAX);
            let got = logging.answer(&msg).map(|reply| read(&reply));
            assert_eq!(got, rcode.map(Got::Rcode), "{reason}");
            let events = out.events();
            assert_eq!(events.len(), 1, "{reason}");
            assert_eq!(events[0]["event"], "dns_invalid");
            assert_eq!(events[0]["reason"], reason);

            let (full, _) = resolver(Mode::Deny, 0);
            let got = full.answer(&msg).map(|reply| read(&reply));
            assert_eq!(got, rcode.map(|_| Got::Rcode(2)), "{reason}, log full");
        }
    }

    #[test]
    fn logs_dropped_queries_at_the_end() {
        let (resolver, out) = resolver(Mode::Deny, u64::MAX);
        let admitted = (0..RATE + 50).filter(|_| resolver.admit()).count() as u64;
        drop(resolver);
        let logged: u64 = out.events().iter().filter_map(|e| e["queries"].as_u64()).sum();
        assert_eq!(admitted + logged, u64::from(RATE) + 50);
        assert!(logged > 0);
    }

    /// Over real sockets, as the runtime hands them over.
    #[tokio::test]
    async fn serves_udp_and_tcp() {
        let (resolver, out) = resolver(Mode::Deny, u64::MAX);
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        udp.set_nonblocking(true).expect("non-blocking");
        tcp.set_nonblocking(true).expect("non-blocking");
        let (udp_addr, tcp_addr) = (udp.local_addr().expect("address"), tcp.local_addr().expect("address"));
        let server = tokio::spawn(resolver.serve(udp, tcp));

        let good = query(1, &[b"registry", b"npmjs", b"org"], TYPE_A, 1);
        let bad = query(2, &[b"c2VjcmV0", b"attacker", b"example"], TYPE_A, 1);
        let wait = Duration::from_secs(5);

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        client.connect(udp_addr).await.expect("connect");
        client.send(b"noise").await.expect("send");
        let mut buf = [0; 512];
        for (msg, want) in [(&good, Got::Address(PROXY)), (&bad, NXDOMAIN)] {
            client.send(msg).await.expect("send");
            let len = timeout(wait, client.recv(&mut buf))
                .await
                .expect("in time")
                .expect("receive");
            assert_eq!((read(&buf[..len]), &buf[..2]), (want, &msg[..2]));
        }

        // Connections that say nothing take up places, but not all of them.
        let mut idle = Vec::new();
        for _ in 0..MAX_TCP - 1 {
            idle.push(TcpStream::connect(tcp_addr).await.expect("connect"));
        }
        let mut stream = TcpStream::connect(tcp_addr).await.expect("connect");
        for (msg, want) in [(&good, Got::Address(PROXY)), (&bad, NXDOMAIN)] {
            stream.write_u16(msg.len() as u16).await.expect("send");
            stream.write_all(msg).await.expect("send");
            let len = usize::from(
                timeout(wait, stream.read_u16())
                    .await
                    .expect("in time")
                    .expect("receive"),
            );
            stream.read_exact(&mut buf[..len]).await.expect("receive");
            assert_eq!(read(&buf[..len]), want);
        }
        // A length above the limit ends the connection.
        stream.write_u16(u16::MAX).await.expect("send");
        assert!(timeout(wait, stream.read_u16()).await.expect("in time").is_err());

        assert_eq!(out.events().last().expect("logged")["reason"], "too long");

        // A flood is cut off and shows up in the log as a number, also if no query comes after it.
        for _ in 0..RATE * 3 {
            client.send(&bad).await.expect("send");
        }
        tokio::time::sleep(REPORT + Duration::from_millis(200)).await;
        let events = out.events();
        server.abort();
        assert!(
            events.iter().any(|e| e["event"] == "dns_dropped"),
            "no dropped queries logged"
        );
        assert!(events.len() < RATE as usize * 2, "{} events", events.len());
    }
}
