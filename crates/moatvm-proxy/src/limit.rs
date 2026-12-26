//! How much may leave, and what it counts for. See `docs/ask.md`.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hyper::Request;
use moatvm_policy::{HostName, Limit, Policy, Size, Source};

/// What has allowed a request. It has the limit, not the host: a rule for `*.example.com` would otherwise have a new
/// one for every name the guest comes up with.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Allowed {
    Policy(Source),
    /// The user has said yes to this host.
    User(HostName),
}

impl fmt::Display for Allowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(Source::Rule(index)) => write!(f, "rule {}", index + 1),
            Self::Policy(Source::Preset(preset)) => write!(f, "the preset {preset}"),
            Self::Policy(Source::Mode) => f.write_str("the mode"),
            Self::User(host) => host.fmt(f),
        }
    }
}

/// What a session may still send because of one [`Allowed`].
#[derive(Debug)]
pub struct Budget {
    pub by: Allowed,
    /// What the policy says, and what one yes of the user adds.
    portion: u64,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    used: u64,
    limit: u64,
    /// The user has said that there is no more.
    is_final: bool,
}

impl Budget {
    fn new(by: Allowed, portion: u64) -> Self {
        let state = State {
            used: 0,
            limit: portion,
            is_final: false,
        };
        Self {
            by,
            portion,
            state: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts `bytes`, or returns false and counts nothing if they do not fit.
    pub fn take(&self, bytes: u64) -> bool {
        let mut state = self.lock();
        match state.used.checked_add(bytes) {
            Some(used) if used <= state.limit => {
                state.used = used;
                true
            }
            _ => false,
        }
    }

    /// Makes room for `bytes` and the same amount as in the beginning.
    pub fn extend(&self, bytes: u64) {
        let mut state = self.lock();
        state.limit = state.used.saturating_add(bytes).saturating_add(self.portion);
    }

    /// Nothing fits any more. Without this, small requests would go on for a long time next to a body that was cut off,
    /// and nobody would be asked.
    pub fn use_up(&self) {
        let mut state = self.lock();
        state.used = state.used.max(state.limit);
    }

    /// The user does not allow more.
    pub fn close(&self) {
        self.lock().is_final = true;
    }

    pub fn is_final(&self) -> bool {
        self.lock().is_final
    }

    pub fn used(&self) -> u64 {
        self.lock().used
    }

    pub fn portion(&self) -> u64 {
        self.portion
    }

    /// Why nothing more gets through, for the guest and the log.
    pub fn reason(&self) -> String {
        let limit = Size(self.lock().limit);
        format!(
            "this would be more than the {limit} that {} may send in a session",
            self.by
        )
    }
}

/// The budgets of a session.
pub struct Budgets {
    policy: Arc<Policy>,
    /// There is one for each rule, each preset, and each host the user has said yes to.
    open: Mutex<HashMap<Allowed, Arc<Budget>>>,
}

impl Budgets {
    pub fn new(policy: Arc<Policy>) -> Self {
        Self {
            policy,
            open: Mutex::default(),
        }
    }

    /// `None` if there is no limit.
    pub fn of(&self, by: &Allowed) -> Option<Arc<Budget>> {
        let source = match by {
            Allowed::Policy(source) => *source,
            Allowed::User(_) => Source::Mode,
        };
        let Limit::Bytes(portion) = self.policy.upload(source) else {
            return None;
        };
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let budget = open
            .entry(by.clone())
            .or_insert_with(|| Arc::new(Budget::new(by.clone(), portion)));
        Some(Arc::clone(budget))
    }
}

/// The size of the head of a request as it is sent.
pub fn head_size<B>(request: &Request<B>) -> u64 {
    let target = request.uri().path_and_query().map_or(1, |target| target.as_str().len());
    // `METHOD target HTTP/1.1`, a line for each header, an empty line.
    let line = request.method().as_str().len() + target + " HTTP/1.1\r\n".len() + 1;
    let headers: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + ": \r\n".len())
        .sum();
    (line + headers + "\r\n".len()) as u64
}

#[cfg(test)]
mod tests {
    use moatvm_policy::{Mode, Preset};

    use super::*;

    #[test]
    fn what_does_not_fit_does_not_count() {
        let budget = Budget::new(Allowed::Policy(Source::Mode), 100);
        assert!(budget.take(60));
        assert!(!budget.take(41));
        assert!(!budget.take(u64::MAX), "no overflow");
        assert!(budget.take(40));
        assert!(!budget.take(1));
        budget.extend(500);
        assert!(budget.take(500));
        assert!(budget.take(100));
        assert!(!budget.take(1));
        assert_eq!(budget.used(), 700);
        budget.extend(u64::MAX);
        assert!(budget.take(1));
    }

    #[test]
    fn hosts_of_one_rule_share_a_budget() {
        let policy = Policy::from_toml(
            "[network]\npresets = [\"npm\", \"anthropic\"]\n[network.upload]\ndefault = \"1 kB\"",
            Mode::Ask,
        );
        let budgets = Budgets::new(Arc::new(policy.expect("valid policy")));
        let user = |host: &str| Allowed::User(HostName::parse(host).expect(host));
        let take = |by: &Allowed| budgets.of(by).expect("a limit").take(1000);
        for by in [
            Allowed::Policy(Source::Rule(0)),
            Allowed::Policy(Source::Preset(Preset::Npm)),
            user("a.example"),
            user("b.example"),
        ] {
            assert!(take(&by), "{by}");
            assert!(!take(&by), "{by}");
        }
        assert!(
            budgets
                .of(&Allowed::Policy(Source::Preset(Preset::Anthropic)))
                .is_none()
        );
    }

    #[test]
    fn heads_are_counted_as_they_are_sent() {
        let request = Request::get("/a?b")
            .header("host", "a.example")
            .header("x", "")
            .body(());
        let sent = "GET /a?b HTTP/1.1\r\nhost: a.example\r\nx: \r\n\r\n";
        assert_eq!(head_size(&request.expect("request")), sent.len() as u64);
    }
}
