//! How many queries the guest may ask.

use std::time::Instant;

/// A token bucket. It counts what it refuses, so that a flood shows up in the log as one line and not as thousands.
pub struct Limiter {
    per_second: f64,
    tokens: f64,
    last: Instant,
    dropped: u64,
}

impl Limiter {
    /// Allows `per_second` queries a second, and as many at once.
    pub fn new(per_second: u32, now: Instant) -> Self {
        let per_second = f64::from(per_second);
        Self {
            per_second,
            tokens: per_second,
            last: now,
            dropped: 0,
        }
    }

    /// Takes a token. `Some` if the query may be answered, with the number of queries refused before it that
    /// nobody has been told about.
    pub fn take(&mut self, now: Instant) -> Option<u64> {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.per_second);
        self.last = now;
        if self.tokens < 1.0 {
            self.dropped += 1;
            return None;
        }
        self.tokens -= 1.0;
        Some(self.take_dropped())
    }

    /// The number of queries refused since it was last asked for.
    pub fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn allows_a_burst_and_then_the_rate() {
        let start = Instant::now();
        let mut limiter = Limiter::new(10, start);
        assert_eq!((0..50).filter(|_| limiter.take(start).is_some()).count(), 10);
        let later = start + Duration::from_millis(250);
        assert_eq!(limiter.take(later), Some(40), "reports what was dropped, once");
        assert_eq!(limiter.take(later), Some(0));
        assert_eq!(limiter.take(later), None, "2.5 tokens after 250 ms");
        assert_eq!((limiter.take_dropped(), limiter.take_dropped()), (1, 0));
        let much_later = later + Duration::from_secs(3600);
        assert_eq!(
            (0..50).filter(|_| limiter.take(much_later).is_some()).count(),
            10,
            "no saving up"
        );
    }
}
