//! How many denials are reported.

use std::time::Instant;

/// So many a second, and so many at once. The same as the firewall on Linux.
const RATE: f64 = 20.0;
const BURST: f64 = 100.0;

/// A token bucket.
#[derive(Debug)]
pub struct Limiter {
    tokens: f64,
    last: Instant,
}

impl Limiter {
    pub fn new(now: Instant) -> Self {
        Self {
            tokens: BURST,
            last: now,
        }
    }

    pub fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * RATE).min(BURST);
        self.last = now;
        let taken = self.tokens >= 1.0;
        if taken {
            self.tokens -= 1.0;
        }
        taken
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_burst_and_then_the_rate() {
        let start = Instant::now();
        let mut limiter = Limiter::new(start);
        assert_eq!((0..500).filter(|_| limiter.take(start)).count(), 100);
        let later = start + Duration::from_millis(501);
        assert_eq!((0..500).filter(|_| limiter.take(later)).count(), 10);
    }
}
