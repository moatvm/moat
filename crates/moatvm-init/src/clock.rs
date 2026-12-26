//! The guest's clock, which stands still while the host sleeps (`docs/init.md`).

use std::time::Duration;

use nix::sys::time::TimeSpec;
use nix::time::{ClockId, clock_gettime, clock_settime};

/// So much may be the time that the message took, and that the clocks run at different speeds.
const TOLERANCE: Duration = Duration::from_secs(1);

/// Sets the clock to `unix_ms` of the host, unless it is right or ahead.
pub fn catch_up(unix_ms: u64) -> Result<(), String> {
    let host = Duration::from_millis(unix_ms);
    let guest = clock_gettime(ClockId::CLOCK_REALTIME).map_err(|err| format!("read the clock: {}", err.desc()))?;
    if !is_behind(guest.into(), host) {
        return Ok(());
    }
    clock_settime(ClockId::CLOCK_REALTIME, TimeSpec::from_duration(host))
        .map_err(|err| format!("set the clock: {}", err.desc()))
}

fn is_behind(guest: Duration, host: Duration) -> bool {
    host.saturating_sub(guest) > TOLERANCE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_only_goes_forward() {
        for (guest, host, want) in [
            (100_000, 100_000, false),
            (100_000, 101_000, false),
            (100_000, 101_001, true),
            (0, u64::MAX, true),
            // Never back, however far ahead it is.
            (101_001, 100_000, false),
            (u64::MAX, 0, false),
        ] {
            let [guest_at, host_at] = [guest, host].map(Duration::from_millis);
            assert_eq!(is_behind(guest_at, host_at), want, "{guest} {host}");
        }
    }
}
