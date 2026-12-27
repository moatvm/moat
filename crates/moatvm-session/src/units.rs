//! Times and sizes for people.

/// Such as `5m` or `1h02m`.
pub fn duration(seconds: u64) -> String {
    match (seconds / 60, seconds / 3600) {
        (0, _) => format!("{seconds}s"),
        (minutes, 0) => format!("{minutes}m"),
        (minutes, hours) => format!("{hours}h{:02}m", minutes % 60),
    }
}

/// Such as `0 B`, `2.1 KiB` or `1.4 GiB`.
pub fn size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    // In tenths, rounded. The next unit starts where this one would show 1024.0.
    let (mut unit, mut tenths) = (1024, 0);
    for name in ["KiB", "MiB", "GiB", "TiB"] {
        tenths = (u128::from(bytes) * 10 + unit / 2) / unit;
        if tenths < 10240 {
            return format!("{}.{} {name}", tenths / 10, tenths % 10);
        }
        unit *= 1024;
    }
    format!("{} TiB", tenths / 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_short() {
        for (seconds, want) in [
            (0, "0s"),
            (59, "59s"),
            (60, "1m"),
            (3599, "59m"),
            (3720, "1h02m"),
            (360_000, "100h00m"),
        ] {
            assert_eq!(duration(seconds), want);
        }
    }

    #[test]
    fn sizes_have_a_fitting_unit() {
        for (bytes, want) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (2150, "2.1 KiB"),
            ((1 << 20) - 1, "1.0 MiB"),
            (1 << 30, "1.0 GiB"),
            (1_503_238_554, "1.4 GiB"),
            (1 << 40, "1.0 TiB"),
            (u64::MAX, "16777216 TiB"),
        ] {
            assert_eq!(size(bytes), want);
        }
    }
}
