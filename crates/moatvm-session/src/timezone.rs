//! The time zone of the user, so that the agent's commits and what it shows have the user's time (`docs/run.md`).

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Where the systems keep the time zones, those of Linux and macOS, and what programs in the guest look for.
pub(crate) const DIRECTORY: &str = "/usr/share/zoneinfo";
/// The largest one has some 4 KiB.
const MAX_SIZE: u64 = 64 << 10;

pub(crate) struct TimeZone {
    /// For example `Europe/Berlin`.
    pub name: String,
    /// The file with its rules. Small images have none.
    pub rules: Vec<u8>,
}

impl TimeZone {
    /// The one in `TZ`, or else that of the system. `None` if it is not one that has a name and a file: the guest then
    /// has UTC, which is better than a session that does not start.
    pub fn of_user() -> Option<Self> {
        let name = std::env::var("TZ").ok().filter(|name| !name.is_empty()).or_else(|| {
            let link = fs::read_link("/etc/localtime").ok()?;
            Some(name_in(link.to_str()?)?.to_owned())
        })?;
        Self::load(name.strip_prefix(':').unwrap_or(&name))
    }

    fn load(name: &str) -> Option<Self> {
        if !is_name(name) {
            return None;
        }
        let mut rules = Vec::new();
        let file = File::open(Path::new(DIRECTORY).join(name)).ok()?;
        file.take(MAX_SIZE + 1).read_to_end(&mut rules).ok()?;
        (rules.starts_with(b"TZif") && rules.len() as u64 <= MAX_SIZE).then(|| Self {
            name: name.to_owned(),
            rules,
        })
    }
}

/// The name of the time zone at the end of the path of its file.
fn name_in(path: &str) -> Option<&str> {
    path.rsplit_once("/zoneinfo/").map(|(_, name)| name)
}

/// Whether it is a name, and not a path that leads elsewhere or a rule such as `<+03>-3`.
fn is_name(name: &str) -> bool {
    let part = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphabetic())
            && part.chars().all(|c| c.is_ascii_alphanumeric() || "_+-".contains(c))
    };
    name.len() <= 64 && name.split('/').all(part)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (path, want) in [
            ("/var/db/timezone/zoneinfo/Europe/Berlin", Some("Europe/Berlin")),
            (
                "../usr/share/zoneinfo/America/Argentina/Ushuaia",
                Some("America/Argentina/Ushuaia"),
            ),
            ("/usr/share/zoneinfo/UTC", Some("UTC")),
            ("/etc/my-time", None),
        ] {
            assert_eq!(name_in(path), want, "{path}");
        }
        for (name, want) in [
            ("Europe/Berlin", true),
            ("America/Port-au-Prince", true),
            ("Etc/GMT+5", true),
            ("UTC", true),
            ("", false),
            ("/etc/passwd", false),
            ("../../../etc/passwd", false),
            ("Europe/../../passwd", false),
            ("Europe//Berlin", false),
            ("Europe/Berlin\n", false),
            ("<+03>-3", false),
        ] {
            assert_eq!(is_name(name), want, "{name:?}");
        }
    }

    #[test]
    fn only_time_zones_are_read() {
        // Some machines have none at all.
        if let Some(zone) = TimeZone::load("Europe/Berlin") {
            assert_eq!(zone.name, "Europe/Berlin");
            assert!(zone.rules.starts_with(b"TZif"));
        }
        // A directory, a file that is something else, a rule without a file.
        for name in ["Europe", "tzdata.zi", "CET-1CEST"] {
            assert!(TimeZone::load(name).is_none(), "{name}");
        }
    }
}
