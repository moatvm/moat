//! Files that come back besides the commits: what is said about them, `moat get` and `moat outputs`. See
//! `docs/output.md`.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use moatvm_policy::Limit;
use moatvm_session::output::{self, Stored, Unpacked, Wanted};
use moatvm_session::{Error, User, printable, units};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::sessions::{say, with_session};
use crate::table;

const DAY: u64 = 24 * 60 * 60;

/// The arguments of `moat get`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetArgs {
    pub session: String,
    pub paths: Vec<String>,
    pub dir: Option<String>,
    pub max_bytes: Option<u64>,
}

/// Reads the value of `--out-max`.
pub fn max_bytes(text: &str) -> Option<u64> {
    match Limit::parse(text)? {
        Limit::Bytes(bytes) => Some(bytes),
        Limit::None => None,
    }
}

/// `moat get`
pub fn get(args: GetArgs) -> Result<u8, Error> {
    let wanted = Wanted::new(args.paths, args.dir.map(PathBuf::from), args.max_bytes)?;
    with_session(Some(&args.session), EXIT_MOAT, |session, user| {
        let unpacked = session.get(user, &user.state()?, &wanted)?;
        for line in describe(&unpacked) {
            say(&line);
        }
        Ok(if is_complete(&unpacked, wanted.paths()) {
            EXIT_OK
        } else {
            EXIT_MOAT
        })
    })
}

/// Whether everything is there that has to be.
pub fn is_complete(unpacked: &Unpacked, required: &[String]) -> bool {
    required.is_empty() || unpacked.incomplete.is_none() && !required.iter().any(|path| unpacked.missing.contains(path))
}

/// What has come back, in lines for the user.
pub fn describe(unpacked: &Unpacked) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(dir) = &unpacked.dir {
        let files = match unpacked.files {
            1 => "1 file".to_owned(),
            more => format!("{more} files"),
        };
        lines.push(format!(
            "{files} ({}) of {} in {}. The VM has made them: check them before you run or open them",
            units::size(unpacked.bytes),
            printable(&unpacked.paths.join(", ")),
            printable(&dir.to_string_lossy())
        ));
    }
    if !unpacked.missing.is_empty() {
        lines.push(format!(
            "nothing came back of {}",
            printable(&unpacked.missing.join(", "))
        ));
    }
    if let Some(why) = &unpacked.incomplete {
        lines.push(format!("some files may be missing: {why}"));
    }
    if unpacked.has_pages {
        lines.push(
            "there is HTML, SVG or XML in it. In a browser it can run scripts, and send what it has to the internet \
             past the policy"
                .to_owned(),
        );
    }
    lines.extend(unpacked.notes.iter().map(|note| format!("left out: {note}")));
    let more = unpacked.left_out.saturating_sub(unpacked.notes.len() as u64);
    if more > 0 {
        lines.push(format!("left out: {more} more"));
    }
    lines
}

/// `moat outputs`
pub fn list(out: &mut dyn Write) -> Result<u8, Error> {
    let rows: Vec<_> = output::all(&User::current()?.state()?).iter().map(row).collect();
    let header = ["OUTPUT", "SIZE", "FILES", "AGE", "DIRECTORY"];
    table::write(out, &header, &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

fn row(stored: &Stored) -> Vec<String> {
    let seconds = stored.age.as_secs();
    vec![
        stored.name.clone(),
        units::size(stored.bytes),
        stored.files.to_string(),
        match seconds / DAY {
            0 => units::duration(seconds),
            days => format!("{days}d"),
        },
        printable(&stored.dir.to_string_lossy()),
    ]
}

/// `moat outputs prune`
pub fn prune(days: u32) -> Result<u8, Error> {
    let pruned = output::prune(&User::current()?.state()?, Duration::from_secs(u64::from(days) * DAY))?;
    say(&match (pruned.outputs, days) {
        (0, 0) => "there are no outputs of a session that has ended".to_owned(),
        (0, 1) => "no output is older than a day".to_owned(),
        (0, _) => format!("no output is older than {days} days"),
        (count, _) => format!(
            "removed {count} {}: {} are free",
            if count == 1 { "output" } else { "outputs" },
            units::size(pruned.bytes)
        ),
    });
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some() -> Unpacked {
        Unpacked {
            dir: Some("/state/outputs/4be1c0".into()),
            files: 3,
            bytes: 2150,
            paths: vec!["dist".to_owned(), "a b".to_owned()],
            ..Unpacked::default()
        }
    }

    #[test]
    fn what_has_come_back_is_said() {
        let lines = describe(&some());
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("3 files (2.1 KiB) of dist, a b in /state/outputs/4be1c0. "),
            "{lines:?}"
        );
        let lines = describe(&Unpacked {
            files: 1,
            missing: vec!["c".to_owned()],
            left_out: 5,
            notes: vec!["dist/x: a symbolic link".to_owned()],
            incomplete: Some("tar".to_owned()),
            has_pages: true,
            ..some()
        });
        for (line, start) in lines.iter().zip([
            "1 file (",
            "nothing came back of c",
            "some files may be missing: tar",
            "there is HTML",
            "left out: dist/x: a symbolic link",
            "left out: 4 more",
        ]) {
            assert!(line.starts_with(start), "{lines:?}");
        }
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn only_what_the_user_has_named_has_to_be_there() {
        let (dist, c) = (vec!["dist".to_owned()], vec!["c".to_owned()]);
        let missing = Unpacked {
            missing: c.clone(),
            ..some()
        };
        let cut = Unpacked {
            incomplete: Some(String::new()),
            ..some()
        };
        for (unpacked, required, want) in [
            (&missing, &dist, true),
            (&missing, &c, false),
            (&missing, &Vec::new(), true),
            (&cut, &dist, false),
            (&cut, &Vec::new(), true),
        ] {
            assert_eq!(is_complete(unpacked, required), want, "{unpacked:?} {required:?}");
        }
    }

    #[test]
    fn limits_are_sizes() {
        for (text, want) in [
            ("5 GB", Some(5_000_000_000)),
            ("10MB", Some(10_000_000)),
            ("none", None),
            ("0 MB", None),
            ("5", None),
        ] {
            assert_eq!(max_bytes(text), want, "{text}");
        }
    }
}
