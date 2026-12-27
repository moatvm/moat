//! `moat images`: which images Moat has converted, and removing them. See `docs/housekeeping.md`.

use std::io::Write;
use std::time::SystemTime;

use moatvm_rootfs::{Removed, Stored};
use moatvm_session::{Error, User, printable};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::run::state;
use crate::sessions::say;
use crate::table;

/// How many digits of a digest are shown.
const DIGITS: usize = 12;
const DAY: u64 = 86_400;

/// `moat images`: a line for each image.
pub fn list(out: &mut dyn Write) -> Result<u8, Error> {
    let images = moatvm_session::images(&state(&User::current()?)?)?.list()?;
    let now = SystemTime::now();
    let rows: Vec<_> = images.iter().map(|image| row(image, now)).collect();
    let header = ["IMAGE", "DIGEST", "SIZE", "LAST USED"];
    table::write(out, &header, &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

fn row(image: &Stored, now: SystemTime) -> Vec<String> {
    // The clock may have been wrong when it was used.
    let seconds = now.duration_since(image.used).unwrap_or_default().as_secs();
    let used = match seconds / DAY {
        _ if image.in_use => "in use".to_owned(),
        0 => format!("{} ago", table::duration(seconds)),
        days => format!("{days}d ago"),
    };
    vec![name(image), digest(image), table::size(image.size), used]
}

fn name(image: &Stored) -> String {
    image.reference.as_deref().map_or_else(|| "?".to_owned(), printable)
}

fn digest(image: &Stored) -> String {
    let digest = image.digest.as_ref().and_then(|digest| digest.hex().get(..DIGITS));
    digest.unwrap_or("?").to_owned()
}

/// `moat images prune`
pub fn prune() -> Result<u8, Error> {
    let result = moatvm_session::images(&state(&User::current()?)?)?.prune()?;
    for line in describe(&result) {
        say(&line);
    }
    let copies = forget_copies(result.in_use > 0);
    let done = result.failed.is_empty() && copies;
    Ok(if done { EXIT_OK } else { EXIT_MOAT })
}

fn describe(result: &Removed) -> Vec<String> {
    let line = |image: &Stored| {
        let size = table::size(image.size);
        format!("removed {} ({}), {size}", name(image), digest(image))
    };
    let mut lines: Vec<_> = result.removed.iter().map(line).collect();
    lines.extend(result.failed.iter().map(|error| format!("still there: {error}")));
    let size = table::size(result.removed.iter().map(|image| image.size).sum());
    let removed = match result.removed.len() {
        0 => "no image was removed".to_owned(),
        1 => format!("1 image removed, {size}"),
        more => format!("{more} images removed, {size}"),
    };
    let in_use = match result.in_use {
        0 => String::new(),
        1 => ". 1 is in use and stays".to_owned(),
        more => format!(". {more} are in use and stay"),
    };
    lines.push(removed + &in_use);
    lines
}

/// Removes what `moat-vmd` keeps for this user, and says so. Returns whether that has worked.
#[cfg(not(target_os = "macos"))]
fn forget_copies(vms_run: bool) -> bool {
    match moatvm_vmd::client::forget(std::path::Path::new(moatvm_vmd::SOCKET)) {
        Ok(forgotten) => {
            if let Some(line) = describe_copies(forgotten, vms_run) {
                say(&line);
            }
            true
        }
        Err(e) => {
            say(&format!(
                "the copies of images that moat-vmd keeps for VMs are still there: {e}"
            ));
            false
        }
    }
}

/// There are no copies on macOS.
#[cfg(target_os = "macos")]
fn forget_copies(_: bool) -> bool {
    true
}

#[cfg(not(target_os = "macos"))]
fn describe_copies(moatvm_vmd::Forgotten { copies, freed }: moatvm_vmd::Forgotten, vms_run: bool) -> Option<String> {
    let copies = match copies {
        0 => return None,
        1 => "1 copy".to_owned(),
        more => format!("{more} copies"),
    };
    let later = if vms_run {
        ". What VMs still read is free when they have ended"
    } else {
        ""
    };
    Some(format!(
        "{copies} for VMs removed from moat-vmd, {}{later}",
        table::size(freed)
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    use moatvm_rootfs::{Digest, Images};

    use super::*;

    /// A store with images of which nothing is right but what is shown here. Each is a name and the seconds since 1970
    /// at which it was used.
    fn store(images: &[(&str, u64)]) -> (PathBuf, Images) {
        let dir = std::env::temp_dir().join(format!("moat-images-{}-{}", std::process::id(), images.len()));
        let _ = fs::remove_dir_all(&dir);
        for (name, seconds) in images {
            let digest = Digest::of(name.as_bytes());
            let image = dir.join("images").join(digest.hex());
            fs::create_dir_all(&image).expect("create");
            fs::write(image.join("rootfs.ext4"), "").expect("write");
            if *seconds > 0 {
                fs::write(image.join("image.json"), format!(r#"{{"digest":"{digest}"}}"#)).expect("write");
                let used = format!(r#"{{"reference":"{name}","seconds":{seconds}}}"#);
                fs::write(image.join("used.json"), used).expect("write");
            }
        }
        (dir.clone(), Images::new(dir))
    }

    #[test]
    fn images_have_a_name_an_age_and_no_control_characters() {
        let now = UNIX_EPOCH + Duration::from_secs(100 * DAY);
        let at = 100 * DAY;
        let (dir, images) = store(&[
            ("oci:/a", at + 5),
            ("oci:/b", at - 7800),
            ("oci:/\\u001b[2Jc", at - 3 * DAY),
        ]);
        let list = images.list().expect("list");
        let rows: Vec<_> = list.iter().map(|image| row(image, now)).collect();
        let column = |n: usize| rows.iter().map(|row| row[n].as_str()).collect::<Vec<_>>();
        assert_eq!(column(3), ["0s ago", "2h10m ago", "3d ago"]);
        assert_eq!(column(0)[..2], ["oci:/a", "oci:/b"]);
        assert!(!column(0)[2].contains('\x1b'), "{:?}", column(0));
        assert_eq!(column(1)[0], &Digest::of(b"oci:/a").hex()[..12]);
        assert_eq!(column(2), ["0 B"; 3]);

        let mut used = list[2].clone();
        used.in_use = true;
        assert_eq!(row(&used, now)[3], "in use");
        fs::remove_dir_all(dir).expect("remove");
    }

    #[test]
    fn what_was_removed_is_said() {
        let (dir, images) = store(&[("oci:/a", 1000), ("damaged", 0)]);
        let result = images.prune().expect("prune");
        let lines = describe(&result);
        assert_eq!(lines.len(), 3, "{lines:?}");
        let digest = Digest::of(b"oci:/a");
        let line = format!("removed oci:/a ({}), 0 B", &digest.hex()[..12]);
        assert!(lines.contains(&line), "{lines:?}");
        assert!(lines.contains(&"removed ? (?), 0 B".to_owned()), "{lines:?}");
        assert_eq!(lines[2], "2 images removed, 0 B");
        let nothing = Removed {
            in_use: 1,
            ..images.prune().expect("prune")
        };
        assert_eq!(describe(&nothing), ["no image was removed. 1 is in use and stays"]);
        fs::remove_dir_all(dir).expect("remove");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn copies_are_only_mentioned_if_there_were_some() {
        let some = |copies, freed| moatvm_vmd::Forgotten { copies, freed };
        assert_eq!(describe_copies(some(0, 0), true), None);
        let line = describe_copies(some(1, 1 << 30), false).expect("a line");
        assert_eq!(line, "1 copy for VMs removed from moat-vmd, 1.0 GiB");
        let line = describe_copies(some(3, 0), true).expect("a line");
        assert!(
            line.contains("3 copies") && line.ends_with("when they have ended"),
            "{line}"
        );
    }
}
