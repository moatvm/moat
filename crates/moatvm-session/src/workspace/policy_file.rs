//! The `moat.toml` in the user's checkout. What it may open is in [`agreed`](super::agreed).

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use moatvm_policy::{Rule, with_rule};
use rustix::fs::OFlags;

use crate::{Error, Result};

/// The largest policy file. With escapes it still has to fit into a frame, together with the arguments.
const MAX_POLICY: u64 = 256 << 10;
/// The policy file in the user's checkout.
pub(super) const POLICY: &str = "moat.toml";

/// The text of the policy file, if there is one.
pub(super) fn read(root: &Path) -> Result<Option<String>> {
    let path = root.join(POLICY);
    let failed = |e| Error::io(&path.display().to_string(), e);
    // The file came with the repository, and we are root: a link could make us quote some other file in an error.
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed();
    let file = match File::options().read(true).custom_flags(flags).open(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other.map_err(failed)?,
    };
    let metadata = file.metadata().map_err(failed)?;
    if !metadata.is_file() || metadata.len() > MAX_POLICY {
        return Err(Error::Workspace(format!(
            "{} is not a regular file of at most 256 KiB",
            path.display()
        )));
    }
    let mut text = String::new();
    file.take(MAX_POLICY).read_to_string(&mut text).map_err(failed)?;
    Ok(Some(text))
}

/// Adds `rule` to the end of the user's `moat.toml`, with a comment. What is there already stays as it is.
/// Returns the texts before and after.
pub(crate) fn add_rule(root: &Path, rule: &Rule, comment: &str) -> Result<(String, String)> {
    let path = root.join(POLICY);
    let failed = |e| Error::io(&path.display().to_string(), e);
    let before = read(root)?;
    let is_new = before.is_none();
    let before = before.unwrap_or_default();
    let after = with_rule(&before, rule, comment).map_err(|e| Error::Workspace(format!("{POLICY}: {e}")))?;
    let mut options = File::options();
    if is_new {
        options.write(true).create_new(true);
    } else {
        options.append(true).custom_flags(OFlags::NOFOLLOW.bits().cast_signed());
    }
    let mut file = options.open(&path).map_err(failed)?;
    file.write_all(&after.as_bytes()[before.len()..]).map_err(failed)?;
    Ok((before, after))
}
