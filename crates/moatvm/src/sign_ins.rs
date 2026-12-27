//! `moat sign-ins`, and the question whether to keep one. See `docs/sign-ins.md`.

use std::io::Write;
use std::path::Path;

use moatvm_session::agent::Provider;
use moatvm_session::sign_ins::{Forgotten, SignIn};
use moatvm_session::tell;
use moatvm_session::{Error, Repository, User, printable};

use crate::ask::{Choice, ask, can_ask};
use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::sessions::say;
use crate::table;

const YES: usize = 0;
const ANSWERS: [Choice; 2] = [
    Choice {
        key: 'y',
        word: "yes",
        text: "yes",
    },
    Choice {
        key: 'n',
        word: "no",
        text: "no",
    },
];

/// The sign-in that this session shall get and leave for the next one. The user is asked if they have not said yes for
/// this repository yet, and if there is somebody to ask. Nothing in the repository can answer that.
pub fn kept(repository: &Repository, provider: Provider, state: &Path) -> Result<Option<SignIn>, Error> {
    if let Some(sign_in) = SignIn::of(repository, provider, state)? {
        return Ok(Some(sign_in));
    }
    if !can_ask() {
        return Ok(None);
    }
    tell::note(&format!(
        "you sign in to {provider} inside the VM. Moat can keep that for the later sessions of this repository, on an \
         encrypted disk that it does not read. A hostile agent in one of them could use it too, or leave you signed in to an account of \
         somebody else. moat sign-ins forget removes it"
    ));
    if ask("Keep the sign-in for this repository?", &ANSWERS)? == YES {
        return SignIn::keep(repository, provider, state).map(Some);
    }
    Ok(None)
}

/// `moat sign-ins`: a line for each.
pub fn list(out: &mut dyn Write) -> Result<u8, Error> {
    let rows: Vec<_> = SignIn::all(&User::current()?.state()?)?
        .iter()
        .map(|sign_in| vec![printable(sign_in.repository()), sign_in.provider().to_string()])
        .collect();
    table::write(out, &["REPOSITORY", "PROVIDER"], &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

/// `moat sign-ins forget`
pub fn forget() -> Result<u8, Error> {
    let state = User::current()?.state()?;
    // First what leads to the disks: whatever happens then, no session gets one of them.
    let Forgotten {
        sign_ins: forgotten,
        key,
    } = SignIn::forget_all(&state)?;
    let removed = forgotten.iter().try_for_each(|sign_in| forget_disk(&state, sign_in));
    say(&match forgotten.len() {
        0 => "no sign-in was kept".to_owned(),
        1 => "1 sign-in forgotten".to_owned(),
        more => format!("{more} sign-ins forgotten"),
    });
    if let Err(e) = key {
        say(&format!(
            "the key for them is still there, but Moat does not use it again: {e}"
        ));
    }
    if let Err(e) = removed {
        say(&format!(
            "no session gets them any more, but there are still disks. They go after 30 days without use: {e}"
        ));
        return Ok(EXIT_MOAT);
    }
    Ok(EXIT_OK)
}

/// Removes the disk, which `moat-vmd` has.
#[cfg(not(target_os = "macos"))]
fn forget_disk(_: &Path, sign_in: &SignIn) -> Result<(), Error> {
    let number = sign_in.number().get();
    Ok(moatvm_vmd::client::forget_kept(Path::new(moatvm_vmd::SOCKET), number).map(drop)?)
}

#[cfg(target_os = "macos")]
fn forget_disk(state: &Path, sign_in: &SignIn) -> Result<(), Error> {
    moatvm_session::sign_ins::forget_disk(state, sign_in)
}
