//! The secret behind the sign-ins that are kept (`docs/sign-ins.md`): the disks are encrypted, and this opens them. On macOS
//! it is in the user's keychain, elsewhere in a file of the user's, away from the disks, which `moat-vmd` has.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use moatvm_proto::seal::Key;
use sha2::{Digest, Sha256};

use crate::files;
use crate::state;

/// The key for one disk, so that a VM does not learn those of others. The secret is made if there is none yet.
///
/// macOS may want to ask the user first. Then this calls `ask` and waits for the answer. Without `ask` it is an error.
pub(crate) fn for_disk(state: &Path, disk: u64, ask: Option<&dyn Fn()>) -> io::Result<Key> {
    let secret = match place::read(state, ask)? {
        Some(secret) => secret,
        None => {
            let _sign_ins = state::lock_sign_ins(state)?;
            // Another session may have made it meanwhile.
            match place::read(state, ask)? {
                Some(secret) => secret,
                None => {
                    let secret = files::random()?;
                    place::write(state, &secret, ask)?;
                    secret
                }
            }
        }
    };
    Ok(derive(&secret, disk))
}

/// Removes the secret. The next one is another one, even if this fails. The caller has the lock on the sign-ins.
pub(crate) fn forget(state: &Path) -> io::Result<()> {
    place::remove(state)
}

/// Both parts have a fixed size, so a plain hash is enough.
fn derive(secret: &Key, disk: u64) -> Key {
    let mut hash = Sha256::new();
    hash.update(secret);
    hash.update(disk.to_be_bytes());
    hash.finalize().into()
}

fn parse(secret: &[u8]) -> io::Result<Key> {
    secret
        .try_into()
        .map_err(|_| io::Error::other("the key for the sign-ins is broken. moat sign-ins forget removes it"))
}

/// Writes a file that only the user can read. If this is interrupted, there is no half of it. The caller has the lock.
fn write_file(file: &Path, content: &[u8]) -> io::Result<()> {
    let new = file.with_extension("new");
    let mut options = OpenOptions::new();
    let mut out = options.write(true).create(true).truncate(true).mode(0o600).open(&new)?;
    out.write_all(content)?;
    out.sync_all()?;
    fs::rename(&new, file)
}

/// Reads a file of [`write_file`], and nothing if there is none.
fn read_file(file: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut content = Vec::new();
    match File::open(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?.take(1024).read_to_end(&mut content)?,
    };
    Ok(Some(content))
}

fn remove_file(file: &Path) -> io::Result<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn file(state: &Path, name: &str) -> io::Result<PathBuf> {
    Ok(state::sign_ins(state).map_err(io::Error::other)?.join(name))
}

/// The keychain. For macOS every version of `moat` is another program, as long as it has no signature with a Developer ID, and
/// a new one can read what an old one has put there only if the user allows it. Each secret has a name of its own, which
/// is in a file: without the file nobody comes to an old one, even if macOS has not removed it.
#[cfg(target_os = "macos")]
mod place {
    use std::io;
    use std::path::Path;

    use moatvm_proto::seal::Key;
    use security_framework::base::{Error, Result};
    use security_framework::item::{ItemClass, ItemSearchOptions, Reference, SearchResult};
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework::passwords::{get_generic_password, set_generic_password};

    use super::{file, read_file, remove_file, write_file};

    /// What it is called in Keychain Access.
    const SERVICE: &str = "Moat sign-ins";
    const NAME: &str = "key-name";
    /// `errSecItemNotFound`
    const NOT_FOUND: i32 = -25300;
    /// `errSecInteractionNotAllowed` and `errSecAuthFailed`: what macOS says if it may not ask.
    const MUST_ASK: [i32; 2] = [-25308, -25293];

    pub fn read(state: &Path, ask: Option<&dyn Fn()>) -> io::Result<Option<Key>> {
        let Some(name) = name(state)? else {
            return Ok(None);
        };
        match quietly_first(ask, || get_generic_password(SERVICE, &name)) {
            Ok(secret) => super::parse(&secret).map(Some),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(failed(&e)),
        }
    }

    pub fn write(state: &Path, secret: &Key, ask: Option<&dyn Fn()>) -> io::Result<()> {
        let name = format!(
            "{} {:016x}",
            state.display(),
            u64::from_ne_bytes(crate::files::random()?)
        );
        quietly_first(ask, || set_generic_password(SERVICE, &name, secret)).map_err(|e| failed(&e))?;
        write_file(&file(state, NAME)?, name.as_bytes())
    }

    pub fn remove(state: &Path) -> io::Result<()> {
        let Some(name) = name(state)? else {
            return Ok(());
        };
        remove_file(&file(state, NAME)?)?;
        // Not with `delete_generic_password`: that refuses to remove what another version of `moat` has made.
        for item in find(&name)? {
            if let SearchResult::Ref(Reference::KeychainItem(item)) = item {
                item.delete();
            }
        }
        // It does not say how it went.
        if find(&name)?.is_empty() {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "macOS does not remove it from the keychain, where it is called \"{SERVICE}\""
        )))
    }

    fn find(name: &str) -> io::Result<Vec<SearchResult>> {
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(name);
        match search.load_refs(true).search() {
            Err(e) if e.code() == NOT_FOUND => Ok(Vec::new()),
            found => found.map_err(|e| failed(&e)),
        }
    }

    fn name(state: &Path) -> io::Result<Option<String>> {
        let name = read_file(&file(state, NAME)?)?;
        name.map(|name| String::from_utf8(name).map_err(io::Error::other))
            .transpose()
    }

    /// Lets macOS ask only if it has to, and only after `ask` has told the user: the question comes up on the screen of the
    /// Mac, and they may be somewhere else. Without anybody at the terminal it would hold up a script for good.
    fn quietly_first<T>(ask: Option<&dyn Fn()>, run: impl Fn() -> Result<T>) -> Result<T> {
        let quiet = SecKeychain::disable_user_interaction()?;
        let done = run();
        drop(quiet);
        match (done, ask) {
            (Err(e), Some(ask)) if MUST_ASK.contains(&e.code()) => {
                ask();
                run()
            }
            (done, _) => done,
        }
    }

    fn failed(e: &Error) -> io::Error {
        io::Error::other(match e.code() {
            code if MUST_ASK.contains(&code) => {
                "macOS does not let this version of moat use the keychain. If you allow it at the next session at a terminal of \
                 this Mac, it works in scripts too"
                    .to_owned()
            }
            _ => format!("the keychain: {e}"),
        })
    }
}

/// A file.
#[cfg(not(target_os = "macos"))]
mod place {
    use std::io;
    use std::path::Path;

    use moatvm_proto::seal::Key;

    use super::{file, read_file, remove_file, write_file};

    const NAME: &str = "key";

    pub fn read(state: &Path, _ask: Option<&dyn Fn()>) -> io::Result<Option<Key>> {
        let secret = read_file(&file(state, NAME)?)?;
        secret.map(|secret| super::parse(&secret)).transpose()
    }

    pub fn write(state: &Path, secret: &Key, _ask: Option<&dyn Fn()>) -> io::Result<()> {
        write_file(&file(state, NAME)?, secret)
    }

    pub fn remove(state: &Path) -> io::Result<()> {
        remove_file(&file(state, NAME)?)
    }
}

#[cfg(test)]
#[cfg(not(target_os = "macos"))]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn a_key_for_each_disk_until_it_is_forgotten() {
        let state = std::env::temp_dir().join(format!("moat-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        state::prepare(&state).expect("prepare");
        let key = |disk| for_disk(&state, disk, None).expect("key");
        let first = key(1);
        assert_eq!(key(1), first);
        assert_ne!(key(2), first);
        let file = state.join("sign-ins/key");
        assert_eq!(fs::metadata(&file).expect("metadata").mode() & 0o777, 0o600);
        assert_ne!(fs::read(&file).expect("read"), first, "a VM does not get this one");

        forget(&state).expect("forget");
        forget(&state).expect("there is none any more");
        assert!(!file.exists());
        assert_ne!(key(1), first);

        fs::write(&file, "short").expect("write");
        let error = for_disk(&state, 1, None).expect_err("broken");
        assert!(error.to_string().contains("moat sign-ins forget"), "{error}");
        fs::remove_dir_all(&state).expect("remove");
    }
}
