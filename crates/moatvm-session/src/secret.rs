//! The secret behind the sign-ins that are kept (`docs/sign-ins.md`): the disks are encrypted, and this opens them. On macOS
//! it is in the user's keychain, elsewhere in a file of the user's, away from the disks, which `moat-vmd` has.

use std::io;
use std::path::Path;

use moatvm_proto::seal::Key;
use sha2::{Digest, Sha256};

use crate::state;

/// The key for one disk, so that a VM does not learn those of others. The secret is made if there is none yet.
///
/// macOS may want to ask the user whether this program may read the keychain. Without `may_ask` that is an error.
pub(crate) fn for_disk(state: &Path, disk: u64, may_ask: bool) -> io::Result<Key> {
    let secret = match place::read(state, may_ask)? {
        Some(secret) => secret,
        None => {
            let _all = state::lock_all(state)?;
            // Another session may have made it meanwhile.
            match place::read(state, may_ask)? {
                Some(secret) => secret,
                None => {
                    let secret = state::random()?;
                    place::write(state, &secret, may_ask)?;
                    secret
                }
            }
        }
    };
    Ok(derive(&secret, disk))
}

/// Removes the secret. Nothing opens the disks after that, wherever copies of them are.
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

#[cfg(target_os = "macos")]
mod place {
    use std::io;
    use std::path::Path;

    use moatvm_proto::seal::Key;
    use security_framework::base::Error;
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

    /// What it is called in Keychain Access. The account is the state directory, because each has its own.
    const SERVICE: &str = "Moat sign-ins";
    /// `errSecItemNotFound`
    const NOT_FOUND: i32 = -25300;
    /// `errSecInteractionNotAllowed`
    const MUST_ASK: i32 = -25308;

    pub fn read(state: &Path, may_ask: bool) -> io::Result<Option<Key>> {
        match quietly(may_ask, || get_generic_password(SERVICE, &account(state)))? {
            Ok(secret) => super::parse(&secret).map(Some),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(failed(&e)),
        }
    }

    pub fn write(state: &Path, secret: &Key, may_ask: bool) -> io::Result<()> {
        quietly(may_ask, || set_generic_password(SERVICE, &account(state), secret))?.map_err(|e| failed(&e))
    }

    pub fn remove(state: &Path) -> io::Result<()> {
        match delete_generic_password(SERVICE, &account(state)) {
            Err(e) if e.code() != NOT_FOUND => Err(failed(&e)),
            _ => Ok(()),
        }
    }

    fn account(state: &Path) -> String {
        state.display().to_string()
    }

    /// Without anybody at the terminal, a question of macOS would hold up a script for good.
    fn quietly<T>(may_ask: bool, run: impl FnOnce() -> T) -> io::Result<T> {
        let _quiet = if may_ask {
            None
        } else {
            Some(SecKeychain::disable_user_interaction().map_err(|e| failed(&e))?)
        };
        Ok(run())
    }

    fn failed(e: &Error) -> io::Error {
        io::Error::other(match e.code() {
            MUST_ASK => {
                "macOS has to ask you first whether this version of moat may use the keychain. Start a session at a \
                         terminal of this Mac once"
                    .to_owned()
            }
            _ => format!("the keychain: {e}"),
        })
    }
}

#[cfg(not(target_os = "macos"))]
mod place {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};

    use moatvm_proto::seal::Key;

    use crate::state;

    pub fn read(state: &Path, _may_ask: bool) -> io::Result<Option<Key>> {
        let mut secret = Vec::new();
        match File::open(file(state)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?.take(1024).read_to_end(&mut secret)?,
        };
        super::parse(&secret).map(Some)
    }

    /// Nobody else writes it at the same time. If this is interrupted, there is no half of it.
    pub fn write(state: &Path, secret: &Key, _may_ask: bool) -> io::Result<()> {
        let file = file(state)?;
        let new = file.with_extension("new");
        let mut options = OpenOptions::new();
        let mut out = options.write(true).create(true).truncate(true).mode(0o600).open(&new)?;
        out.write_all(secret)?;
        out.sync_all()?;
        fs::rename(&new, &file)
    }

    pub fn remove(state: &Path) -> io::Result<()> {
        match fs::remove_file(file(state)?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn file(state: &Path) -> io::Result<PathBuf> {
        Ok(state::sign_ins(state).map_err(io::Error::other)?.join("key"))
    }
}

#[cfg(test)]
#[cfg(not(target_os = "macos"))]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn a_key_for_each_disk_until_it_is_forgotten() {
        let state = std::env::temp_dir().join(format!("moat-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        state::prepare(&state).expect("prepare");
        let key = |disk| for_disk(&state, disk, false).expect("key");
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
        let error = for_disk(&state, 1, false).expect_err("broken");
        assert!(error.to_string().contains("moat sign-ins forget"), "{error}");
        fs::remove_dir_all(&state).expect("remove");
    }
}
