//! `moat-init seal` and `moat-init unseal`: copy one file to a disk that outlives the VM, and back. What is on the disk is
//! encrypted, and only a VM gets both the disk and the key (`docs/sign-ins.md`). This runs as a program of its own, not
//! as PID 1.
//!
//! On the disk are a random nonce and what XChaCha20-Poly1305 makes of the file, always as much as of the largest one. A
//! disk that starts with zeros has nothing on it.

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use moatvm_proto::seal::{HAS_ITS_OWN, KEY_VARIABLE, MAX, NOT_OPENED, TOO_LARGE};

const NONCE: usize = 24;
/// Says how long the file is, in front of it.
const LENGTH: usize = 4;
const TAG: usize = 16;
/// How much of the disk is used.
const SEALED: usize = NONCE + LENGTH + MAX + TAG;

/// Runs `moat-init seal FILE DISK` or `moat-init unseal DISK FILE` and returns the exit code. Nothing if the arguments are
/// for something else.
pub fn main(args: &[String]) -> Option<u8> {
    let [_, command, from, to] = args else {
        return None;
    };
    let copy = match command.as_str() {
        "seal" => seal,
        "unseal" => unseal,
        _ => return None,
    };
    let done = key().and_then(|key| copy(&key, Path::new(from), Path::new(to)));
    Some(done.unwrap_or_else(|e| {
        // Only what the system says: nothing of the file or the key.
        let _ = writeln!(io::stderr(), "moat-init: {command}: {e}");
        1
    }))
}

fn key() -> io::Result<XChaCha20Poly1305> {
    let key = std::env::var(KEY_VARIABLE)
        .ok()
        .and_then(|text| moatvm_proto::seal::parse(&text));
    let key = key.ok_or_else(|| io::Error::other("there is no key"))?;
    Ok(XChaCha20Poly1305::new(&key.into()))
}

/// Writes the file to the disk. If there is none, because the user has signed out, the disk gets zeros.
fn seal(key: &XChaCha20Poly1305, file: &Path, disk: &Path) -> io::Result<u8> {
    let sealed = match fs::metadata(file) {
        Ok(metadata) if metadata.is_file() => {
            let mut content = Vec::new();
            File::open(file)?.take(MAX as u64 + 1).read_to_end(&mut content)?;
            if content.len() > MAX {
                return Ok(TOO_LARGE);
            }
            encrypt(key, &content)?
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => vec![0; SEALED],
    };
    let mut disk = File::options().write(true).open(disk)?;
    disk.write_all(&sealed)?;
    disk.sync_all()?;
    Ok(0)
}

/// Writes the file with what is on the disk, for its user only. Without anything there is no file afterwards.
fn unseal(key: &XChaCha20Poly1305, disk: &Path, file: &Path) -> io::Result<u8> {
    // Also a link that leads nowhere: somebody has put it there.
    if file.symlink_metadata().is_ok() {
        return Ok(HAS_ITS_OWN);
    }
    let mut sealed = vec![0; SEALED];
    File::open(disk)?.read_exact(&mut sealed)?;
    if sealed[..NONCE].iter().all(|&byte| byte == 0) {
        return Ok(0);
    }
    let Some(content) = decrypt(key, &sealed) else {
        return Ok(NOT_OPENED);
    };
    if let Some(dir) = file.parent() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let mut file = File::options().write(true).create_new(true).mode(0o600).open(file)?;
    file.write_all(&content)?;
    Ok(0)
}

fn encrypt(key: &XChaCha20Poly1305, content: &[u8]) -> io::Result<Vec<u8>> {
    let mut nonce = [0; NONCE];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let length = u32::try_from(content.len()).map_err(io::Error::other)?;
    let mut plain = length.to_be_bytes().to_vec();
    plain.extend_from_slice(content);
    plain.resize(LENGTH + MAX, 0);
    let sealed = key
        .encrypt(&XNonce::from(nonce), plain.as_slice())
        .map_err(|_| io::Error::other("cannot encrypt"))?;
    Ok([nonce.as_slice(), &sealed].concat())
}

/// What was encrypted. Nothing if it was with another key, or if somebody has changed it.
fn decrypt(key: &XChaCha20Poly1305, sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, sealed) = sealed.split_first_chunk::<NONCE>()?;
    let plain = key.decrypt(&XNonce::from(*nonce), sealed).ok()?;
    let (length, content) = plain.split_first_chunk::<LENGTH>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    content.get(..length).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(byte: u8) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&[byte; 32].into())
    }

    #[test]
    fn only_the_same_key_opens_it() {
        let key = cipher(1);
        for content in [&b""[..], b"token", &[7; MAX]] {
            let sealed = encrypt(&key, content).expect("encrypt");
            assert_eq!(sealed.len(), SEALED, "its size says nothing");
            assert_eq!(decrypt(&key, &sealed).as_deref(), Some(content));
            assert_eq!(decrypt(&cipher(2), &sealed), None);
            assert_ne!(encrypt(&key, content).expect("encrypt"), sealed, "another nonce");
        }
    }

    #[test]
    fn what_somebody_has_changed_is_not_opened() {
        let key = cipher(1);
        let sealed = encrypt(&key, b"token").expect("encrypt");
        assert!(!sealed.windows(5).any(|part| part == b"token"));
        for at in [0, NONCE, NONCE + LENGTH, SEALED - TAG, SEALED - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert_eq!(decrypt(&key, &changed), None, "{at}");
        }
        for short in [0, NONCE, SEALED - 1] {
            assert_eq!(decrypt(&key, &sealed[..short]), None, "{short}");
        }
    }

    #[test]
    fn arguments_for_something_else() {
        for args in [
            &["/sbin/moat-init"][..],
            &["moat-init", "seal", "a"],
            &["moat-init", "x", "a", "b"],
        ] {
            let args: Vec<_> = args.iter().map(|&arg| arg.to_owned()).collect();
            assert_eq!(main(&args), None);
        }
    }
}
