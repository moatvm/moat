//! What host and guest agree on for `moat-init seal` and `moat-init unseal`, which copy a file to a disk that outlives the VM
//! and back (`docs/sign-ins.md`). The host starts them like any other program.

/// How large the file can be.
pub const MAX: usize = 64 << 10;
/// The environment variable with the key, in hexadecimal digits.
pub const KEY_VARIABLE: &str = "MOAT_SEAL_KEY";
/// Exit code of `seal` if the file is larger than [`MAX`].
pub const TOO_LARGE: u8 = 3;
/// Exit code of `unseal` if there is a file already.
pub const HAS_ITS_OWN: u8 = 4;
/// Exit code of `unseal` if what is on the disk was not written with this key.
pub const NOT_OPENED: u8 = 5;

pub type Key = [u8; 32];

pub fn format(key: &Key) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The key that [`format()`] has written.
pub fn parse(text: &str) -> Option<Key> {
    let digits = text.as_bytes();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut key = Key::default();
    for (byte, digits) in key.iter_mut().zip(digits.chunks(2)) {
        *byte = u8::from_str_radix(str::from_utf8(digits).ok()?, 16).ok()?;
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_as_text() {
        let key: Key = std::array::from_fn(|i| i as u8 * 7);
        let text = format(&key);
        assert_eq!(parse(&text), Some(key));
        for wrong in [
            "",
            &text[1..],
            &format!("{text}00"),
            &text.replace("00", "+0"),
            &"ä".repeat(32),
        ] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }
}
