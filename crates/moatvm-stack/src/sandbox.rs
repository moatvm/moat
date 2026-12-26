//! Locks this process in, so that whoever takes it over has nothing but the sockets it holds.

use std::ffi::{CStr, c_char, c_int};
use std::fs::File;
use std::io;
use std::net::UdpSocket;
use std::ptr;

/// Everything is denied, and system calls are allowed as far as nothing else stops them.
///
/// It has to be version 3: `(deny default)` of version 1 lets a process read the environment of the user's other
/// processes, where API keys are. The tests try that.
const PROFILE: &CStr = c"(version 3)(deny default)(allow syscall*)";

// The declarations are those in `sandbox.h`.
#[allow(unsafe_code, reason = "there are no bindings for sandbox.h")]
unsafe extern "C" {
    /// `sandbox.h`. Deprecated since macOS 10.8, without anything in its place for a program like this one.
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

/// Locks the process in, for good, and looks whether that has worked. After an error it must not go on.
pub fn lock() -> Result<(), String> {
    init(PROFILE)?;
    // The profile language is Apple's own and not documented. If a new macOS understands it in another way, this must
    // not go unnoticed.
    let open = File::open("/").map(drop);
    let network = UdpSocket::bind("127.0.0.1:0").map(drop);
    for (what, result) in [("open a file", open), ("use the network", network)] {
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied) {
            return Err(format!("the sandbox does not work: it can still {what}"));
        }
    }
    Ok(())
}

#[allow(unsafe_code, reason = "calls the functions above")]
fn init(profile: &CStr) -> Result<(), String> {
    let mut error = ptr::null_mut();
    // SAFETY: both pointers are valid during the call, and the profile ends with a zero byte. With 0 for the flags the
    // text is the profile itself and not the name of one.
    if unsafe { sandbox_init(profile.as_ptr(), 0, &raw mut error) } == 0 {
        return Ok(());
    }
    if error.is_null() {
        return Err("sandbox_init failed".to_owned());
    }
    // SAFETY: after a failure it points to a string that ends with a zero byte and is ours until it is freed, which
    // happens once and after the last use.
    let message = unsafe {
        let message = CStr::from_ptr(error).to_string_lossy().into_owned();
        sandbox_free_error(error);
        message
    };
    Err(format!("sandbox_init failed: {message}"))
}
