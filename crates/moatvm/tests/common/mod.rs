//! What the tests of whole sessions share.

use std::fs;
use std::path::PathBuf;

use moatvm_session::{Machine, User};

/// `make test-session` and `make test-red-team` say in the environment where the parts are.
pub fn from_env(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} is set by make test-session and make test-red-team"))
        .into()
}

pub fn machine() -> Machine {
    Machine {
        state: from_env("MOAT_STATE_DIR"),
        parts: from_env("MOAT_LIB_DIR"),
    }
}

/// A repository of the user who called `make`, with one commit.
pub struct Project(pub PathBuf);

impl Project {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moat-session-{name}-{}", std::process::id()));
        let user = User::current().expect("user");
        user.private_dir(&dir).expect("a directory for the repository");
        let project = Self(dir);
        project.sh(
            r#"git init -q -b main; git config user.name Jane; git config user.email jane@example.com
            echo hello >README; git add .; git commit -qm start"#,
        );
        project
    }

    /// Runs a shell script as the user.
    pub fn sh(&self, script: &str) -> String {
        let mut command = User::current().expect("user").command("sh");
        let output = command.args(["-ec", script]).current_dir(&self.0).output().expect("sh");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{script}: {stderr}");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Nothing of any session is left, except for logs.
pub fn assert_clean() {
    let state = machine().state;
    let work: Vec<_> = fs::read_dir(state.join("work"))
        .expect("work")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name != ".lock")
        .collect();
    assert!(work.is_empty(), "{work:?}");
    let jails = fs::read_dir(state.join("vms/jail/firecracker")).expect("jails").count();
    assert_eq!(jails, 0);
}
