//! Runs the programs that make what a VM needs.

use std::io::{self, Write};
use std::process::{Command, Stdio};

/// Runs a command and returns its output. If it fails, the error has what it wrote to stderr.
pub fn run(command: &mut Command) -> io::Result<Vec<u8>> {
    run_with_input(command, b"")
}

pub fn run_with_input(command: &mut Command, input: &[u8]) -> io::Result<Vec<u8>> {
    let name = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A command that ends early says why on stderr.
        let _ = stdin.write_all(input);
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let message: String = String::from_utf8_lossy(&output.stderr)
            .trim()
            .chars()
            .take(500)
            .collect();
        return Err(io::Error::other(format!("{name}: {}: {message}", output.status)));
    }
    Ok(output.stdout)
}
