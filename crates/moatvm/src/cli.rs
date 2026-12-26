//! Command line handling for `moat`.
//!
//! Moat is in early development: there are no commands yet, only `--help` and `--version`. The commands planned for
//! the first release are in `docs/concept.md`.

use std::ffi::OsString;
use std::io::Write;

/// The command succeeded.
const EXIT_OK: u8 = 0;
/// Writing the output failed, for example because the reader closed the pipe.
const EXIT_IO: u8 = 1;
/// The arguments were not understood.
const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Run coding agents in a microVM with egress and ingress you control.

Usage: moat [OPTIONS]

Options:
  -h, --help     Print this help
  -V, --version  Print the version

Moat is in early development: there are no commands yet.
See https://github.com/moatvm/moat for the plan.
";

/// Runs `moat` with `args` (without the program name) and returns the exit code.
///
/// Regular output goes to `out` and errors go to `err`, so tests can capture both.
pub fn run<I>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let result = match args.into_iter().next() {
        None => write!(out, "{USAGE}").map(|()| EXIT_OK),
        Some(arg) => match arg.to_str() {
            Some("-h" | "--help") => write!(out, "{USAGE}").map(|()| EXIT_OK),
            Some("-V" | "--version") => writeln!(out, "moat {}", env!("CARGO_PKG_VERSION")).map(|()| EXIT_OK),
            _ => writeln!(
                err,
                "moat: unknown argument '{}'\n\nRun 'moat --help' for usage.",
                arg.display()
            )
            .map(|()| EXIT_USAGE),
        },
    };
    result.unwrap_or(EXIT_IO)
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn run_with(args: &[&str]) -> (u8, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(args.iter().map(OsString::from), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("stdout is UTF-8"),
            String::from_utf8(err).expect("stderr is UTF-8"),
        )
    }

    #[test]
    fn exit_code_and_output() {
        struct Case {
            args: &'static [&'static str],
            code: u8,
            out: &'static str,
            err: &'static str,
        }
        let version: &str = concat!("moat ", env!("CARGO_PKG_VERSION"), "\n");
        let unknown = "moat: unknown argument 'run'\n\nRun 'moat --help' for usage.\n";
        #[rustfmt::skip]
        let cases = [
            Case { args: &[], code: EXIT_OK, out: USAGE, err: "" },
            Case { args: &["--help"], code: EXIT_OK, out: USAGE, err: "" },
            Case { args: &["-h"], code: EXIT_OK, out: USAGE, err: "" },
            Case { args: &["--version"], code: EXIT_OK, out: version, err: "" },
            Case { args: &["-V"], code: EXIT_OK, out: version, err: "" },
            Case { args: &["run", "claude"], code: EXIT_USAGE, out: "", err: unknown },
        ];
        for case in cases {
            let (code, out, err) = run_with(case.args);
            assert_eq!(code, case.code, "exit code for {:?}", case.args);
            assert_eq!(out, case.out, "stdout for {:?}", case.args);
            assert_eq!(err, case.err, "stderr for {:?}", case.args);
        }
    }

    #[test]
    fn failed_write_is_reported() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let code = run([OsString::from("--version")], &mut Closed, &mut Vec::new());
        assert_eq!(code, EXIT_IO);
    }
}
