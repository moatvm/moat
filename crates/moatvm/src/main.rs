//! The `moat` command line tool. Argument handling is in [`cli`]; this file only wires it to the process.

use std::io;
use std::process::ExitCode;

mod cli;

fn main() -> ExitCode {
    let code = cli::run(
        std::env::args_os().skip(1),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code)
}
