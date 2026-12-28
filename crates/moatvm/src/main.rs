//! The `moat` command line tool. Argument handling is in [`cli`]; this file only wires it to the process.

use std::io;
use std::process::ExitCode;

mod ask;
mod cli;
mod images;
mod log;
mod outputs;
mod run;
mod sessions;
mod sign_ins;
mod table;
mod trust;
mod web;

fn main() -> ExitCode {
    // Not locked: during a session other threads write to these streams as well.
    let code = cli::run(std::env::args_os().skip(1), &mut io::stdout(), &mut io::stderr());
    ExitCode::from(code)
}
