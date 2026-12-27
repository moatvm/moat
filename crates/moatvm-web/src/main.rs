//! `moat-web`: shows the user's running sessions in a browser on this machine, until Ctrl-C. `moat web` starts it.

use std::io::{self, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use moatvm_session::{Error, User, hide_memory};
use moatvm_web::{Web, serve};
use tokio::net::TcpListener;

const USAGE: &str = "\
Show the running sessions in a browser on this machine: the agent's terminal, open questions, the log.

Usage: moat web

Options:
  -h, --help     Print this help
  -V, --version  Print the version

Environment:
  MOAT_STATE_DIR  Where the sessions are, as for moat run

It prints a link that works once and for two minutes; Enter prints another one. It listens only at 127.0.0.1 and runs
until Ctrl-C. The sessions go on without it.

A session is shown in one place at a time: opening it in the browser takes it from the terminal, and moat attach takes it
back.
";

/// Moat itself has failed, or the arguments were not understood. As with moat.
const EXIT_MOAT: u8 = 125;
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match (args.next().as_ref().and_then(|arg| arg.to_str()), args.next()) {
        (None, None) => {}
        (Some("-h" | "--help"), _) => return print(USAGE),
        (Some("-V" | "--version"), _) => return print(concat!("moat-web ", env!("CARGO_PKG_VERSION"), "\n")),
        _ => {
            say("it takes no arguments\n\nRun 'moat web --help' for usage.");
            return ExitCode::from(EXIT_USAGE);
        }
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            say(&e.to_string());
            ExitCode::from(EXIT_MOAT)
        }
    }
}

/// Not `print!`, which panics when nobody reads it.
fn print(text: &str) -> ExitCode {
    match io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn say(text: &str) {
    let _ = writeln!(io::stderr(), "moat-web: {text}");
}

fn run() -> Result<(), Error> {
    let failed = |what: &str| {
        let what = what.to_owned();
        move |source| Error::Io { what, source }
    };
    if std::env::var_os("SUDO_UID").is_some() {
        return Err(Error::Invalid(
            "start it as you, not with sudo: it needs no root".to_owned(),
        ));
    }
    // The keys of the browsers are in there.
    hide_memory().map_err(failed("keep others out of the memory"))?;
    let state = User::current()?.state()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(failed("start the runtime"))?;
    runtime.block_on(async {
        // A port that is free now. With the same one each time, somebody else could wait there for the user.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(failed("listen at 127.0.0.1"))?;
        let port = listener.local_addr().map_err(failed("listen at 127.0.0.1"))?.port();
        let web = Web::new(state, port, || say("a browser has used the link"));
        let link = web.access().link().map_err(failed("make a link"))?;
        show(
            &link,
            "Enter prints another one, Ctrl-C ends this. The sessions go on without it.",
        );
        let printing = Arc::clone(&web);
        // Not from a task: reading from a terminal cannot be stopped, and the runtime would wait for it.
        thread::spawn(move || print_more(&printing));
        serve(listener, web).await;
        Ok(())
    })
}

fn show(link: &str, more: &str) {
    say(&format!(
        "open this link in a browser on this machine. It works once and for two minutes.\n\n  {link}\n\n{more}"
    ));
}

/// Another link for each time the user presses Enter.
fn print_more(web: &Web) {
    if !io::stdin().is_terminal() {
        return;
    }
    for line in io::stdin().lines() {
        let Ok(link) = line.and_then(|_| web.access().link()) else {
            return;
        };
        show(&link, "The browsers that are signed in stay so.");
    }
}
