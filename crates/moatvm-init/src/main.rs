//! `moat-init`, PID 1 in the microVM, and a program there that encrypts what outlives it. The work is in the library; `docs/init.md` describes it.

fn main() {
    let args: Vec<_> = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if let Some(code) = moatvm_init::seal::main(&args) {
        std::process::exit(code.into());
    }

    #[cfg(target_os = "linux")]
    moatvm_init::boot::run();

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("moat-init: runs only as PID 1 in a Linux microVM");
        std::process::exit(1);
    }
}
