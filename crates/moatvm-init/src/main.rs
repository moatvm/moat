//! `moat-init`, PID 1 in the microVM. The work is in the library; `docs/init.md` describes it.

fn main() {
    #[cfg(target_os = "linux")]
    moatvm_init::boot::run();

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("moat-init: runs only as PID 1 in a Linux microVM");
        std::process::exit(1);
    }
}
