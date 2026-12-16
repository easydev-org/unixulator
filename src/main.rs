//! easy-os-linuxulator — run unmodified Linux ELF binaries on easyos by trapping
//! and translating their syscalls (FreeBSD-linuxulator style).
//!
//! Two backends behind one translation core:
//!   * **base-linux** (`backend::ptrace`): ptrace supervisor over a native Linux
//!     guest — this is what runs on a dev/CI Linux host today.
//!   * **easyos** (future): the same core driven by the easyos fault supervisor
//!     (`SET_SUPERVISOR`/`FAULT_INFO`/`TASK_RESUME`).
//!
//! The translation table (`translate`) is written once and reused by both.

mod backend;
mod translate;
mod trap;

use backend::ptrace::PtraceTrap;
use translate::HostConsole;
use trap::Trap;

fn usage() -> ! {
    eprintln!("usage: linuxulator <guest-elf> [args...]");
    std::process::exit(2);
}

fn main() {
    let mut argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        usage();
    }
    let prog = argv.remove(1);
    let args = argv; // remaining argv (argv[0] stays the program name for Command)

    let mut trap = match PtraceTrap::spawn(&prog, &args) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("linuxulator: spawn {prog}: {e}");
            std::process::exit(1);
        }
    };
    let mut console = HostConsole;

    let code = trap.run(&mut |t, regs| {
        translate::translate(t, &mut console, regs)
    });
    std::process::exit(code);
}
