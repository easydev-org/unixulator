//! unixulator — run unmodified Linux ELF binaries on easyos by trapping
//! and translating their syscalls (FreeBSD-style syscall translation).
//!
//! Two backends behind one trap/translation core:
//!   * **base-linux** (`backend::ptrace`): a ptrace supervisor over a native Linux
//!     guest — what runs on a dev/CI Linux host today.
//!   * **easyos** (future): the same core driven by the easyos fault supervisor
//!     (`SET_SUPERVISOR`/`FAULT_INFO`/`TASK_RESUME`).
//!
//! Two translation modes (see `Linuxulator`):
//!   * **native** (base-linux default): the guest is a real Linux process, so fds,
//!     mmap, the dynamic linker and the clock are the kernel's own — we only
//!     intercept `exit`. Runs ANY Linux binary (static or dynamic, python, git...).
//!   * **translate** (easyos): full fd-table + ABI emulation, since easyos has no
//!     Linux kernel underneath. Selected with `--translate` (or on the easyos backend).

extern crate alloc;
// Core modules come from the library crate (shared with the easyos backend).
use unixulator::{arch, guest, translate, trap};
mod backend;

use backend::ptrace::PtraceTrap;
use translate::{HostConsole, HostFs, Linuxulator};
use trap::Trap;

fn usage() -> ! {
    eprintln!("usage: unixulator [--translate] <guest-elf> [args...]");
    std::process::exit(2);
}

fn main() {
    let mut argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        usage();
    }
    // Optional leading mode flag.
    let mut translate_mode = false;
    let mut guest_name: Option<String> = None;
    let mut rootfs: Option<String> = None;
    let mut fd_passthrough = false;
    // `--version` / `--help` / `--list-guests` work with no guest.
    if let Some(a) = argv.get(1) {
        match a.as_str() {
            "--version" => { println!("unixulator (arch {})", arch::NAME); std::process::exit(0); }
            "--list-guests" => {
                for g in guest::all() {
                    println!("{:<10} verified={}", g.name(), g.verified());
                }
                std::process::exit(0);
            }
            "--help" | "-h" => usage(),
            _ => {}
        }
    }
    while argv.len() > 2 && argv[1].starts_with("--") {
        match argv[1].as_str() {
            "--translate" => translate_mode = true,
            "--native" => translate_mode = false,
            "--guest" => {
                if argv.len() < 4 { eprintln!("--guest needs a name"); usage(); }
                guest_name = Some(argv[2].clone());
                argv.remove(2);
            }
            "--rootfs" => {
                if argv.len() < 4 { eprintln!("--rootfs needs a dir"); usage(); }
                rootfs = Some(argv[2].clone());
                argv.remove(2);
            }
            "--fd-passthrough" => { fd_passthrough = true; }
            _ => { eprintln!("unknown flag: {}", argv[1]); usage(); }
        }
        argv.remove(1);
    }
    if argv.len() < 2 {
        usage();
    }
    let prog = argv.remove(1);
    // `argv` still has our own argv[0] at index 0; the guest's argv[0] is the program
    // path (Command sets it), so pass only the arguments after it.
    let args = if argv.is_empty() { Vec::new() } else { argv[1..].to_vec() };

    // Resolve the guest ABI (default Linux). Unknown name -> error.
    let guest_abi: &'static dyn guest::GuestAbi = match guest_name.as_deref() {
        None => &guest::linux::Linux,
        Some(n) => match guest::by_name(n) {
            Some(g) => g,
            None => {
                eprintln!("unknown guest '{n}'; known:");
                for g in guest::all() { eprintln!("  {}", g.name()); }
                std::process::exit(2);
            }
        },
    };

    let foreign = !guest_abi.name().eq_ignore_ascii_case("linux");
    // A distro rootfs's own ld.so needs to find the rootfs's libs first (otherwise
    // the host's /etc/ld.so.cache / default dirs point at the host glibc).
    if let Some(ref rf) = rootfs {
        if translate_mode {
            let rf = rf.trim_end_matches('/');
            let dirs = [
                format!("{}/lib/x86_64-linux-gnu", rf),
                format!("{}/usr/lib/x86_64-linux-gnu", rf),
                format!("{}/lib64", rf),
                format!("{}/usr/lib64", rf),
                format!("{}/lib", rf),
                format!("{}/usr/lib", rf),
            ];
            let lp = dirs.join(":");
            std::env::set_var("LD_LIBRARY_PATH", lp);
        }
    }
    // Translate-mode Linux guest from a --rootfs: the host kernel loads the ELF's
    // PT_INTERP by absolute host path, so a distro binary would pick up the HOST's
    // ld.so (wrong glibc version -> stack smashing). Point PT_INTERP at the rootfs's
    // own ld.so via a short host-visible alias, in a copy of the binary.
    let spawn_prog: String = if translate_mode && guest_abi.name().eq_ignore_ascii_case("linux") {
        if let Some(ref rf) = rootfs {
            translate::patched_rootfs_exe(&prog, rf).unwrap_or_else(|| prog.clone())
        } else { prog.clone() }
    } else { prog.clone() };
    let mut trap = match PtraceTrap::spawn_guest_named(&spawn_prog, &args, foreign, guest_abi.name()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("unixulator: spawn {prog}: {e}");
            std::process::exit(1);
        }
    };
    // Base-linux default is native (real process -> real fds/mmap/ld.so); the full
    // translation core is used for the easyos backend or with --translate.
    let mut lu = if translate_mode {
        Linuxulator::new(HostConsole, HostFs{rootfs:rootfs.clone()})
    } else {
        Linuxulator::new_native(HostConsole, HostFs{rootfs:rootfs.clone()})
    };
    lu.set_guest(guest_abi);
    lu.rootfs = rootfs.clone();
    lu.fd_passthrough = fd_passthrough;

    let code = trap.run(&mut |t, regs| lu.translate(t, regs));
    std::process::exit(code);
}
