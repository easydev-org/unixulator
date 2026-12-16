//! Linux syscall translation core (backend-agnostic).
//!
//! Each handler receives the guest's syscall args and guest-memory access via the
//! [`Trap`], and returns an [`Action`]. This is the "linux_sysent[]" analogue from
//! FreeBSD's linuxulator: a table from Linux syscall number to a translator.
//!
//! The hello milestone needs `write` and `exit`/`exit_group`. The layout below is
//! the growth point for `read`, `openat`, `brk`/`mmap`, `clock_gettime`, etc.

use crate::trap::{Action, Regs, Trap};

/// x86_64 Linux syscall numbers we translate (a subset of `asm/unistd_64.h`).
#[allow(dead_code)] // READ is used once read() translation lands.
pub mod nr {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const EXIT: u64 = 60;
    pub const EXIT_GROUP: u64 = 231;
}

/// Where the guest's stdout/stderr go. In the base-linux backend the supervisor's
/// own fd 1/2 ARE the same console, so a translated write just writes through. The
/// easyos backend will route to the guest's UART/console channel instead.
pub trait Console {
    fn write(&mut self, fd: u64, buf: &[u8]);
}

/// A plain "write to the supervisor's own stdio" console (base-linux default).
pub struct HostConsole;

impl Console for HostConsole {
    fn write(&mut self, fd: u64, buf: &[u8]) {
        let out = if fd == 2 { 2 } else { 1 };
        // SAFETY: writing our own buffer to our own fd; lengths are bounded by the
        // caller's `len` clamp. `write(2)` does not retain the pointer.
        unsafe {
            libc::write(out, buf.as_ptr() as *const libc::c_void, buf.len());
        }
    }
}

/// The full translation table, invoked at every guest syscall entry.
///
/// Returns the [`Action`] the backend should apply. Any syscall we do not (yet)
/// translate is `Pass`ed through to the host kernel, so a guest only breaks on the
/// features we have not implemented — the linuxulator grows syscall by syscall.
pub fn translate<T: Trap, C: Console>(trap: &mut T, console: &mut C, regs: &mut Regs) -> Action {
    match regs.nr {
        nr::WRITE => {
            let fd = regs.a[0];
            let ptr = regs.a[1];
            let len = regs.a[2] as usize;
            // Clamp: a userspace supervisor must never trust an unbounded guest len.
            let mut cap = alloc_vec_zeroed(len.min(64 * 1024));
            let got = trap.read_mem(ptr, &mut cap);
            console.write(fd, &cap[..got]);
            // Suppress the guest's own write and tell it the full length was written
            // (the linuxulator performed the effect), so buffered writers (stdio)
            // do not retry.
            Action::Return(len as u64)
        }
        nr::EXIT | nr::EXIT_GROUP => Action::Exit(regs.a[0] as i32),
        _ => Action::Pass,
    }
}

fn alloc_vec_zeroed(n: usize) -> Vec<u8> {
    vec![0u8; n]
}
