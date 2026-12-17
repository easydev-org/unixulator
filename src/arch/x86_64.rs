//! x86_64 syscall-register mapping (the classic x86_64 Linux ABI).
//!
//! syscall nr = rax (original in `orig_rax` at the entry stop); args = rdi, rsi,
//! rdx, r10, r8, r9; return value = rax. To make the kernel skip a syscall we set
//! `orig_rax` to a value with no handler (`-1`) and write our own value to rax.

use crate::trap::Regs;

pub type URegs = libc::user_regs_struct;

/// Read the tracee's registers (x86_64: PTRACE_GETREGS, a single struct copy).
pub fn getregs(tid: i32) -> URegs {
    // SAFETY: zeroed POD; PTRACE_GETREGS fills it for a stopped tracee.
    let mut r: URegs = unsafe { core::mem::zeroed() };
    unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGS,
            tid,
            0 as *mut libc::c_void,
            &mut r as *mut _ as *mut libc::c_void,
        );
    }
    r
}

/// Write the tracee's registers.
pub fn setregs(tid: i32, r: &URegs) {
    unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGS,
            tid,
            0 as *mut libc::c_void,
            r as *const _ as *mut libc::c_void,
        );
    }
}

/// Extract the syscall nr + args at an entry stop.
pub fn extract(r: &URegs) -> Regs {
    Regs { nr: r.orig_rax, a: [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9], arg4_alt: r.rcx, ret: 0, sp: r.rsp, rip: r.rip }
}

/// Rewrite the six arg registers (Action::Rewrite).
pub fn set_args_n(r: &mut URegs, argc: usize, a: [u64; 6]) {
    if argc > 0 { r.rdi = a[0]; }
    if argc > 1 { r.rsi = a[1]; }
    if argc > 2 { r.rdx = a[2]; }
    if argc > 3 { r.r10 = a[3]; }
    if argc > 4 { r.r8 = a[4]; }
    if argc > 5 { r.r9 = a[5]; }
}

pub fn set_args(r: &mut URegs, a: [u64; 6]) {
    r.rdi = a[0];
    r.rsi = a[1];
    r.rdx = a[2];
    r.r10 = a[3];
    r.r8 = a[4];
    r.r9 = a[5];
}

/// Make the kernel skip this syscall (Action::Return) and set the return value.
/// We poison orig_rax so no handler runs; the caller sets rax.
pub fn suppress(r: &mut URegs, ret: u64) {
    // Use a harmless, always-valid Linux syscall (getpid=39) instead of an invalid
    // number. An invalid `orig_rax` makes the kernel return -ENOSYS and SET THE CARRY
    // FLAG; a CF-sensitive guest syscall stub (e.g. FreeBSD's Go runtime does
    // `syscall; jae ok`) then treats it as an error even though we overwrite rax at
    // the exit stop. A valid syscall leaves CF clear, so the stub sees success.
    r.orig_rax = 39; // getpid — side-effect free
    r.rax = ret;
}

/// Write the return value register and CLEAR the carry flag (used at the exit
/// stop). A CF-sensitive guest syscall stub (FreeBSD's Go runtime does
/// `syscall; jae ok`) reads CF to tell success from error; the host kernel leaves CF
/// in an arbitrary state, so we force CF=0 (success) and set the return value.
pub fn set_ret(r: &mut URegs, v: u64) {
    r.rax = v;
    r.eflags &= !1; // clear CF
}
