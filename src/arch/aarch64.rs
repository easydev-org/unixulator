//! aarch64 syscall-register mapping (the arm64 Linux ABI).
//!
//! syscall nr = x8; args = x0..x5; return value = x0. To skip a syscall we set the
//! nr to a value with no handler (`-1`) and write our own value to x0.
//!
//! aarch64 has no `user_regs_struct` PTRACE_GETREGS/SETREGS: registers are read and
//! written through `PTRACE_GETREGSET`/`PTRACE_SETREGSET` with `NT_PRSTATUS` into a
//! `user_regs_struct` (which here is `regs[31], sp, pc, pstate`). That is what
//! `getregs`/`setregs` below do. A base-linux ptrace run on real arm64 additionally
//! needs the arm64 syscall numbers in `translate::nr`.

use crate::trap::Regs;

pub type URegs = libc::user_regs_struct;

/// Syscall-register selectors (x8 = nr, x0..x5 = args, x0 = ret).
const NR_REG: usize = 8;
const RET_REG: usize = 0;
const ARG_REGS: [usize; 6] = [0, 1, 2, 3, 4, 5];

/// Read the tracee's registers via GETREGSET(NT_PRSTATUS).
pub fn getregs(tid: i32) -> URegs {
    // SAFETY: zeroed POD; GETREGSET/NT_PRSTATUS fills a user_regs_struct for arm64.
    let mut r: URegs = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: &mut r as *mut _ as *mut libc::c_void,
        iov_len: std::mem::size_of::<URegs>(),
    };
    unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            tid,
            libc::NT_PRSTATUS as *mut libc::c_void,
            &mut iov as *mut _ as *mut libc::c_void,
        );
    }
    r
}

/// Write the tracee's registers via SETREGSET(NT_PRSTATUS).
pub fn setregs(tid: i32, r: &URegs) {
    let mut iov = libc::iovec {
        iov_base: r as *const _ as *mut libc::c_void,
        iov_len: std::mem::size_of::<URegs>(),
    };
    unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            tid,
            libc::NT_PRSTATUS as *mut libc::c_void,
            &mut iov as *mut _ as *mut libc::c_void,
        );
    }
}

pub fn extract(r: &URegs) -> Regs {
    Regs {
        nr: r.regs[NR_REG],
        a: [
            r.regs[ARG_REGS[0]], r.regs[ARG_REGS[1]], r.regs[ARG_REGS[2]],
            r.regs[ARG_REGS[3]], r.regs[ARG_REGS[4]], r.regs[ARG_REGS[5]],
        ],
        arg4_alt: 0, ret: 0,
    }
}

pub fn set_args(r: &mut URegs, a: [u64; 6]) {
    for i in 0..6 { r.regs[ARG_REGS[i]] = a[i]; }
}

pub fn suppress(r: &mut URegs, ret: u64) {
    r.regs[NR_REG] = u64::MAX; // no such syscall
    r.regs[RET_REG] = ret;
}

pub fn set_ret(r: &mut URegs, v: u64) {
    r.regs[RET_REG] = v;
}
