//! riscv64 syscall-register mapping (the riscv64 Linux ABI).
//!
//! syscall nr = a7; args = a0..a5; return value = a0. To skip a syscall we set the
//! nr to a value with no handler (`-1`) and write our own value to a0.
//!
//! qemu-only in phase 1 (no easyos riscv64 kernel yet). Like arm64, riscv64 uses
//! GETREGSET/SETREGSET(NT_PRSTATUS); its `user_regs_struct` has named fields.

use crate::trap::Regs;

pub type URegs = libc::user_regs_struct;

pub fn getregs(tid: i32) -> URegs {
    // SAFETY: zeroed POD; GETREGSET/NT_PRSTATUS fills a user_regs_struct for riscv64.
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
    Regs { nr: r.a7, a: [r.a0, r.a1, r.a2, r.a3, r.a4, r.a5], arg4_alt: 0, ret: 0, sp: 0 }
}

pub fn set_args(r: &mut URegs, a: [u64; 6]) {
    r.a0 = a[0]; r.a1 = a[1]; r.a2 = a[2];
    r.a3 = a[3]; r.a4 = a[4]; r.a5 = a[5];
}

pub fn suppress(r: &mut URegs, ret: u64) {
    r.a7 = u64::MAX; // no such syscall
    r.a0 = ret;
}

pub fn set_ret(r: &mut URegs, v: u64) {
    r.a0 = v;
}
