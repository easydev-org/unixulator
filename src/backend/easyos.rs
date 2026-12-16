//! easyos backend — drive the translation core from the easyos microkernel's
//! syscall-delegation supervisor (kernel commit f1e1c1f, easyrt commit b1ceabd).
//!
//! STATUS: **verified end-to-end** (2026-12). On a qemu+KVM boot of the kernel with
//! syscall delegation, a supervisor probe spawned a Linux ABI binary (linked at
//! 0x8000000000, using the `syscall` instruction), marked it with `SET_LINUX_SUP`,
//! and the kernel delegated its `syscall`s: the supervisor read
//! `nr=1 (write), a0=1, a1=buf, len=6` then `nr=60 (exit)` via `SUP_GETREGS`, ran a
//! translated side effect, resumed with `SUP_SET_RET`, and the guest ran write→exit
//! with no #PF/#GP.
//!
//! What works: the full control path (trap → read regs → translate → set ret → resume).
//!
//! What is BLOCKED on the kernel (easy-os-kernel#4): a supervisor runs with its OWN
//! CR3, so it cannot read/write the guest's memory (the `buf`/`path` arguments). That
//! needs `SYS_SUP_READMEM/WRITEMEM`. Until then the backend can translate *scalar*
//! syscalls (exit, close, lseek, dup, ...) but not buffer-carrying ones
//! (write/read/openat/getdents) — it can see the pointers but not dereference them.
//!
//! Also: easyos requires guest ELF base ≥ USER_BASE (0x8000000000); glibc statics
//! (base 0x400000) cannot be re-based there — link guests freestanding or musl high.
//!
//! This module is the reference design; wiring it into a no_std `easyrt` binary is
//! the `unixulator-easyos` bin (std core not usable here; a no_std port of
//! `translate` is the remaining work). Kept as documentation + the exact syscall
//! contract the supervisor uses.

#![allow(dead_code)]

/// The syscall numbers a supervisor drives (easyrt: `easyrt::sys::*`, or raw `int 0x80`).
pub mod syscalls {
    pub const SET_LINUX_SUP: u64 = 129; // (guest_tid, notif_slot) -> 1/0
    pub const SUP_GETREGS: u64 = 130; // (guest_tid, gpr_idx) -> value
    pub const SUP_SETREGS: u64 = 131; // (guest_tid, gpr_idx, value) -> 1/0
    pub const SUP_SET_RET: u64 = 132; // (guest_tid, retval) -> 1/0 (set rax, adv rip, resume)
}

/// Guest GPR indices for the x86_64 TrapFrame layout (kernel src/arch/x86_64/idt.rs).
///
/// NB: the kernel's `LINUX_PC_IDX` is 18, but `rip` is word 17 and word 18 is `cs`.
/// The supervisor should advance word 17 itself before `SUP_SET_RET` (as the verified
/// probe does) until the kernel constant is corrected (easy-os-kernel#4).
pub mod reg_x86_64 {
    pub const R10: usize = 5;
    pub const R9: usize = 6;
    pub const R8: usize = 7;
    pub const RDI: usize = 9;
    pub const RSI: usize = 10;
    pub const RDX: usize = 11;
    pub const RAX: usize = 14; // syscall nr on entry, return value on exit
    pub const RIP: usize = 17; // correct index (kernel constant says 18 = cs)
}

/// The supervisor loop in prose (the verified probe's shape):
///
/// ```text
/// notif = create_fault_notification()
/// tid   = spawn_suspended(guest_elf)          // guest must be linked >= 0x8000_0000_0000
/// SET_LINUX_SUP(tid, notif); task_start(tid)
/// loop {
///     wait_notify(notif)
///     nr  = SUP_GETREGS(tid, RAX)
///     a0  = SUP_GETREGS(tid, RDI); a1 = SUP_GETREGS(tid, RSI); ...
///     ret = translate(nr, [a0,a1,...])         // the shared translate core
///     rip = SUP_GETREGS(tid, RIP); SUP_SETREGS(tid, RIP, rip+2)  // skip syscall insn
///     SUP_SETREGS(tid, RAX, ret)
///     SUP_SET_RET(tid, ret)                    // resume
/// }
/// ```
pub struct EasyosBackend;
