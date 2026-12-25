//! x86_64 guest syscall interception via `int 0x80`.
//!
//! seL4 has no Linux syscall-delegation mechanism.  Guest `syscall`
//! instructions (`0f 05`) in executable pages are rewritten to the equally
//! sized `int 0x80` (`cd 80`), which enters the kernel's syscall dispatcher
//! with all Linux registers intact.  The kernel reads the seL4 syscall
//! number from RDX (the Linux third argument).  When RDX is not a valid seL4
//! syscall number the kernel delivers an UnknownSyscall fault to
//! linuxserver's fault endpoint.  When RDX collides with a seL4 syscall
//! number the kernel looks the capability up in the guest's root CNode; the
//! guest CNode carries a guard that no Linux argument can match, so the
//! lookup fails and the kernel delivers a CapFault to the same fault
//! endpoint.  linuxserver handles both as the Linux syscall and replies with
//! the edited register context (the syscall entry path applies it).
//!
//! `int 0x80` is exactly as long as `syscall` (2 bytes), so code layout and
//! branch targets are unchanged.

use yaxpeax_arch::LengthedInstruction;
use yaxpeax_x86::amd64::{InstDecoder, Opcode};

/// Find the most plausible instruction-stream start offset in the page.
///
/// Executable pages are materialised individually; an instruction can span
/// the boundary from the previous page, so a linear sweep from offset 0 may
/// start in the middle of an instruction and mis-decode the whole page (and
/// corrupt bytes that merely look like `0f 05`).  Try every offset 0..14 and
/// keep the one with the fewest decode errors (tie-break: fewest bytes).
fn best_alignment(page: &[u8], decoder: &InstDecoder) -> usize {
    let len = page.len();
    let mut best = 0usize;
    let mut best_err = usize::MAX;
    let mut best_insns = 0usize;
    for off in 0..15usize.min(len) {
        let mut i = off;
        let mut errs = 0usize;
        let mut insns = 0usize;
        while i < len {
            let avail = core::cmp::min(15, len - i);
            match decoder.decode_slice(&page[i..i + avail]) {
                Ok(inst) => {
                    let ilen = inst.len().to_const() as usize;
                    if ilen == 0 { errs += 1; i += 1; continue; }
                    insns += 1;
                    i += ilen;
                }
                Err(_) => { errs += 1; i += 1; }
            }
        }
        if errs < best_err || (errs == best_err && insns > best_insns) {
            best_err = errs;
            best_insns = insns;
            best = off;
        }
    }
    best
}

/// Rewrite guest syscalls in one 4 KiB executable page. Returns true when at
/// least one instruction was rewritten.
pub fn patch_syscalls_in_page(page: &mut [u8]) -> bool {
    let decoder = InstDecoder::default();
    let len = page.len();
    let start = best_alignment(page, &decoder);
    let mut i = start;
    let mut patched = false;
    while i < len {
        let avail = core::cmp::min(15, len - i);
        match decoder.decode_slice(&page[i..i + avail]) {
            Ok(inst) => {
                let ilen = inst.len().to_const() as usize;
                if ilen == 0 { i += 1; continue; }
                if inst.opcode() == Opcode::SYSCALL && ilen >= 2 && i + ilen <= len {
                    let end = i + ilen;
                    // `syscall` is 0f 05 at the end of the instruction (prefixes,
                    // if any, precede it).  Rewrite to int 0x80 (cd 80).
                    if page[end - 2] == 0x0f && page[end - 1] == 0x05 {
                        page[end - 2] = 0xcd;
                        page[end - 1] = 0x80;
                        patched = true;
                    }
                }
                i += ilen;
            }
            Err(_) => { i += 1; }
        }
    }
    patched
}

/// True when `target_off` (relative to the start of `span`, which must begin at
/// an instruction boundary) is the start of an instruction in a linear decode
/// of `span`.
pub fn is_insn_boundary(span: &[u8], target_off: usize) -> bool {
    let decoder = InstDecoder::default();
    let mut i = 0usize;
    while i < target_off {
        if i >= span.len() { return false; }
        let avail = core::cmp::min(15, span.len() - i);
        match decoder.decode_slice(&span[i..i + avail]) {
            Ok(inst) => {
                let ilen = inst.len().to_const() as usize;
                if ilen == 0 { return false; }
                i += ilen;
                if i > target_off { return false; }
            }
            Err(_) => return false,
        }
    }
    i == target_off
}

/// True when a `syscall` instruction (0f 05) starts at `target_off` in a
/// linear decode of `span` from offset 0.
pub fn syscall_prefix_at(span: &[u8], target_off: usize) -> bool {
    target_off + 2 <= span.len()
        && span[target_off] == 0x0f
        && span[target_off + 1] == 0x05
        && is_insn_boundary(span, target_off)
}
