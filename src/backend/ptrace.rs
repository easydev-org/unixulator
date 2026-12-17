//! base-linux backend: a `PTRACE_SYSCALL` supervisor over a native Linux
//! guest, following **all threads** (`PTRACE_O_TRACECLONE`) so a multi-threaded
//! guest has every thread's syscalls translated — not just the main one.
//!
//! The guest is exec'd as an ordinary Linux process (an unmodified ELF). We
//! `PTRACE_TRACEME` it before exec, trace every syscall entry/exit, and translate.
//! This is the base-linux analogue of the easyos `SET_SUPERVISOR` path.

use crate::trap::{Action, Regs, Trap};
use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

/// Per-thread supervisor state. Each traced thread has its own entry/exit phase
/// and pending suppressed return value (they do not share a syscall boundary).
#[derive(Default)]
struct Thread {
    in_syscall: bool,
    suppress_ret: Option<u64>,
    /// After the guest's next syscall returns, fill `len` bytes at the returned
    /// address (rax) from supervisor host fd `hfd` at offset `off` (file-mmap emulation).
    pending_fill: Option<(i32, u64, u64)>,
    /// Pending illumos mmapobj: (host_fd, res_ptr, n_ptr, base_vaddr, span). At the
    /// syscall-exit of the anon mmap that maps the whole span, the backend fills each
    /// PT_LOAD from the file and writes mmapobj_result_t[].
    pending_mmapobj: Option<(i32, u64, u64, u64, u64)>,
    /// Pending illumos MAP_ALIGN: (len, align). At exit the mmap returned a base; trim
    /// head/tail so the surviving region is `align`-aligned and `len` bytes.
    pending_align: Option<(u64, u64)>,
    /// Pending illumos brk: the requested new break (0 means "query current break").
    /// At syscall-exit the backend converts Linux's return (new break / old break on
    /// failure) to illumos semantics: brk(0)->current break, brk(nva)->0 on success.
    pending_brk: Option<u64>,
    /// One-shot single-step budget for tracing the exact crash RIP (UX_SSTEP).
    sstep_budget: i32,
    prev_sstep_rip: u64,
    last_nr: u64,
}

static STORE_BASE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub struct PtraceTrap {
    /// Kept so the guest process is reaped/owned for our lifetime (its pid/threads
    /// are driven via ptrace, not the `Child` API, but dropping it releases the slot).
    #[allow(dead_code)]
    child: Child,
    /// tid -> per-thread state. All threads are traced (TRACECLONE/FORK/VFORK).
    threads: HashMap<i32, Thread>,
    /// The registered "current" tid for the Trap::read_mem/write_mem calls that
    /// happen while handling a syscall on that thread.
    cur: i32,
    /// Exit code once the whole process group has exited.
    exit_code: Option<i32>,
    /// Pending Action::ThreadCreate requests, keyed by the cloning (parent) tid. When
    /// the matching PTRACE_EVENT_CLONE arrives, the new thread's RIP/RDI/TLS are set
    /// from here so it starts at `entry(arg)`.
    pending_thread: HashMap<i32, (u64, u64, u64)>,
    /// New-tid -> (entry,arg,tls) to apply at the child's first (SIGSTOP) stop.
    wait_child_start: HashMap<i32, (u64, u64, u64)>,
    /// New-tid -> full (entry,rsp,r8,r9,r12) for NetBSD-style thread start.
    pending_regs: HashMap<i32, (u64, u64, u64, u64, u64)>,
    /// True for illumos guests: enables int $0xd2 fast-syscall trap handling.
    guest_is_illumos: bool,
    /// illumos cross-object dynamic symbol resolution: global symbol name -> absolute
    /// address, accumulated from each mmapobj'd object's dynamic symbol table (defined
    /// symbols). Undefined symbols in later objects are bound against this map (libc
    /// loads before libshell, so libshell's __stack_chk_guard etc. resolve here).
    ill_symtab: HashMap<Vec<u8>, u64>,
    /// illumos ET_EXEC main executable path: re-apply its COPY/GLOB_DAT relocs after each
    /// library mmapobj (illumos ld.so binds the main object's COPY before the definer is
    /// mapped, leaving data imports zero).
    ill_main: Option<String>,
    ill_interp: Option<(String, u64)>,
    ill_interp_reg: bool,
    /// ld.so exports registered eagerly at startup (dlopen/dlsym/_ld_libc/...), so the
    /// main executable's and any early object's dl* references bind to ld.so, not 0.
    ill_interp_exports: Option<HashMap<Vec<u8>, u64>>,
    /// For illumos: re-apply main COPY/GLOB_DAT relocs for the first N syscalls so
    /// a COPY like __iob (whose source libc._iob is only filled during libc init,
    /// after our initial reloc pass) gets refreshed. Countdown; 0 = done.
    reloc_reapply: u32,
    /// Address of the main executable's __iob COPY (0 if none); illumos COPY semantics
    /// bind libc's own __iob references to it.
    ill_main_iob: u64,
    /// All COPY relocations in the main executable: symbol name -> r_offset (destination).
    /// illumos COPY semantics: libc's own references to these must bind to the main's copy.
    ill_main_copies: HashMap<Vec<u8>, u64>,
}



/// Return the PIE load base (guest entry - ELF e_entry) if `path` is ET_DYN.
fn pie_load_base(path: &str, guest_entry: u64) -> Option<u64> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(path).ok()?;
    let mut eh = [0u8; 32];
    f.read_at(&mut eh, 0).ok()?;
    if &eh[0..4] != b"\x7fELF" || eh[4] != 2 { return None; }
    if u16::from_le_bytes([eh[16], eh[17]]) != 3 { return None; }
    let e_entry = u64::from_le_bytes([eh[24],eh[25],eh[26],eh[27],eh[28],eh[29],eh[30],eh[31]]);
    Some(guest_entry.wrapping_sub(e_entry))
}

/// Overwrite the value of auxv entry `ty` on the guest's initial stack (best effort).
unsafe fn set_auxv_value(tid: i32, sp: u64, ty: u64, val: u64) {
    let peek = |a: u64| libc::ptrace(libc::PTRACE_PEEKDATA, tid, a as *mut libc::c_void, 0 as *mut libc::c_void) as u64;
    let poke = |a: u64, v: u64| { libc::ptrace(libc::PTRACE_POKEDATA, tid, a as *mut libc::c_void, v as *mut libc::c_void); };
    let argc = peek(sp);
    if argc > 65536 { return; }
    let mut p = sp + 8 + (argc + 1) * 8;
    let mut g = 0; while g < 65536 && peek(p) != 0 { p += 8; g += 1; }
    p += 8; // auxv start
    for _ in 0..512 {
        let t = peek(p);
        if t == 0 { break; }
        if t == ty { poke(p + 8, val); return; }
        p += 16;
    }
}

/// Self-relocate a foreign static-PIE in the guest at exec time. A PIE exec'd with no
/// PT_INTERP is not relocated by the Linux kernel, so its R_X86_64_RELATIVE relocs are
/// unapplied and PLT/GOT jumps go to wrong addresses. Compute the load bias from
/// (guest entry - e_entry) and add it to every RELATIVE reloc target.
unsafe fn self_relocate_pie(tid: i32, path: &str, guest_entry: u64) {
    use std::os::unix::fs::FileExt;
    let f = match std::fs::File::open(path) { Ok(f) => f, Err(_) => return };
    let mut eh = [0u8; 64];
    if f.read_at(&mut eh, 0).unwrap_or(0) < 64 || &eh[0..4] != b"\x7fELF" || eh[4] != 2 { return; }
    if u16::from_le_bytes([eh[16], eh[17]]) != 3 { return; } // ET_DYN only
    let rd16 = |o: usize| u16::from_le_bytes([eh[o], eh[o+1]]) as u64;
    let rd64 = |o: usize| u64::from_le_bytes([eh[o],eh[o+1],eh[o+2],eh[o+3],eh[o+4],eh[o+5],eh[o+6],eh[o+7]]);
    let e_entry = rd64(24);
    let e_phoff = rd64(32);
    let e_phentsize = rd16(54);
    let e_phnum = rd16(56);
    let bias = guest_entry.wrapping_sub(e_entry);
    let load_of = |va: u64| -> u64 {
        for i in 0..e_phnum {
            let mut ph = [0u8; 56];
            if f.read_at(&mut ph, e_phoff + i * e_phentsize).unwrap_or(0) < 56 { break; }
            if u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]) != 1 { continue; }
            let p_off = u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
            let p_va  = u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]);
            let p_sz  = u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]);
            if va >= p_va && va < p_va + p_sz { return p_off + (va - p_va); }
        }
        0
    };
    let mut dyn_va = 0u64; let mut dyn_sz = 0u64;
    for i in 0..e_phnum {
        let mut ph = [0u8; 56];
        if f.read_at(&mut ph, e_phoff + i * e_phentsize).unwrap_or(0) < 56 { break; }
        if u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]) == 2 {
            dyn_va = u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]);
            dyn_sz = u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]);
        }
    }
    if dyn_va == 0 { return; }
    let dyn_off = load_of(dyn_va);
    if dyn_off == 0 { return; }
    let mut rela_va = 0u64; let mut rela_sz = 0u64;
    for i in 0..(dyn_sz/16) as usize {
        let mut d = [0u8; 16];
        if f.read_at(&mut d, dyn_off + (i as u64)*16).unwrap_or(0) < 16 { break; }
        let tag = u64::from_le_bytes([d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]]);
        let val = u64::from_le_bytes([d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]]);
        if tag == 0 { break; }
        if tag == 7 { rela_va = val; } else if tag == 8 { rela_sz = val; }
    }
    if rela_va == 0 || rela_sz == 0 { return; }
    let rela_off = load_of(rela_va);
    if rela_off == 0 { return; }
    let poke = |a: u64, v: u64| { libc::ptrace(libc::PTRACE_POKEDATA, tid, a as *mut libc::c_void, v as *mut libc::c_void); };
    for i in 0..(rela_sz/24) as usize {
        let mut r = [0u8; 24];
        if f.read_at(&mut r, rela_off + (i as u64)*24).unwrap_or(0) < 24 { break; }
        let r_offset = u64::from_le_bytes([r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7]]);
        let r_type = u64::from_le_bytes([r[8],r[9],r[10],r[11],r[12],r[13],r[14],r[15]]) as u32;
        let addend = u64::from_le_bytes([r[16],r[17],r[18],r[19],r[20],r[21],r[22],r[23]]);
        if r_type != 8 { continue; } // R_X86_64_RELATIVE
        poke(bias.wrapping_add(r_offset), bias.wrapping_add(addend));
    }
}

/// Rewrite the Linux initial-stack auxiliary vector to FreeBSD numbering in place,
/// Augment the Linux auxv for an illumos guest: illumos's Runtime Link-Editor needs
/// AT_SUN_LDELF(2004) = the interpreter's (ld.so) own ELF header (= AT_BASE) and
/// AT_SUN_LDDATA(2016) = its data segment, plus AT_SUN_PLATFORM(2008). Linux provides
/// AT_BASE(7) but not the AT_SUN_* aliases. We reuse Linux-only auxv slots (which illumos
/// ignores) to carry them. Also set AT_SUN_HWCAP(2009)=0.
unsafe fn augment_illumos_auxv(tid: i32, sp: u64) {
    let peek = |a: u64| libc::ptrace(libc::PTRACE_PEEKDATA, tid, a as *mut libc::c_void, 0 as *mut libc::c_void) as u64;
    let poke = |a: u64, v: u64| { libc::ptrace(libc::PTRACE_POKEDATA, tid, a as *mut libc::c_void, v as *mut libc::c_void); };
    let argc = peek(sp);
    if argc > 65536 { return; }
    let mut p = sp + 8 + (argc + 1) * 8;
    let mut g = 0; while g < 65536 && peek(p) != 0 { p += 8; g += 1; }
    p += 8; // auxv start
    let mut ld_base = 0u64;
    let mut slots: Vec<u64> = Vec::new(); // auxv entry addresses by index
    for _ in 0..256 {
        let t = peek(p);
        if t == 0 { break; }
        if t == 7 { ld_base = peek(p + 8); } // AT_BASE = ld.so ehdr
        slots.push(p);
        p += 16;
    }
    // Reuse Linux-only slots for illumos AT_SUN_* entries.
    let mut used = 0;
    for &sp_addr in &slots {
        let t = peek(sp_addr);
        // Linux-only / illumos-ignorable types we can repurpose.
        let repurpose = matches!(t, 51 | 26 | 16 | 17 | 33);
        if !repurpose { continue; }
        let (nt, nv) = match used {
            0 => (2004u64, ld_base),          // AT_SUN_LDELF = ld.so ELF header
            1 => (2016u64, ld_base.wrapping_add(0x61000)), // AT_SUN_LDDATA = ld.so RW LOAD
            2 => (2009u64, 0u64),             // AT_SUN_HWCAP
            3 => (2017u64, 0u64),             // AT_SUN_AUXFLAGS
            _ => (2007u64, 4096u64),          // AT_SUN_LPAGESZ
        };
        poke(sp_addr, nt);
        poke(sp_addr + 8, nv);
        used += 1;
        if used >= 5 { break; }
    }
}

/// so a real FreeBSD libc/crt reads sane values (issue: BSD env shim). Walks
/// argc/argv/envp then the auxv [type,val] pairs at `sp`. Linux AT_HWCAP(16) becomes
/// FreeBSD AT_HWCAP(25); Linux AT_CLOCKTICK/others that collide with FreeBSD's
/// AT_CANARY(16)/AT_OSRELDATE(18) etc. are dropped or retyped. Best-effort: only
/// retypes slots (no count change) to stay within the existing stack area.
unsafe fn fixup_freebsd_auxv(tid: i32, sp: u64) {
    let peek = |a: u64| -> u64 {
        libc::ptrace(libc::PTRACE_PEEKDATA, tid, a as *mut libc::c_void, 0 as *mut libc::c_void) as u64
    };
    let poke = |a: u64, v: u64| {
        libc::ptrace(libc::PTRACE_POKEDATA, tid, a as *mut libc::c_void, v as *mut libc::c_void);
    };
    let argc = peek(sp) as u64;
    if argc > 4096 { return; }
    let mut p = sp + 8 + (argc + 1) * 8; // skip argv[argc] and its NULL
    // envp: skip until a NULL
    let mut guard = 0;
    while peek(p) != 0 && guard < 65536 { p += 8; guard += 1; }
    p += 8; // skip envp NULL -> auxv start
    // auxv pairs
    let mut i = 0;
    while i < 256 {
        let ty = peek(p);
        if ty == 0 { break; } // AT_NULL
        let val = peek(p + 8);
        // Linux->FreeBSD type remap for the ones that matter.
        let nty = match ty {
            16 => 25u64,      // Linux AT_HWCAP -> FreeBSD AT_HWCAP (also provides cpu_feature source)
            17 => 6u64,       // Linux AT_CLKTCK -> harmless (FreeBSD 6 is PAGESZ; overwritten below)
            23 => 0u64,       // Linux AT_SECURE -> drop (FreeBSD AT_STACKPROT differs)
            26 => 26u64,      // AT_HWCAP2 same
            _ => ty,
        };
        if nty != ty {
            if nty == 0 {
                // neutralise: make it AT_IGNORE(1) with val 0
                poke(p, 1);
            } else {
                poke(p, nty);
            }
        }
        // Ensure AT_PAGESZ(6) carries 4096 and AT_HWCAP(25) is non-zero-ish.
        if ty == 6 { poke(p + 8, 4096); }
        p += 16;
        i += 1;
    }
    let _ = val_unused(peek);
}
fn val_unused(_f: impl Fn(u64) -> u64) {}


fn elf_interp(path: &str) -> Option<String> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(path).ok()?;
    let mut eh = [0u8; 64];
    if f.read_at(&mut eh, 0).ok()? < 64 || &eh[0..4] != b"\x7fELF" { return None; }
    let e_phoff = u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
    let e_phentsize = u16::from_le_bytes([eh[54],eh[55]]) as u64;
    let e_phnum = u16::from_le_bytes([eh[56],eh[57]]) as u64;
    for i in 0..e_phnum {
        let mut ph = [0u8; 56];
        if f.read_at(&mut ph, e_phoff + i*e_phentsize).ok()? < 56 { break; }
        if u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]) == 3 {
            let off = u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
            let sz = u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]);
            let mut b = vec![0u8; sz as usize];
            f.read_at(&mut b, off).ok()?;
            if let Some(nul) = b.iter().position(|&c| c == 0) { b.truncate(nul); }
            return String::from_utf8(b).ok();
        }
    }
    None
}

fn register_exports_at(path: &str, base: u64, map: &mut std::collections::HashMap<Vec<u8>, u64>) {
    use std::os::unix::fs::FileExt;
    let f = match std::fs::File::open(path) { Ok(f) => f, Err(_) => return };
    let mut eh = [0u8; 64];
    if f.read_at(&mut eh, 0).unwrap_or(0) < 64 || &eh[0..4] != b"\x7fELF" { return; }
    let e_phoff = u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
    let e_phentsize = u16::from_le_bytes([eh[54],eh[55]]) as u64;
    let e_phnum = u16::from_le_bytes([eh[56],eh[57]]) as u64;
    let mut loads: Vec<(u64,u64,u64)> = Vec::new(); let mut dyn_off=0u64; let mut dyn_sz=0u64;
    for i in 0..e_phnum {
        let mut ph=[0u8;56]; if f.read_at(&mut ph, e_phoff+i*e_phentsize).unwrap_or(0)<56 { break; }
        let t=u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]);
        if t==1 { loads.push((u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]),u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]),u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]))); }
        else if t==2 { dyn_off=u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]); dyn_sz=u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]); }
    }
    if dyn_sz==0 { return; }
    let v2o=|va:u64|->Option<u64>{ for &(pv,po,fs) in &loads { if va>=pv && va<pv+fs { return Some(po+(va-pv)); } } None };
    let mut symt=0u64; let mut strt=0u64; let mut hashv=0u64; let mut d=[0u8;16];
    for i in 0..(dyn_sz/16) as usize {
        if f.read_at(&mut d, dyn_off+(i as u64)*16).unwrap_or(0)<16 { break; }
        let tag=u64::from_le_bytes([d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]]);
        let val=u64::from_le_bytes([d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]]);
        if tag==0 { break; }
        match tag { 6=>symt=val, 5=>strt=val, 4=>hashv=val, _=>{} }
    }
    if symt==0||strt==0||hashv==0 { return; }
    let (so,sto,ho)=(v2o(symt).unwrap_or(0),v2o(strt).unwrap_or(0),v2o(hashv).unwrap_or(0));
    if so==0||sto==0||ho==0 { return; }
    let mut hd=[0u8;8]; if f.read_at(&mut hd,ho).unwrap_or(0)<8 { return; }
    let nchain=u32::from_le_bytes([hd[4],hd[5],hd[6],hd[7]]) as u64;
    if nchain==0||nchain>400000 { return; }
    for i in 0..nchain {
        let mut se=[0u8;24]; if f.read_at(&mut se, so+i*24).unwrap_or(0)<24 { break; }
        let shn=u16::from_le_bytes([se[6],se[7]]);
        if shn==0||shn==0xfff1 { continue; }
        let stv=u64::from_le_bytes([se[8],se[9],se[10],se[11],se[12],se[13],se[14],se[15]]);
        let stn=u32::from_le_bytes([se[0],se[1],se[2],se[3]]) as u64;
        if stn==0 { continue; }
        let mut nm=Vec::new(); let mut b=[0u8;1]; let mut o=sto+stn;
        while f.read_at(&mut b,o).unwrap_or(0)==1 && b[0]!=0 && nm.len()<256 { nm.push(b[0]); o+=1; }
        if !nm.is_empty() { map.entry(nm).or_insert(base.wrapping_add(stv)); }
    }
}


/// Scan an ET_EXEC main executable's dynamic relocs for a COPY of `__iob`/`_iob`
/// and return its r_offset (the main's .bss address). illumos COPY semantics make
/// this address authoritative for ALL references to __iob, including libc's own.
fn find_main_iob_copy(path: &str) -> u64 {
    use std::os::unix::fs::FileExt;
    let f = match std::fs::File::open(path) { Ok(f)=>f, Err(_)=>return 0 };
    let mut eh=[0u8;64];
    if f.read_at(&mut eh,0).unwrap_or(0)<64 || &eh[0..4]!=b"\x7fELF" || eh[4]!=2 { return 0; }
    if u16::from_le_bytes([eh[16],eh[17]])!=2 { return 0; } // ET_EXEC only (the main is ET_EXEC)
    let e_phoff=u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
    let e_phentsize=u16::from_le_bytes([eh[54],eh[55]]) as u64;
    let e_phnum=u16::from_le_bytes([eh[56],eh[57]]) as u64;
    let mut dyn_off=0u64; let mut dyn_sz=0u64;
    let mut loads:Vec<(u64,u64,u64)>=Vec::new();
    for i in 0..e_phnum {
        let mut ph=[0u8;56];
        if f.read_at(&mut ph, e_phoff+i*e_phentsize).unwrap_or(0)<56 { break; }
        let t=u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]);
        if t==1 { loads.push((u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]),
                             u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]),
                             u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]))); }
        else if t==2 { dyn_off=u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
                       dyn_sz=u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]); }
    }
    if dyn_sz==0 { return 0; }
    let va2off=|va:u64|->Option<u64>{ for &(pv,po,fs) in &loads { if va>=pv && va<pv+fs { return Some(po+(va-pv)); } } None };
    let mut rela_va=0u64; let mut rela_sz=0u64; let mut symtab_va=0u64; let mut strtab_va=0u64;
    let mut d=[0u8;16];
    for i in 0..(dyn_sz/16) as usize {
        if f.read_at(&mut d, dyn_off+(i as u64)*16).unwrap_or(0)<16 { break; }
        let tag=u64::from_le_bytes([d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]]);
        let val=u64::from_le_bytes([d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]]);
        if tag==0 { break; }
        match tag { 7=>rela_va=val, 8=>rela_sz=val, 6=>symtab_va=val, 5=>strtab_va=val, _=>{} }
    }
    if rela_va==0||rela_sz==0||symtab_va==0 { return 0; }
    let symtab_off=va2off(symtab_va).unwrap_or(0);
    let strtab_off=va2off(strtab_va).unwrap_or(0);
    let rela_off=va2off(rela_va).unwrap_or(0);
    if symtab_off==0||rela_off==0 { return 0; }
    let mut rb=[0u8;24];
    for i in 0..(rela_sz/24) as usize {
        if f.read_at(&mut rb, rela_off+(i as u64)*24).unwrap_or(0)<24 { break; }
        let r_offset=u64::from_le_bytes([rb[0],rb[1],rb[2],rb[3],rb[4],rb[5],rb[6],rb[7]]);
        let r_info=u64::from_le_bytes([rb[8],rb[9],rb[10],rb[11],rb[12],rb[13],rb[14],rb[15]]);
        if (r_info & 0xffff_ffff)!=5 { continue; }
        let r_sym=(r_info>>32) as u32;
        let mut se=[0u8;24];
        if f.read_at(&mut se, symtab_off+(r_sym as u64)*24).unwrap_or(0)<24 { continue; }
        let st_name=u32::from_le_bytes([se[0],se[1],se[2],se[3]]) as u64;
        if strtab_off==0||st_name==0 { continue; }
        let mut nm=Vec::new(); let mut b=[0u8;1]; let mut o=strtab_off+st_name;
        while f.read_at(&mut b,o).unwrap_or(0)==1 && b[0]!=0 && nm.len()<64 { nm.push(b[0]); o+=1; }
        if nm==b"__iob" || nm==b"_iob" { return r_offset; }
    }
    0
}


/// Scan the main executable's dynamic relocs for ALL R_X86_64_COPY relocations and
/// return (symbol_name, r_offset) for each. Needed because illumos COPY semantics make
/// the main's copy authoritative for the defining library's own references too (e.g.
/// __iob, optind, optarg, __stack_chk_guard), otherwise libc's getopt/fflush write to
/// its own now-unused copy and the main's stays stale.
fn find_main_copies(path: &str) -> Vec<(Vec<u8>, u64)> {
    use std::os::unix::fs::FileExt;
    let mut out = Vec::new();
    let f = match std::fs::File::open(path) { Ok(f)=>f, Err(_)=>return out };
    let mut eh=[0u8;64];
    if f.read_at(&mut eh,0).unwrap_or(0)<64 || &eh[0..4]!=b"\x7fELF" || eh[4]!=2 { return out; }
    let e_phoff=u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
    let e_phentsize=u16::from_le_bytes([eh[54],eh[55]]) as u64;
    let e_phnum=u16::from_le_bytes([eh[56],eh[57]]) as u64;
    let mut dyn_off=0u64; let mut dyn_sz=0u64;
    let mut loads:Vec<(u64,u64,u64)>=Vec::new();
    for i in 0..e_phnum {
        let mut ph=[0u8;56];
        if f.read_at(&mut ph, e_phoff+i*e_phentsize).unwrap_or(0)<56 { break; }
        let t=u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]);
        if t==1 { loads.push((u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]),
                             u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]),
                             u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]))); }
        else if t==2 { dyn_off=u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
                       dyn_sz=u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]); }
    }
    if dyn_sz==0 { return out; }
    let va2off=|va:u64|->Option<u64>{ for &(pv,po,fs) in &loads { if va>=pv && va<pv+fs { return Some(po+(va-pv)); } } None };
    let mut rela_va=0u64; let mut rela_sz=0u64; let mut symtab_va=0u64; let mut strtab_va=0u64;
    let mut d=[0u8;16];
    for i in 0..(dyn_sz/16) as usize {
        if f.read_at(&mut d, dyn_off+(i as u64)*16).unwrap_or(0)<16 { break; }
        let tag=u64::from_le_bytes([d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]]);
        let val=u64::from_le_bytes([d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]]);
        if tag==0 { break; }
        match tag { 7=>rela_va=val, 8=>rela_sz=val, 6=>symtab_va=val, 5=>strtab_va=val, _=>{} }
    }
    if rela_va==0||rela_sz==0||symtab_va==0 { return out; }
    let symtab_off=va2off(symtab_va).unwrap_or(0);
    let strtab_off=va2off(strtab_va).unwrap_or(0);
    let rela_off=va2off(rela_va).unwrap_or(0);
    if symtab_off==0||rela_off==0 { return out; }
    let mut rb=[0u8;24];
    for i in 0..(rela_sz/24) as usize {
        if f.read_at(&mut rb, rela_off+(i as u64)*24).unwrap_or(0)<24 { break; }
        let r_offset=u64::from_le_bytes([rb[0],rb[1],rb[2],rb[3],rb[4],rb[5],rb[6],rb[7]]);
        let r_info=u64::from_le_bytes([rb[8],rb[9],rb[10],rb[11],rb[12],rb[13],rb[14],rb[15]]);
        if (r_info & 0xffff_ffff)!=5 { continue; }
        let r_sym=(r_info>>32) as u32;
        let mut se=[0u8;24];
        if f.read_at(&mut se, symtab_off+(r_sym as u64)*24).unwrap_or(0)<24 { continue; }
        let st_name=u32::from_le_bytes([se[0],se[1],se[2],se[3]]) as u64;
        if strtab_off==0||st_name==0 { continue; }
        let mut nm=Vec::new(); let mut b=[0u8;1]; let mut o=strtab_off+st_name;
        while f.read_at(&mut b,o).unwrap_or(0)==1 && b[0]!=0 && nm.len()<64 { nm.push(b[0]); o+=1; }
        if !nm.is_empty() { out.push((nm, r_offset)); }
    }
    out
}

impl PtraceTrap {
    /// Spawn `prog args...` under a ptrace supervisor stopped at exec.
    pub fn spawn(prog: &str, args: &[String]) -> std::io::Result<Self> {
        Self::spawn_guest_named(prog, args, false, "linux")
    }

    /// Spawn with an explicit "foreign guest" flag. A non-Linux guest expects its
    /// entry register conventions from its own kernel; e.g. FreeBSD's Go `_rt0`
    /// reads `argc` via `%rdi` = initial stack pointer, whereas Linux enters with
    /// `%rdi` undefined. When `foreign` is set, we set `%rdi = %rsp` at the exec stop
    /// so the guest's startup can read argc/argv/auxv the way its runtime expects.
    /// Like `spawn_guest` but also knows the guest OS name so the entry/auxv
    /// fix-ups can be per-OS (FreeBSD auxv numbering differs from NetBSD/etc.).
    pub fn spawn_guest_named(prog: &str, args: &[String], foreign: bool, guest: &str) -> std::io::Result<Self> {
        let mut cmd = Command::new(prog);
        cmd.args(args);
        // SAFETY: `pre_exec` runs in the forked child before exec; PTRACE_TRACEME is
        // async-signal-safe and makes this child traceable by its parent.
        unsafe {
            cmd.pre_exec(|| {
                if libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    0 as *mut libc::c_void,
                    0 as *mut libc::c_void,
                ) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // Detect a Go binary (its runtime reads argc from 0(%rsp); C crt needs
        // entry %rsp == 8 mod 16). Scan the file for the Go buildinfo magic.
        let is_go = std::fs::read(prog).ok().map(|b| {
            b.windows(14).any(|w| w == b"\xff Go buildinf:")
                || b.windows(9).any(|w| w == b"go1.")
        }).unwrap_or(false);
        let child = cmd.spawn()?;
        let main_tid = child.id() as i32;
        let mut status = 0i32;
        let mut ill_interp_info: Option<(String, u64)> = None;
        let mut ill_interp_exports_init: Option<HashMap<Vec<u8>, u64>> = None;
        let ill_main_copies_init: HashMap<Vec<u8>, u64> = if guest.eq_ignore_ascii_case("illumos") {
            let v = find_main_copies(&prog); v.into_iter().collect()
        } else { HashMap::new() };
        let ill_main_iob_init: u64 = *ill_main_copies_init.get(b"__iob".as_slice()).unwrap_or(&0);
        // SAFETY: valid tid, valid status pointer. First stop is the exec trap, at the
        // ELF entry point before the first instruction.
        unsafe {
            libc::waitpid(main_tid, &mut status, 0);
            if foreign {
                // Set the guest's entry convention register: %rdi = initial stack (%rsp),
                // which points at argc. Linux leaves %rdi undefined; FreeBSD/other guests
                // expect it here.
                let mut r: libc::user_regs_struct = std::mem::zeroed();
                if libc::ptrace(
                    libc::PTRACE_GETREGS,
                    main_tid,
                    0 as *mut libc::c_void,
                    &mut r as *mut _ as *mut libc::c_void,
                ) >= 0
                {
                    // FreeBSD/NetBSD/DragonFly entry convention:
                    //  * argc is read from %rdi (= original stack pointer, where argc sits)
                    //  * at entry %rsp must be 8 (mod 16), because their crt1 `_start`
                    //    does `push rbp; ...; call __libc_start1` with no re-alignment,
                    //    so the callee only gets the ABI-correct 8 (mod 16) if entry
                    //    %rsp is 8 (mod 16). Linux hands us %rsp == 0 (mod 16).
                    // Fix: keep %rdi pointing at argc, but drop %rsp by 8.
                    // Foreign entry convention: %rdi = argc pointer (FreeBSD/NetBSD/
                    // DragonFly Go read argc from 0(%rdi)); %rsp = argc_ptr so guests
                    // that read 0(%rsp) (netbsd shared _rt0_amd64) also see argc.
                    let argc_ptr = r.rsp;
                    r.rdi = argc_ptr;
                    if guest.eq_ignore_ascii_case("netbsd") && !is_go {
                        // NetBSD crt _start: mov %rbx,%rsi then reads a `struct ps_strings`
                        // at %rbx: +0x0 ps_argvstr, +0x8 ps_nargvstr, +0x10 ps_envstr,
                        // +0x18 ps_nenvstr. Build it in scratch stack below argc and set
                        // %rbx to it; %rdx (cleanup/atexit fn) = 0.
                        let peek = |a: u64| -> u64 {
                            libc::ptrace(libc::PTRACE_PEEKDATA, main_tid, a as *mut libc::c_void, 0 as *mut libc::c_void) as u64
                        };
                        let poke = |a: u64, v: u64| {
                            libc::ptrace(libc::PTRACE_POKEDATA, main_tid, a as *mut libc::c_void, v as *mut libc::c_void);
                        };
                        let argc = peek(argc_ptr);
                        let argv_ptr = argc_ptr + 8;
                        let envp_ptr = argv_ptr + (argc + 1) * 8;
                        let mut envc = 0u64;
                        while envc < 4096 && peek(envp_ptr + envc * 8) != 0 { envc += 1; }
                        let ps = (argc_ptr - 0x4000) & !0xf;
                        poke(ps, argv_ptr);       // ps_argvstr
                        poke(ps + 8, argc);       // ps_nargvstr
                        poke(ps + 16, envp_ptr);  // ps_envstr
                        poke(ps + 24, envc);      // ps_nenvstr
                        r.rbx = ps;
                        r.rdx = 0;
                        r.rsp = argc_ptr;
                    } else if is_go || guest.eq_ignore_ascii_case("openbsd") || guest.eq_ignore_ascii_case("illumos") {
                        // Go runtime, and OpenBSD crt (which does `mov %rsp,%r12` and
                        // reads argc from (%r12)), need %rsp == argc_ptr; OpenBSD
                        // realigns its own stack after capturing r12.
                        r.rsp = argc_ptr;
                    } else {
                        // C crt: entry %rsp must be 8 (mod 16) so its
                        // `push rbp; call` yields a 16-aligned frame for movaps.
                        // Put argc at the new rsp too so 0(%rsp)/0(%rdi) agree.
                        let w = unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, main_tid,
                            argc_ptr as *mut libc::c_void, 0 as *mut libc::c_void) } as u64;
                        r.rsp = argc_ptr - 8;
                        unsafe { libc::ptrace(libc::PTRACE_POKEDATA, main_tid,
                            (argc_ptr - 8) as *mut libc::c_void, w as *mut libc::c_void); }
                    }
                    libc::ptrace(
                        libc::PTRACE_SETREGS,
                        main_tid,
                        0 as *mut libc::c_void,
                        &r as *const _ as *mut libc::c_void,
                    );
                    // FreeBSD/BSD C binaries: rewrite the initial-stack auxv from
                    // Linux numbering to the guest's so its libc/crt reads sane
                    // AT_* (AT_HWCAP, AT_PAGESZ, ...). Go binaries don't need it.
                    if guest.eq_ignore_ascii_case("illumos") {
                        augment_illumos_auxv(main_tid, argc_ptr);
                        // %fs is 0 at exec, so `mov %fs:0,%rax` (__curthread) would read
                        // the unmapped NULL page and fault. Point %fs at a MAPPED ZEROED
                        // page whose [0] == 0: __curthread() then reads NULL, and libc's
                        // libc_init/_thr_setup takes the "build ulwp from scratch" path,
                        // finally installing the real %fs via lwp_private(SETPRIVATE,
                        // FSBASE, self) (handled 3-arg correctly in translate). We must NOT
                        // make [0] a self-pointer: that forces libc's "oldself" path and
                        // memcpys uberdata from an uninitialised struct.
                        let tcb = (argc_ptr - 0x8000) & !0xf;
                        let poke = |a:u64,v:u64| unsafe { libc::ptrace(libc::PTRACE_POKEDATA, main_tid, a as *mut libc::c_void, v as *mut libc::c_void); };
                        for i in 0..2048u64 { poke(tcb + i*8, 0); }  // 16 KiB zeroed scratch
                        r.fs_base = tcb;   // %fs:0 reads 0 => __curthread()==NULL (correct)
                        unsafe { libc::ptrace(libc::PTRACE_SETREGS, main_tid, 0 as *mut libc::c_void, &r as *const _ as *mut libc::c_void); }
                        if let Some(ip) = elf_interp(prog) {
                            use std::os::unix::fs::FileExt;
                            let mut e = [0u8; 64];
                            if std::fs::File::open(&ip).and_then(|f| f.read_at(&mut e, 0)).unwrap_or(0) >= 64 {
                                let ee = u64::from_le_bytes([e[24],e[25],e[26],e[27],e[28],e[29],e[30],e[31]]);
                                let ibase = r.rip.wrapping_sub(ee);
                                ill_interp_info = Some((ip.clone(), ibase));
                                // Register ld.so's exported symbols (dlopen/dlsym/_ld_libc/
                                // dladdr1/…) up front so the main executable's and libc's
                                // dl* references resolve to ld.so instead of 0 (calling a 0
                                // entry faults at rip=0). This is the interp's own base, the
                                // same one mmapobj-loaded libs would bind against.
                                let mut m: std::collections::HashMap<Vec<u8>, u64> = std::collections::HashMap::new();
                                register_exports_at(&ip, ibase, &mut m);
                                ill_interp_exports_init = Some(m);
                            }
                        }
                    }
                    if !is_go && guest.eq_ignore_ascii_case("freebsd") {
                        fixup_freebsd_auxv(main_tid, argc_ptr);
                    }
                    // Foreign static-PIE (OpenBSD/DragonFly/illumos commonly ship these):
                    // the Linux kernel doesn't apply R_X86_64_RELATIVE for an interp-less
                    // ET_DYN, so apply them ourselves before the first instruction.
                    if !is_go {
                        // NOTE: OpenBSD static-PIE binaries self-relocate in their own
                        // crt (_start runs a relocator over dynsym/RELA using the stack
                        // auxv), so pre-relocating them here would double-apply and
                        // corrupt. They only need %rsp==argc_ptr + a sane auxv.
                        if guest.eq_ignore_ascii_case("openbsd") {
                            // OpenBSD's crt self-relocator computes the load base from
                            // auxv AT_BASE (type 7); Linux sets AT_BASE=0 for an
                            // interp-less PIE, so set it to the actual load address
                            // (guest entry - e_entry).
                            if let Some(base) = pie_load_base(prog, r.rip) {
                                set_auxv_value(main_tid, argc_ptr, 7, base);
                            }
                        } else {
                            self_relocate_pie(main_tid, prog, r.rip);
                        }
                    }
                }
            }
            libc::ptrace(
                libc::PTRACE_SETOPTIONS,
                main_tid,
                0 as *mut libc::c_void,
                (libc::PTRACE_O_TRACESYSGOOD
                    | libc::PTRACE_O_TRACECLONE
                    | libc::PTRACE_O_TRACEFORK
                    | libc::PTRACE_O_TRACEVFORK
                    | libc::PTRACE_O_TRACEEXEC) as *mut libc::c_void,
            );
        }
        let mut threads = HashMap::new();
        threads.insert(main_tid, Thread { in_syscall: true, suppress_ret: None, pending_fill: None, pending_mmapobj: None, pending_align: None, pending_brk: None, sstep_budget: 0, prev_sstep_rip: 0, last_nr: 0 });
        let mut ill_symtab_init: HashMap<Vec<u8>, u64> = HashMap::new();
        if let Some(m) = ill_interp_exports_init { for (k, v) in m { ill_symtab_init.entry(k).or_insert(v); } }
        Ok(PtraceTrap { child, threads, cur: main_tid, exit_code: None, pending_thread: HashMap::new(), wait_child_start: HashMap::new(), pending_regs: HashMap::new(), guest_is_illumos: guest.eq_ignore_ascii_case("illumos"), ill_symtab: ill_symtab_init, ill_main: if guest.eq_ignore_ascii_case("illumos") { Some(prog.to_string()) } else { None }, ill_interp: ill_interp_info, ill_interp_reg: true, ill_interp_exports: None, reloc_reapply: if guest.eq_ignore_ascii_case("illumos") { 0 } else { 0 }, ill_main_iob: ill_main_iob_init, ill_main_copies: ill_main_copies_init })
    }

    fn getregs(&self, tid: i32) -> libc::user_regs_struct {
        crate::arch::cur::getregs(tid)
    }

    fn setregs(&self, tid: i32, r: &libc::user_regs_struct) {
        crate::arch::cur::setregs(tid, r);
    }

    fn apply_main_relocs(&mut self) {
        use std::os::unix::fs::FileExt;
        use crate::trap::Trap;
        let path = match &self.ill_main { Some(p) => p.clone(), None => return };
        // Seed the cross-object symbol map with ld.so's exports so the main's dl*
        // (and any dl* libc later resolves to the primary map) bind to ld.so, not 0.
        if let Some(m) = self.ill_interp_exports.take() {
            for (k, v) in m { self.ill_symtab.entry(k).or_insert(v); }
        }
        let f = match std::fs::File::open(&path) { Ok(f) => f, Err(_) => return };
        let mut eh = [0u8; 64];
        if f.read_at(&mut eh, 0).unwrap_or(0) < 64 || &eh[0..4] != b"\x7fELF" || eh[4] != 2 { return; }
        if u16::from_le_bytes([eh[16], eh[17]]) != 2 { return; }
        let e_phoff = u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
        let e_phentsize = u16::from_le_bytes([eh[54],eh[55]]) as u64;
        let e_phnum = u16::from_le_bytes([eh[56],eh[57]]) as u64;
        let mut dyn_off = 0u64; let mut dyn_sz = 0u64;
        let mut loads: Vec<(u64,u64,u64)> = Vec::new();
        for i in 0..e_phnum {
            let mut ph = [0u8; 56];
            if f.read_at(&mut ph, e_phoff + i*e_phentsize).unwrap_or(0) < 56 { break; }
            let t = u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]);
            if t == 1 {
                loads.push((u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]),
                            u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]),
                            u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]])));
            } else if t == 2 {
                dyn_off = u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
                dyn_sz = u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]);
            }
        }
        if dyn_sz == 0 { return; }
        let va2off = |va: u64| -> Option<u64> {
            for &(pv,po,fs) in &loads { if va >= pv && va < pv + fs { return Some(po + (va - pv)); } }
            None
        };
        let mut rela_va=0u64; let mut rela_sz=0u64; let mut symtab_va=0u64; let mut strtab_va=0u64;
        let mut d=[0u8;16];
        for i in 0..(dyn_sz/16) as usize {
            if f.read_at(&mut d, dyn_off+(i as u64)*16).unwrap_or(0)<16 { break; }
            let tag=u64::from_le_bytes([d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]]);
            let val=u64::from_le_bytes([d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]]);
            if tag==0 { break; }
            match tag { 7=>rela_va=val, 8=>rela_sz=val, 6=>symtab_va=val, 5=>strtab_va=val, _=>{} }
        }
        if rela_va==0||rela_sz==0||symtab_va==0 { return; }
        let symtab_off=va2off(symtab_va).unwrap_or(0);
        let strtab_off=va2off(strtab_va).unwrap_or(0);
        let rela_off=va2off(rela_va).unwrap_or(0);
        if symtab_off==0||rela_off==0 { return; }
        let sym_name=|si:u32|->Vec<u8>{
            let mut se=[0u8;24];
            if f.read_at(&mut se, symtab_off+(si as u64)*24).unwrap_or(0)<24 { return Vec::new(); }
            let st_name=u32::from_le_bytes([se[0],se[1],se[2],se[3]]) as u64;
            if strtab_off==0||st_name==0 { return Vec::new(); }
            let mut nm=Vec::new(); let mut b=[0u8;1]; let mut o=strtab_off+st_name;
            while f.read_at(&mut b,o).unwrap_or(0)==1 && b[0]!=0 && nm.len()<256 { nm.push(b[0]); o+=1; }
            nm
        };
        let sym_meta=|si:u32|->(u64,u16,u64){
            let mut se=[0u8;24];
            if f.read_at(&mut se, symtab_off+(si as u64)*24).unwrap_or(0)<24 { return (0,0,0); }
            (u64::from_le_bytes([se[8],se[9],se[10],se[11],se[12],se[13],se[14],se[15]]),
             u16::from_le_bytes([se[6],se[7]]),
             u64::from_le_bytes([se[16],se[17],se[18],se[19],se[20],se[21],se[22],se[23]]))
        };
        let mut rb2=[0u8;24];
        for i in 0..(rela_sz/24) as usize {
            if f.read_at(&mut rb2, rela_off+(i as u64)*24).unwrap_or(0)<24 { break; }
            let r_offset=u64::from_le_bytes([rb2[0],rb2[1],rb2[2],rb2[3],rb2[4],rb2[5],rb2[6],rb2[7]]);
            let r_info=u64::from_le_bytes([rb2[8],rb2[9],rb2[10],rb2[11],rb2[12],rb2[13],rb2[14],rb2[15]]);
            let r_type=(r_info & 0xffff_ffff) as u32;
            let r_sym=(r_info>>32) as u32;
            let addend=u64::from_le_bytes([rb2[16],rb2[17],rb2[18],rb2[19],rb2[20],rb2[21],rb2[22],rb2[23]]);
            match r_type {
                8 => { self.write_mem(r_offset, &addend.to_le_bytes()); }
                6 | 7 => {
                    let (stv,shn,_)=sym_meta(r_sym);
                    let v = if shn!=0 && shn!=0xfff1 { stv }
                            else { let nm=sym_name(r_sym); if !nm.is_empty(){*self.ill_symtab.get(&nm).unwrap_or(&0)}else{0} };
                    if v!=0 { self.write_mem(r_offset,&v.to_le_bytes()); }
                }
                5 => {
                    let (_,_,sz)=sym_meta(r_sym);
                    let nm=sym_name(r_sym);
                    let src = if !nm.is_empty(){*self.ill_symtab.get(&nm).unwrap_or(&0)}else{0};
                    if std::env::var_os("UX_COPY").is_some() { eprintln!("[copy] {} r_off={:#x} sz={} src={:#x}", String::from_utf8_lossy(&nm), r_offset, sz, src); }
                    if src!=0 {
                        let mut sz=sz; if sz==0||sz>65536 { sz=8; }
                        let mut cb=vec![0u8; sz as usize];
                        let n=self.read_mem(src,&mut cb);
                        let w=self.write_mem(r_offset,&cb[..n]);
                        if std::env::var_os("UX_COPY").is_some() { eprintln!("[copy] {} read={} wrote={} first={:#x}", String::from_utf8_lossy(&nm), n, w, u64::from_le_bytes(cb[0..8].try_into().unwrap_or([0;8]))); }
                    }
                }
                _=>{}
            }
        }
    }
}

impl Trap for PtraceTrap {
    fn run<F>(&mut self, on_entry: &mut F) -> i32
    where
        F: FnMut(&mut Self, &mut Regs) -> Action,
    {
        // The main thread is stopped at exec; resume it to start the syscall stream.
        unsafe {
            libc::ptrace(libc::PTRACE_SYSCALL, self.cur, 0 as *mut libc::c_void, 0 as *mut libc::c_void);
        }
        loop {
            let mut status = 0i32;
            // SAFETY: -1 = any traced child; valid status pointer.
            let tid = unsafe { libc::waitpid(-1, &mut status, libc::__WALL) };
            if tid < 0 {
                return self.exit_code.unwrap_or(-1);
            }
            self.cur = tid;

            // Default resume signal: 0 (continue). A real signal stop overrides it.
            let mut resume_sig = 0i32;
            let mut handle_syscall = true;

            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.threads.remove(&tid);
                if let Some(code) = self.terminal_code(status) {
                    self.exit_code = Some(code);
                }
                if self.threads.is_empty() {
                    return self.exit_code.unwrap_or(0);
                }
                continue; // dead thread: nothing to resume
            }

            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                let event = (status >> 16) & 0xff;
                if event == libc::PTRACE_EVENT_CLONE
                    || event == libc::PTRACE_EVENT_FORK
                    || event == libc::PTRACE_EVENT_VFORK
                {
                    let mut new_tid = 0i64;
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_GETEVENTMSG,
                            tid,
                            0 as *mut libc::c_void,
                            &mut new_tid as *mut _ as *mut libc::c_void,
                        );
                    }
                    self.threads.insert(new_tid as i32, Thread { in_syscall: true, suppress_ret: None, pending_fill: None, pending_mmapobj: None, pending_align: None, pending_brk: None, sstep_budget: 0, prev_sstep_rip: 0, last_nr: 0 });
                    // If this clone came from an Action::ThreadCreate, point the new
                    // thread at entry(arg) with the requested %fs (TLS). The child is
                    // stopped at its first instruction (clone's return in the parent's
                    // code); we override RIP/RDI so it runs `entry(arg)` instead.
                    if let Some((entry, arg, rsp3)) = self.pending_thread.remove(&tid) {
                        // Defer: apply at the child's own first stop. Third element is
                        // the child rsp (stack_top for ThreadCreate) or tls (unused here).
                        self.wait_child_start.insert(new_tid as i32, (entry, arg, rsp3));
                    }
                    // ThreadCreateRegs (NetBSD lwp_tramp style) is stored under the
                    // PARENT tid when the clone is issued; re-key it to the new tid so
                    // the child's SIGSTOP stop applies RIP/RSP/R8/R9/R12.
                    if let Some(pr) = self.pending_regs.remove(&tid) {
                        self.pending_regs.insert(new_tid as i32, pr);
                    }
                    // This thread is NOT at a syscall boundary; keep its phase, resume.
                    handle_syscall = false;
                } else if event == libc::PTRACE_EVENT_EXEC {
                    // The tracee completed an execve; its registers/address space are
                    // the new image's. This stop carries a plain SIGTRAP (not SIGTRAP|
                    // 0x80), so it must NOT be forwarded as a signal (doing so kills
                    // the freshly-exec'd program). If a non-leader thread called exec,
                    // its tid becomes the thread-group id; re-key our per-thread state.
                    let mut former = 0i64;
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_GETEVENTMSG,
                            tid,
                            0 as *mut libc::c_void,
                            &mut former as *mut _ as *mut libc::c_void,
                        );
                    }
                    if former != 0 && former as i32 != tid {
                        if let Some(st) = self.threads.remove(&(former as i32)) {
                            self.threads.insert(tid, st);
                        }
                    }
                    self.threads.entry(tid).or_default().in_syscall = true;
                    handle_syscall = false;
                } else if event == libc::PTRACE_EVENT_STOP || sig == libc::SIGSTOP {
                    // New-thread initial stop: apply any pending ThreadCreate start
                    // (RIP=entry, RDI=arg) here — the child is stopped, so no race.
                    if let Some((entry, arg, stktop)) = self.wait_child_start.remove(&tid) {
                        let mut nr: libc::user_regs_struct = unsafe { std::mem::zeroed() };
                        if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid,
                                0 as *mut libc::c_void, &mut nr as *mut _ as *mut libc::c_void) } >= 0 {
                            nr.rip = entry; nr.rdi = arg;
                            if stktop != 0 { nr.rsp = stktop; }
                            unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid,
                                0 as *mut libc::c_void, &nr as *const _ as *mut libc::c_void); }
                        }
                    }
                    if let Some((entry, rsp, r8, r9, r12)) = self.pending_regs.remove(&tid) {
                        let mut nr: libc::user_regs_struct = unsafe { std::mem::zeroed() };
                        if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid,
                                0 as *mut libc::c_void, &mut nr as *mut _ as *mut libc::c_void) } >= 0 {
                            nr.rip = entry; nr.rsp = rsp;
                            nr.r8 = r8; nr.r9 = r9; nr.r12 = r12;
                            unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid,
                                0 as *mut libc::c_void, &nr as *const _ as *mut libc::c_void); }
                        }
                    }
                    self.threads.entry(tid).or_default().in_syscall = true;
                    handle_syscall = false;
                } else if sig == (libc::SIGTRAP | 0x80) {
                    // syscall-stop: handled below.
                } else {
                    // A real signal (not a syscall stop): forward it — UNLESS it is an
                    // illumos `int $0xd2` fast-syscall trap (which Linux raises as
                    // SIGSEGV). Then synthesize a syscall: read eax as the nr, translate,
                    // write rax, advance RIP by 2, and resume without the signal.
                    let mut handled_trap = false;
                    // A SIGTRAP while single-stepping is our own PTRACE_SINGLESTEP
                    // stop; suppress it (the loop will log RIP and continue).
                    if sig == libc::SIGTRAP && self.threads.get(&tid).map(|t| t.sstep_budget).unwrap_or(0) > 0 {
                        resume_sig = 0;
                        handled_trap = true;
                        handle_syscall = false;
                    }
                    if sig == libc::SIGSEGV && self.guest_is_illumos {
                        let mut q: libc::user_regs_struct = unsafe { std::mem::zeroed() };
                        if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid, 0 as *mut libc::c_void, &mut q as *mut _ as *mut libc::c_void) } >= 0 {
                            let w = unsafe { libc::ptrace(libc::PTRACE_PEEKTEXT, tid, q.rip as *mut libc::c_void, 0 as *mut libc::c_void) } as u64;
                            if (w as u8) == 0xcd && ((w >> 8) as u8) == 0xd2 {
                                // illumos FAST TRAP (not a syscall!): `int $0xd2` with eax =
                                // subfunction id (T_FNULL..T_GETLGRP). libc's gethrtime/
                                // gethrestime/gethrvtime stubs use this. Returning a syscall
                                // -ENOSYS here (the old behaviour) corrupts the result; worse,
                                // eax=5 (T_GETHRESTIME) was being misread as open(). Emulate
                                // each fast trap and deliver the ABI result (%rax/%rdx).
                                let sub = q.rax & 0xff;
                                let mut rax_out: u64 = 0;
                                let mut rdx_out: u64 = 0;
                                match sub {
                                    // T_GETHRTIME (3): return nanoseconds since boot in
                                    // edx:eax (high:low). Use CLOCK_MONOTONIC.
                                    3 => {
                                        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                                        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts); }
                                        let ns = (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64);
                                        rax_out = ns;
                                        rdx_out = ns >> 32;
                                    }
                                    // T_GETHRVTIME (4): virtual time carried in edx:eax; monotonic
                                    // is a fine stand-in for a single-threaded guest.
                                    4 => {
                                        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                                        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts); }
                                        let ns = (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64);
                                        rax_out = ns;
                                        rdx_out = ns >> 32;
                                    }
                                    // T_GETHRESTIME (5): wall clock; eax=sec, edx=nsec.
                                    5 => {
                                        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                                        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts); }
                                        rax_out = ts.tv_sec as u64;
                                        rdx_out = ts.tv_nsec as u64;
                                    }
                                    // T_GETLGRP (6): home lgrp id << 32 | cpuid; both 0 here.
                                    6 => { rax_out = 0; rdx_out = 0; }
                                    // T_FNULL/T_FGETFP/T_FSETFP (0/1/2): no-op.
                                    _ => { rax_out = 0; rdx_out = 0; }
                                }
                                q.rax = rax_out;
                                q.rdx = rdx_out;
                                q.rip = q.rip.wrapping_add(2);
                                unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid, 0 as *mut libc::c_void, &q as *const _ as *mut libc::c_void); }
                                resume_sig = 0;
                                handled_trap = true;
                            }
                        }
                    }
                    if !handled_trap {
                        if std::env::var_os("LU_SIGTRACE").is_some() {
                            let mut q: libc::user_regs_struct = unsafe { std::mem::zeroed() };
                            unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid, 0 as *mut libc::c_void, &mut q as *mut _ as *mut libc::c_void); }
                            let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
                            let _ = unsafe { libc::ptrace(libc::PTRACE_GETSIGINFO, tid, 0 as *mut libc::c_void, &mut si as *mut _ as *mut libc::c_void) };
                            let ib = unsafe { libc::ptrace(libc::PTRACE_PEEKTEXT, tid, q.rip as *mut libc::c_void, 0 as *mut libc::c_void) } as u64;
                            eprintln!("[pt] instr@rip = {:016x}", ib);
                            {
                                let peek = |a:u64| unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, tid, a as *mut libc::c_void, 0 as *mut libc::c_void) } as u64;
                                eprintln!("[iob] sort _iob@0x418e80: +0~ {:#x} +8 {:#x} +0x20 {:#x} +0x28 {:#x} +0x80 {:#x}",
                                    peek(0x418e80), peek(0x418e88), peek(0x418ea0), peek(0x418ea8), peek(0x418f00));
                                if let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.child.id())) {
                                    for line in maps.lines() {
                                        if line.contains("rwxp") && line.contains("00:00 0") {
                                            if let Some(rng)=line.split_whitespace().next() {
                                                if let Some((lo,hi))=rng.split_once('-') {
                                                    let lo=u64::from_str_radix(lo,16).unwrap_or(0);
                                                    let hi=u64::from_str_radix(hi,16).unwrap_or(0);
                                                    if hi-lo > 0x180000 {
                                                        let libc = lo + 0x36000;
                                                        eprintln!("[iob] libc base={:#x} _iob@+0x18ff20:", libc);
                                                        for k in 0..8u64 { eprintln!("[iob]   +{:#x} = {:#x}", k*8, peek(libc+0x18ff20+k*8)); }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                eprintln!("[iob] crash rbx={:#x} [rbx]={:#x} (rbx should be a FILE*)", q.rbx, peek(q.rbx));
                                // libc _iob: base = anon_start + 0x36000; anon_start unknown here, but find via maps
                            }
                            eprintln!("[iob] ill_symtab __iob={:?} _iob={:?}",
                                self.ill_symtab.get(&b"__iob".to_vec()), self.ill_symtab.get(&b"_iob".to_vec()));
                            let prev = self.threads.get(&tid).map(|t| t.prev_sstep_rip).unwrap_or(0);
                            let mut vm = String::from("?");
                            if let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.child.id())) {
                                for line in maps.lines() {
                                    if let Some(rng)=line.split_whitespace().next() {
                                        if let Some((lo,hi))=rng.split_once('-') {
                                            let lo=u64::from_str_radix(lo,16).unwrap_or(0);
                                            let hi=u64::from_str_radix(hi,16).unwrap_or(0);
                                            if q.rip>=lo && q.rip<hi { vm=format!("{} +{:#x}", line.split_whitespace().last().unwrap_or("anon"), q.rip-lo); }
                                        }
                                    }
                                }
                            }
                            let lnr = self.threads.get(&tid).map(|t| t.last_nr).unwrap_or(0);
                            eprintln!("[pt] sig={} rip={:#x} (in {}) last_nr={:#x} fs_base={:#x} fault={:?}", sig, q.rip, vm, lnr, q.fs_base, unsafe { si.si_addr() });
                            eprintln!("[pt] rbx={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} rdi={:#x} rsi={:#x}", q.rbx, q.r12, q.r13, q.r14, q.r15, q.rdi, q.rsi);
                            if std::env::var_os("UX_MAPS").is_some() {
                                if let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.child.id())) {
                                    for line in maps.lines() { if line.contains("rwxp") || line.contains("sort") { eprintln!("[map] {}", line); } }
                                }
                            }
                            if std::env::var_os("UX_CHAIN").is_some() {
                                if let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.child.id())) {
                                    for line in maps.lines() {
                                        if let Some(rng)=line.split_whitespace().next() {
                                            if let Some((lo,hi))=rng.split_once('-') {
                                                let lo=u64::from_str_radix(lo,16).unwrap_or(0);
                                                let hi=u64::from_str_radix(hi,16).unwrap_or(0);
                                                if q.rax>=lo && q.rax<hi { eprintln!("[chain] rax in VMA {} +{:#x}", line.split_whitespace().last().unwrap_or("?"), q.rax-lo); }
                                            }
                                        }
                                    }
                                }
                                let peek = |a:u64| unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, tid, a as *mut libc::c_void, 0 as *mut libc::c_void) } as u64;
                                eprintln!("[chain] rax={:#x} [rax]={:#x} [rax+0xa0]={:#x} [[rax+0xa0]+0x10]={:#x}", q.rax, peek(q.rax), peek(q.rax+0xa0), peek(peek(q.rax+0xa0)+0x10));
                                eprintln!("[chain] mem@rax:"); for i in 0..20u64 { eprintln!("[chain]   +{:#x} = {:#x}", i*8, peek(q.rax+i*8)); }
                                eprintln!("[chain] stack head: [rsp]={:#x} [rsp+8]={:#x} [rsp+0x10]={:#x} rbp={:#x}", peek(q.rsp), peek(q.rsp+8), peek(q.rsp+0x10), q.rbp);
                            }
                            if std::env::var_os("UX_STK").is_some() {
                                // Dump a few stack words that point into executable mappings (return addrs).
                                let mut regions: Vec<(u64,u64,&str)> = Vec::new();
                                if let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.child.id())) {
                                    for line in maps.lines() {
                                        if line.contains("r-xp") || line.contains("rwxp") {
                                            if let Some(rng)=line.split_whitespace().next() {
                                                if let Some((lo,hi))=rng.split_once('-') {
                                                    let lo=u64::from_str_radix(lo,16).unwrap_or(0);
                                                    let hi=u64::from_str_radix(hi,16).unwrap_or(0);
                                                    let nm=if line.contains("sort"){"sort"}else if line.contains("ld.so"){"ldso"}else{"libc"};
                                                    regions.push((lo,hi,nm));
                                                }
                                            }
                                        }
                                    }
                                }
                                for k in 0..96u64 {
                                    let w=unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, tid, (q.rsp+k*8) as *mut libc::c_void, 0 as *mut libc::c_void) } as u64;
                                    for &(lo,hi,nm) in &regions {
                                        if w>=lo && w<hi { eprintln!("[stk] +{:#x}: {:#x} {} +{:#x}", k*8, w, nm, w-lo); }
                                    }
                                }
                            }
                        }
                        resume_sig = sig;
                    }
                    handle_syscall = false;
                }
            }

            if handle_syscall {
                let mut r = self.getregs(tid);
                // Robust syscall-phase resync. On x86_64 Linux a syscall-ENTRY stop has
                // rax == -ENOSYS (the kernel sets it before dispatch); a syscall-EXIT has
                // rax == the real return. Forked/exec'd children and signal-delivery
                // interleavings can leave our per-thread `in_syscall` flag out of phase,
                // which previously skipped the path re-root (child opened the original
                // path -> ENOENT). Correct it here using the rax sentinel.
                {
                    let st = self.threads.entry(tid).or_default();
                    let looks_like_entry = r.rax == (-38i64 as u64); // -ENOSYS sentinel
                    if looks_like_entry && !st.in_syscall {
                        st.in_syscall = true; // resync: this is actually an entry
                    }
                }
                let in_syscall = self.threads.entry(tid).or_default().in_syscall;
                if in_syscall {
                    let mut regs = crate::arch::cur::extract(&r);
                    self.threads.entry(tid).or_default().last_nr = regs.nr;
                    match on_entry(self, &mut regs) {
                        Action::Pass => {
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::Rewrite(args) => {
                            // Write the new arg registers, then let the guest's own
                            // kernel run the syscall in the guest's address space.
                            crate::arch::cur::set_args(&mut r, args);
                            self.setregs(tid, &r);
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::SyscallN(nr, argc, args) => {
                            r.orig_rax = nr; r.rax = nr;
                            crate::arch::cur::set_args_n(&mut r, argc, args);
                            self.setregs(tid, &r);
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::Syscall(nr, args) => {
                            // Change the syscall number + args; the guest's own kernel
                            // runs it (e.g. arch_prctl must run in the guest's context).
                            r.orig_rax = nr;
                            r.rax = nr;
                            crate::arch::cur::set_args(&mut r, args);
                            self.setregs(tid, &r);
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::BrkIllumos(nva) => {
                            // Run Linux brk(nva); convert the return at syscall-exit so
                            // illumos's `brk(0)->current break, brk(nva)->0 on success`
                            // contract holds (libc's sbrk reads 0 == success).
                            r.orig_rax = 12; r.rax = 12;
                            crate::arch::cur::set_args(&mut r, [nva, 0, 0, 0, 0, 0]);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.in_syscall = false;
                            st.pending_brk = Some(nva);
                        }
                        Action::Execve => {
                            // Let the guest's own kernel perform the execve (the args are
                            // already in place). No register rewrite needed.
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::Fork => {
                            // Real fork: Linux clone(SIGCHLD) with a fresh address space
                            // (no CLONE_VM). The Linux kernel copies the guest's memory and
                            // returns 0 in the child and the child pid in the parent — exactly
                            // fork semantics — so this is a faithful passthrough.
                            const SIGCHLD: u64 = 17;
                            r.orig_rax = 56; r.rax = 56;
                            crate::arch::cur::set_args(&mut r, [SIGCHLD, 0, 0, 0, 0, 0]);
                            self.setregs(tid, &r);
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::ThreadCreateRegs { entry, rsp, r8, r9, r12, tls } => {
                            if std::env::var_os("UX_LWP").is_some() { eprintln!("[lwp] entry={:#x} rsp={:#x} r8(mp)={:#x} r9(g)={:#x} r12(fn)={:#x}", entry,rsp,r8,r9,r12); }
                            self.pending_regs.insert(tid, (entry, rsp, r8, r9, r12));
                            // If no explicit TLS, inherit the parent thread's %fs base so the
                            // child's lwp_tramp `mov g,%fs:-8` works (single-M startup).
                            let tls = if tls != 0 { tls } else {
                                let mut fsb: u64 = 0;
                                // SAFETY: read this (parent) thread's fs base.
                                unsafe { libc::syscall(libc::SYS_arch_prctl, 0x1003u64, &mut fsb as *mut u64); }
                                fsb
                            };
                            const CLONE_VM: u64 = 0x100; const CLONE_FS: u64 = 0x200;
                            const CLONE_FILES: u64 = 0x400; const CLONE_SIGHAND: u64 = 0x800;
                            const CLONE_THREAD: u64 = 0x10000; const CLONE_SYSVSEM: u64 = 0x40000;
                            const CLONE_SETTLS: u64 = 0x80000; const CLONE_PARENT_SETTID: u64 = 0x100000;
                            const CLONE_CHILD_CLEARTID: u64 = 0x200000;
                            let flags = CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD
                                |CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID;
                            r.orig_rax = 56; r.rax = 56;
                            crate::arch::cur::set_args(&mut r, [flags, rsp, 0, 0, tls, 0]);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.in_syscall = false; st.suppress_ret = Some(0);
                        }
                        Action::ThreadCreate { entry, arg, stack_top, tls } => {
                            // Issue Linux clone() in the GUEST (new thread lands in the
                            // guest's address space). SetTLS + thread flags. The child's
                            // RIP/RDI are fixed at the CLONE event so it runs entry(arg).
                            self.pending_thread.insert(tid, (entry, arg, stack_top));
                            const CLONE_VM: u64 = 0x100;
                            const CLONE_FS: u64 = 0x200;
                            const CLONE_FILES: u64 = 0x400;
                            const CLONE_SIGHAND: u64 = 0x800;
                            const CLONE_THREAD: u64 = 0x10000;
                            const CLONE_SYSVSEM: u64 = 0x40000;
                            const CLONE_SETTLS: u64 = 0x80000;
                            const CLONE_PARENT_SETTID: u64 = 0x100000;
                            const CLONE_CHILD_CLEARTID: u64 = 0x200000;
                            let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND
                                | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS
                                | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
                            // Linux clone(flags, child_stack, ptid, ctid, tls)
                            r.orig_rax = 56; r.rax = 56;
                            crate::arch::cur::set_args(&mut r, [flags, stack_top, 0, 0, tls, 0]);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.in_syscall = false;
                            // clone returns the child tid in the parent; FreeBSD thr_new
                            // returns 0 on success, so force the parent's return to 0 at
                            // its exit stop.
                            st.suppress_ret = Some(0);
                        }
                        Action::GetcontextFill(uc) => {
                            // NetBSD getcontext(uc): write the live GPRs into uc_mcontext.
                            // Layout (NetBSD/amd64): uc_mcontext at +0x38, gregs[26] u64.
                            // Indices: rdi0 rsi1 rdx2 rcx3 r8_4 r9_5 r10_6 r11_7 r12_8 r13_9
                            // r14_10 r15_11 rbp12 rbx13 rax14 gs15 fs16 es17 ds18 trap19 err20
                            // rip21 cs22 rflags23 rsp24 ss25.
                            let base = uc + 0x38;
                            let g: [u64; 26] = [
                                r.rdi, r.rsi, r.rdx, r.rcx, r.r8, r.r9, r.r10, r.r11,
                                r.r12, r.r13, r.r14, r.r15, r.rbp, r.rbx, r.rax,
                                0, 0, 0, 0, 0, 0,
                                r.rip, 0x23, r.eflags, r.rsp, 0x1b,
                            ];
                            let mut bytes = [0u8; 26 * 8];
                            for i in 0..26 { bytes[i*8..i*8+8].copy_from_slice(&g[i].to_le_bytes()); }
                            self.write_mem(base, &bytes);
                            crate::arch::cur::suppress(&mut r, 0);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.suppress_ret = Some(0); st.in_syscall = false;
                        }
                        Action::Umtx(addr, op, val, _t) => {
                            // FreeBSD _umtx_op: WAIT_PRIVATE(0xf) / WAKE_PRIVATE(0x10).
                            // base-linux guest shares its own address space with the
                            // kernel, so a real Linux futex on `addr` works directly.
                            // Linux futex op: WAIT=0 (FUTEX_WAIT), WAKE=1 (FUTEX_WAKE).
                            const OP_WAIT: u64 = 0xf;
                            const OP_WAKE: u64 = 0x10;
                            if op == OP_WAKE {
                                let n = if val == 0 { 1 } else { val };
                                r.orig_rax = 202; r.rax = 202;
                                crate::arch::cur::set_args(&mut r, [addr, 1, n, 0, 0, 0]);
                                self.setregs(tid, &r);
                                self.threads.entry(tid).or_default().in_syscall = false;
                            } else if op == OP_WAIT {
                                // futex(addr, FUTEX_WAIT, val, NULL) — blocks until woken.
                                r.orig_rax = 202; r.rax = 202;
                                crate::arch::cur::set_args(&mut r, [addr, 0, val, 0, 0, 0]);
                                self.setregs(tid, &r);
                                self.threads.entry(tid).or_default().in_syscall = false;
                            } else {
                                crate::arch::cur::suppress(&mut r, 0);
                                self.setregs(tid, &r);
                                let st = self.threads.entry(tid).or_default();
                                st.suppress_ret = Some(0); st.in_syscall = false;
                            }
                        }
                        Action::Return(v) => {
                            crate::arch::cur::suppress(&mut r, v);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.suppress_ret = Some(v);
                            st.in_syscall = false;
                        }
                        Action::SyscallFill(nr, args, hfd, off, len) => {
                            r.orig_rax = nr;
                            r.rax = nr;
                            crate::arch::cur::set_args(&mut r, args);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.in_syscall = false;
                            st.pending_fill = Some((hfd, off, len));
                        }
                        Action::Mmapobj(hfd, res_ptr, n_ptr) => {
                            // Parse the ELF header via pread on our host fd, find the
                            // vaddr span of the PT_LOADs, then map one anonymous region
                            // spanning it in the guest; fill happens at syscall-exit.
                            let pread = |off: u64, buf: &mut [u8]| -> usize {
                                let r = unsafe { libc::syscall(libc::SYS_pread64, hfd, buf.as_mut_ptr(), buf.len(), off) };
                                if r <= 0 { 0 } else { r as usize }
                            };
                            let mut eh = [0u8; 64];
                            if pread(0, &mut eh) >= 64 && eh[0]==0x7f && eh[1]==b'E' && eh[2]==b'L' && eh[3]==b'F' && eh[4] == 2 {
                                let e_phoff = u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
                                let e_phentsize = u16::from_le_bytes([eh[54],eh[55]]) as u64;
                                let e_phnum = u16::from_le_bytes([eh[56],eh[57]]) as u64;
                                let mut lo = u64::MAX; let mut hi = 0u64;
                                for i in 0..e_phnum {
                                    let mut ph = [0u8; 56];
                                    if pread(e_phoff + i*e_phentsize, &mut ph) < 56 { break; }
                                    if u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]) != 1 { continue; }
                                    let va = u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]);
                                    let msz = u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]);
                                    if msz == 0 { continue; }
                                    lo = lo.min(va & !0xfffu64); hi = hi.max((va + msz + 0xfff) & !0xfffu64);
                                }
                                if lo == u64::MAX { lo = 0; }
                                let span = hi.saturating_sub(lo);
                                // Anonymous PRIVATE mmap of [lo, hi) at a kernel-chosen base.
                                r.orig_rax = 9; r.rax = 9;
                                crate::arch::cur::set_args(&mut r, [0, span, 0x7, 0x22, u64::MAX, 0]);
                                self.setregs(tid, &r);
                                let st = self.threads.entry(tid).or_default();
                                st.in_syscall = false;
                                st.pending_mmapobj = Some((hfd, res_ptr, n_ptr, lo, span));
                            } else {
                                crate::arch::cur::suppress(&mut r, (-8i64) as u64);
                                self.setregs(tid, &r);
                                let st = self.threads.entry(tid).or_default();
                                st.suppress_ret = Some((-8i64) as u64); st.in_syscall = false;
                            }
                        }
                        Action::MmapAlign(len, prot, lflags, align) => {
                            // Over-map len+align anonymously at addr=0; trim at exit so the
                            // surviving base is `align`-aligned and `len` bytes.
                            r.orig_rax = 9; r.rax = 9;
                            crate::arch::cur::set_args(&mut r, [0, len.wrapping_add(align), prot, lflags, u64::MAX, 0]);
                            self.setregs(tid, &r);
                            let st = self.threads.entry(tid).or_default();
                            st.in_syscall = false;
                            st.pending_align = Some((len, align));
                        }
                        Action::SetFs(base) => {
                            // x86_64 libc user_regs_struct carries fs_base; setting it
                            // and PTRACE_SETREGS installs the FS base for the tracee.
                            r.fs_base = base;
                            self.setregs(tid, &r);
                            self.threads.entry(tid).or_default().in_syscall = false;
                        }
                        Action::Exit(code) => {
                            // The translate path suppresses the guest's own exit syscall,
                            // so tear the tracee down here and return the recorded code.
                            self.exit_code = Some(code);
                            self.threads.entry(tid).or_default().in_syscall = false;
                            // SAFETY: we own the traced child; SIGKILL ends it now.
                            unsafe { libc::kill(self.child.id() as i32, libc::SIGKILL); }
                            return code;
                        }
                    }
                } else {
                    // illumos brk return conversion: Linux returned the (new or failed)
                    // break in rax. illumos contract: brk(0)->current break (as-is),
                    // brk(nva)->0 on success, -ENOMEM when the grow did not reach nva.
                    if let Some(nva) = self.threads.entry(tid).or_default().pending_brk.take() {
                        if nva != 0 {
                            if r.rax == nva {
                                crate::arch::cur::set_ret(&mut r, 0);
                            } else {
                                crate::arch::cur::set_ret(&mut r, (-12i64) as u64); // -ENOMEM
                            }
                            self.setregs(tid, &r);
                        }
                    }
                    // illumos MAP_ALIGN: trim the over-mapped region to an aligned `len`.
                    if let Some((alen, align)) = self.threads.entry(tid).or_default().pending_align.take() {
                        let base = r.rax;
                        if (base as i64) > 0 && align > 0 {
                            let aligned = (base + align - 1) & !(align - 1);
                            let head = aligned - base;
                            let tail_start = aligned + alen;
                            let over_end = base + alen + align;
                            if head > 0 { let _ = unsafe { libc::syscall(libc::SYS_munmap, base as *mut libc::c_void, head) }; }
                            if tail_start < over_end { let _ = unsafe { libc::syscall(libc::SYS_munmap, tail_start as *mut libc::c_void, over_end - tail_start) }; }
                            crate::arch::cur::set_ret(&mut r, aligned);
                            self.setregs(tid, &r);
                        }
                    }
                    // Syscall-exit stop: if a file-mmap fill is pending, the guest's
                    // anonymous mmap has now returned its address in rax; read the file
                    // bytes via the supervisor's own fd and poke them into the guest.
                    if let Some((hfd, off, len)) = self.threads.entry(tid).or_default().pending_fill.take() {
                        let addr = r.rax;
                        if (addr as i64) > 0 {
                            let mut remaining = len as usize;
                            let mut cur = off;
                            let mut dst = addr;
                            let mut buf = vec![0u8; 64 * 1024];
                            while remaining > 0 {
                                let want = remaining.min(buf.len());
                                // SAFETY: pread from our host fd into a local buffer.
                                let got = unsafe { libc::syscall(libc::SYS_pread64, hfd, buf.as_mut_ptr(), want, cur) };
                                if got <= 0 { break; }
                                let gotn = got as usize;
                                self.write_mem(dst, &buf[..gotn]);
                                dst += gotn as u64;
                                cur += gotn as u64;
                                remaining -= gotn;
                            }
                        }
                    }
                    if let Some((hfd, res_ptr, n_ptr, lo, span)) = self.threads.entry(tid).or_default().pending_mmapobj.take() {
                        let base = r.rax; // guest addr of the anonymous region
                        if (base as i64) > 0 {
                            let pread = |off: u64, buf: &mut [u8]| -> usize {
                                let rr = unsafe { libc::syscall(libc::SYS_pread64, hfd, buf.as_mut_ptr(), buf.len(), off) };
                                if rr <= 0 { 0 } else { rr as usize }
                            };
                            let mut eh = [0u8; 64]; pread(0, &mut eh);
                            let e_phoff = u64::from_le_bytes([eh[32],eh[33],eh[34],eh[35],eh[36],eh[37],eh[38],eh[39]]);
                            let e_phentsize = u16::from_le_bytes([eh[54],eh[55]]) as u64;
                            let e_phnum = u16::from_le_bytes([eh[56],eh[57]]) as u64;
                            let mut results: Vec<[u64; 5]> = Vec::new(); // addr,msize,fsize,offset,prot|flags
                            let mut buf = vec![0u8; 64 * 1024];
                            for i in 0..e_phnum {
                                let mut ph = [0u8; 56];
                                if pread(e_phoff + i*e_phentsize, &mut ph) < 56 { break; }
                                if u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]) != 1 { continue; }
                                let p_off = u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
                                let p_va  = u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]);
                                let p_fsz = u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]);
                                let p_msz = u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]);
                                let p_flags = u32::from_le_bytes([ph[4],ph[5],ph[6],ph[7]]);
                                if p_msz == 0 { continue; }
                                let dst = base + (p_va - lo);
                                // fill file-backed part
                                let mut done = 0u64;
                                while done < p_fsz {
                                    let want = ((p_fsz - done) as usize).min(buf.len());
                                    let got = pread(p_off + done, &mut buf[..want]);
                                    if got == 0 { break; }
                                    self.write_mem(dst + done, &buf[..got]);
                                    done += got as u64;
                                }
                                // prot: PF_R=4 PF_W=2 PF_X=1 -> illumos PROT_READ=1 WRITE=2 EXEC=4
                                let mut prot = 0u64;
                                if p_flags & 4 != 0 { prot |= 1; }
                                if p_flags & 2 != 0 { prot |= 2; }
                                if p_flags & 1 != 0 { prot |= 4; }
                                results.push([dst, p_msz, p_fsz, p_off, prot]);
                            }
                            // illumos mmapobj == the kernel ELF loader: it applies
                            // R_X86_64_RELATIVE relocations itself (ld.so.1 does NOT
                            // re-relocate mmapobj-loaded objects). Apply them: value =
                            // base + addend, at base + r_offset, from DT_RELA/DT_RELASZ.
                            {
                                let mut dyn_va = 0u64; let mut dyn_sz = 0u64;
                                let mut dyn_off = 0u64;
                                for i in 0..e_phnum {
                                    let mut ph = [0u8; 56];
                                    if pread(e_phoff + i*e_phentsize, &mut ph) < 56 { break; }
                                    let t = u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]);
                                    if t == 2 { // PT_DYNAMIC
                                        dyn_va = u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]);
                                        dyn_sz = u64::from_le_bytes([ph[40],ph[41],ph[42],ph[43],ph[44],ph[45],ph[46],ph[47]]);
                                        dyn_off = u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
                                    }
                                }
                                if dyn_sz > 0 {
                                    let ndyn = (dyn_sz / 16) as usize;
                                    let mut rela_va = 0u64; let mut rela_sz = 0u64;
                                    let mut symtab_va = 0u64;
                                    let mut strtab_va = 0u64;
                                    let mut strsz = 0u64;
                                    let mut hash_va = 0u64;
                                    let mut d = [0u8; 16];
                                    for i in 0..ndyn {
                                        if pread(dyn_off + (i as u64)*16, &mut d) < 16 { break; }
                                        let tag = u64::from_le_bytes([d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]]);
                                        let val = u64::from_le_bytes([d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]]);
                                        if tag == 0 { break; }
                                        if tag == 7 { rela_va = val; }       // DT_RELA
                                        else if tag == 8 { rela_sz = val; }  // DT_RELASZ
                                        else if tag == 6 { symtab_va = val; } // DT_SYMTAB
                                        else if tag == 5 { strtab_va = val; } // DT_STRTAB
                                        else if tag == 4 { hash_va = val; }   // DT_HASH
                                        else if tag == 10 { strsz = val; }    // DT_STRSZ
                                    }
                                    // vaddr -> file offset helper (identity via PT_LOAD).
                                    let va2off = |va: u64| -> Option<u64> {
                                        for i in 0..e_phnum {
                                            let mut ph = [0u8; 56];
                                            if pread(e_phoff + i*e_phentsize, &mut ph) < 56 { return None; }
                                            if u32::from_le_bytes([ph[0],ph[1],ph[2],ph[3]]) != 1 { continue; }
                                            let p_off = u64::from_le_bytes([ph[8],ph[9],ph[10],ph[11],ph[12],ph[13],ph[14],ph[15]]);
                                            let p_va  = u64::from_le_bytes([ph[16],ph[17],ph[18],ph[19],ph[20],ph[21],ph[22],ph[23]]);
                                            let p_fsz = u64::from_le_bytes([ph[32],ph[33],ph[34],ph[35],ph[36],ph[37],ph[38],ph[39]]);
                                            if va >= p_va && va < p_va + p_fsz { return Some(p_off + (va - p_va)); }
                                        }
                                        None
                                    };
                                    let symtab_off = if symtab_va != 0 { va2off(symtab_va).unwrap_or(0) } else { 0 };
                                    let strtab_off = if strtab_va != 0 { va2off(strtab_va).unwrap_or(0) } else { 0 };
                                    let symsz = if strsz > 0 { (strsz / 24).max(1) } else { 0 };
                                    // Symbol name by index (Elf64_Sym: st_name@0, st_info@4,
                                    // st_other@5, st_shndx@6, st_value@8).
                                    let sym_name = |symidx: u32| -> Vec<u8> {
                                        let mut se = [0u8; 24];
                                        if pread(symtab_off + (symidx as u64)*24, &mut se) < 24 { return Vec::new(); }
                                        let st_name = u32::from_le_bytes([se[0],se[1],se[2],se[3]]) as u64;
                                        if strtab_off == 0 { return Vec::new(); }
                                        let mut nm = Vec::new();
                                        let mut b = [0u8; 1];
                                        let mut o = strtab_off + st_name;
                                        while pread(o, &mut b) == 1 && b[0] != 0 && nm.len() < 256 { nm.push(b[0]); o += 1; }
                                        nm
                                    };
                                    // Register this object's DEFINED dynamic symbols into the
                                    // global map (so later objects resolve against it). Walk the
                                    // full dynsym via DT_HASH/DT_GNU_HASH is complex; instead scan
                                    // symbols referenced by this object's own relocs (enough: the
                                    // ones we will ever look up are referenced by some reloc).
                                    let rela_off2 = if rela_va != 0 { va2off(rela_va).unwrap_or(0) } else { 0 };
                                    let mut referenced: Vec<u32> = Vec::new();
                                    if rela_off2 != 0 {
                                        let nrel = (rela_sz / 24) as usize;
                                        let mut rb3 = [0u8; 24];
                                        for i in 0..nrel {
                                            if pread(rela_off2 + (i as u64)*24, &mut rb3) < 24 { break; }
                                            let ri = u64::from_le_bytes([rb3[8],rb3[9],rb3[10],rb3[11],rb3[12],rb3[13],rb3[14],rb3[15]]);
                                            let t = (ri & 0xffff_ffff) as u32;
                                            if t == 5 || t == 6 || t == 7 { referenced.push((ri >> 32) as u32); }
                                        }
                                    }
                                    let _ = symsz;
                                    // Pass A0: register the object's FULL defined dynamic symbol
                                    // set via DT_HASH (nchain = number of symbols), so exports that
                                    // are not referenced by this object's own relocs (e.g. libc's
                                    // `environ`) are available to resolve in other objects.
                                    if hash_va != 0 {
                                        if let Some(ho) = va2off(hash_va) {
                                            let mut hd = [0u8; 8];
                                            if pread(ho, &mut hd) == 8 {
                                                let nchain = u32::from_le_bytes([hd[4],hd[5],hd[6],hd[7]]) as u64;
                                                if nchain > 0 && nchain < 200000 {
                                                    for si in 0..nchain {
                                                        let mut se = [0u8; 24];
                                                        if pread(symtab_off + si*24, &mut se) < 24 { break; }
                                                        let shn = u16::from_le_bytes([se[6],se[7]]);
                                                        if shn == 0 || shn == 0xfff1 { continue; }
                                                        let st_value = u64::from_le_bytes([se[8],se[9],se[10],se[11],se[12],se[13],se[14],se[15]]);
                                                        let st_name = u32::from_le_bytes([se[0],se[1],se[2],se[3]]) as u64;
                                                        if strtab_off == 0 || st_name == 0 { continue; }
                                                        let mut nm = Vec::new(); let mut b = [0u8;1]; let mut o = strtab_off + st_name;
                                                        while pread(o, &mut b) == 1 && b[0] != 0 && nm.len() < 256 { nm.push(b[0]); o += 1; }
                                                        if !nm.is_empty() { self.ill_symtab.entry(nm).or_insert(base.wrapping_add(st_value)); }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    // Pass A: register defined syms (this object's exports).
                                    for &si in &referenced {
                                        let mut se = [0u8; 24];
                                        if pread(symtab_off + (si as u64)*24, &mut se) < 24 { continue; }
                                        let st_value = u64::from_le_bytes([se[8],se[9],se[10],se[11],se[12],se[13],se[14],se[15]]);
                                        let shn = u16::from_le_bytes([se[6],se[7]]);
                                        if shn != 0 && shn != 0xfff1 {
                                            let nm = sym_name(si);
                                            if !nm.is_empty() { self.ill_symtab.insert(nm, base.wrapping_add(st_value)); }
                                        }
                                    }
                                    // resolve a symbol: defined here -> base+st_value; else look up
                                    // the global map (cross-object); else 0 (rtld/lazy).
                                    let resolve_sym = |this: &PtraceTrap, symidx: u32| -> u64 {
                                        let mut se = [0u8; 24];
                                        if pread(symtab_off + (symidx as u64)*24, &mut se) < 24 { return 0; }
                                        let st_value = u64::from_le_bytes([se[8],se[9],se[10],se[11],se[12],se[13],se[14],se[15]]);
                                        let shn = u16::from_le_bytes([se[6],se[7]]);
                                        if shn != 0 && shn != 0xfff1 { return base.wrapping_add(st_value); }
                                        // undefined: cross-object lookup
                                        let nm = sym_name(symidx);
                                        if std::env::var_os("UX_RS").is_some() && (nm==b"setegid"||nm==b"resolvepath"||nm==b"profil") {
                                            let def = if shn!=0 && shn!=0xfff1 { base.wrapping_add(st_value) } else { 0 };
                                            eprintln!("[rs] {} st_value={:#x} shn={} -> def={:#x}", String::from_utf8_lossy(&nm), st_value, shn, def);
                                        }
                                        if !nm.is_empty() { if let Some(&a) = this.ill_symtab.get(&nm) { return a; } }
                                        if std::env::var_os("UX_NULLSYM").is_some() {
                                            eprintln!("[nullsym] unresolved {}", String::from_utf8_lossy(&nm));
                                        }
                                        0
                                    };
                                    if rela_va != 0 && rela_sz != 0 {
                                        let rela_off = va2off(rela_va).unwrap_or(0);
                                        if rela_off != 0 {
                                            let nrel = (rela_sz / 24) as usize;
                                            let mut rb2 = [0u8; 24];
                                            for i in 0..nrel {
                                                if pread(rela_off + (i as u64)*24, &mut rb2) < 24 { break; }
                                                let r_offset = u64::from_le_bytes([rb2[0],rb2[1],rb2[2],rb2[3],rb2[4],rb2[5],rb2[6],rb2[7]]);
                                                let r_info = u64::from_le_bytes([rb2[8],rb2[9],rb2[10],rb2[11],rb2[12],rb2[13],rb2[14],rb2[15]]);
                                                let r_type = (r_info & 0xffff_ffff) as u32;
                                                let r_sym = (r_info >> 32) as u32;
                                                let addend = u64::from_le_bytes([rb2[16],rb2[17],rb2[18],rb2[19],rb2[20],rb2[21],rb2[22],rb2[23]]);
                                                let target = base.wrapping_add(r_offset);
                                                match r_type {
                                                    // R_X86_64_RELATIVE: value = base + addend.
                                                    8 => {
                                                        self.write_mem(target, &base.wrapping_add(addend).to_le_bytes());
                                                    }
                                                    // R_X86_64_64 (1): value = symbol_address + addend.
                                                    // (libc uses these for e.g. the xstdout/xstderr FILE*
                                                    // globals = &__iob[n]; missing them left fflush(NULL)
                                                    // walking a NULL stream -> exit crash.)
                                                    1 => {
                                                        let v = resolve_sym(self, r_sym);
                                                        let val = if v != 0 { v.wrapping_add(addend) } else { addend };
                                                        self.write_mem(target, &val.to_le_bytes());
                                                    }
                                                    // GLOB_DAT (6): value = resolved symbol
                                                    // address (defined -> base+st_value; external
                                                    // -> 0, lazily bound by the rtld).
                                                    6 => {
                                                        let mut v = resolve_sym(self, r_sym);
                                                        {
                                                            let nm = sym_name(r_sym);
                                                            if !nm.is_empty() {
                                                                if let Some(&cpy) = self.ill_main_copies.get(&nm) {
                                                                    // illumos COPY semantics: the main executable's copy is
                                                                    // authoritative; bind libc's references to it.
                                                                    v = cpy;
                                                                }
                                                            }
                                                        }
                                                        if std::env::var_os("UX_GD").is_some() {
                                                            let nm=sym_name(r_sym);
                                                            if nm==b"__iob" || nm==b"_iob" { eprintln!("[gd] {} r_off={:#x} -> v={:#x}", String::from_utf8_lossy(&nm), r_offset, v); }
                                                        }
                                                        if v != 0 { self.write_mem(target, &v.to_le_bytes()); }
                                                    }
                                                    // JUMP_SLOT (7): if the symbol is defined in
                                                    // this object, bind base+st_value. If external
                                                    // (dlopen/dlsym/_ld_libc live in ld.so), the file's
                                                    // .got.plt slot already holds a .plt-stub vaddr; make
                                                    // it absolute (base + that value) so lazy PLT works.
                                                    7 => {
                                                        let v = resolve_sym(self, r_sym);
                                                        if v != 0 { self.write_mem(target, &v.to_le_bytes()); }
                                                        else {
                                                            let mut cur = [0u8; 8];
                                                            self.read_mem(target, &mut cur);
                                                            let raw = u64::from_le_bytes(cur);
                                                            self.write_mem(target, &base.wrapping_add(raw).to_le_bytes());
                                                        }
                                                    }
                                                    // DTPMOD64: TLS module id; this object is module 1.
                                                    16 => { self.write_mem(target, &1u64.to_le_bytes()); }
                                                    // R_X86_64_COPY (5): the symbol lives in another
                                                    // object; copy its bytes from the definer's address
                                                    // into this object's .bss at r_offset. (st_size from
                                                    // the symbol entry.)
                                                    5 => {
                                                        let v = resolve_sym(self, r_sym);
                                                        if v != 0 {
                                                            let mut se = [0u8; 24];
                                                            if pread(symtab_off + (r_sym as u64)*24, &mut se) == 24 {
                                                                let mut sz = u64::from_le_bytes([se[16],se[17],se[18],se[19],se[20],se[21],se[22],se[23]]);
                                                                if sz == 0 || sz > 4096 { sz = 8; }
                                                                let mut cb = vec![0u8; sz as usize];
                                                                self.read_mem(v, &mut cb);
                                                                let tgt = base.wrapping_add(r_offset);
                                                                self.write_mem(tgt, &cb);
                                                            }
                                                        }
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            // write mmapobj_result_t[]: mr_addr,msize,fsize,offset,prot(u32),flags(u32)
                            for (k, rres) in results.iter().enumerate() {
                                let mut rb = [0u8; 40];
                                rb[0..8].copy_from_slice(&rres[0].to_le_bytes());
                                rb[8..16].copy_from_slice(&rres[1].to_le_bytes());
                                rb[16..24].copy_from_slice(&rres[2].to_le_bytes());
                                rb[24..32].copy_from_slice(&rres[3].to_le_bytes());
                                rb[32..36].copy_from_slice(&(rres[4] as u32).to_le_bytes());
                                let fl = if k == 0 { 0x2u32 } else { 0u32 }; // MR_HDR_ELF on first
                                rb[36..40].copy_from_slice(&fl.to_le_bytes());
                                self.write_mem(res_ptr + (k as u64) * 40, &rb);
                            }
                            self.write_mem(n_ptr, &(results.len() as u32).to_le_bytes());
                            let _ = span;
                        }
                        if let Some((ip, ibase)) = self.ill_interp.clone() {
                            if !self.ill_interp_reg { register_exports_at(&ip, ibase, &mut self.ill_symtab); self.ill_interp_reg = true; }
                        }
                        self.apply_main_relocs();
                        crate::arch::cur::set_ret(&mut r, 0);
                        self.setregs(tid, &r);
                    }
                    if let Some(v) = self.threads.entry(tid).or_default().suppress_ret.take() {
                        crate::arch::cur::set_ret(&mut r, v);
                        self.setregs(tid, &r);
                        if std::env::var_os("LU_TRACE").is_some() { eprintln!("[ux] suppress exit: set rax={:#x}", v); }
                    }
                    // illumos error convention: its libc syscall stubs are
                    //   mov $nr,%eax; syscall; jb error
                    // and expect the kernel to signal failure via the CARRY FLAG with the
                    // POSITIVE errno in rax (error path: `*errno = eax; return -1`). Linux
                    // instead returns -errno in rax with CF clear, so every error would be
                    // misread as a huge success (and every ENOENT stat treated as success).
                    // Convert at the exit stop: [-4095,-1] -> (rax = +errno, CF=1); else CF=0.
                    if self.guest_is_illumos {
                        let v = r.rax as i64;
                        if v < 0 && v >= -4095 {
                            r.rax = (-v) as u64;
                            r.eflags |= 1; // set CF
                        } else {
                            r.eflags &= !1; // clear CF (success)
                        }
                        self.setregs(tid, &r);
                    }
                    self.threads.entry(tid).or_default().in_syscall = true;
                }
            }

            // illumos: libc fills its own _iob (etc.) during init, which runs AFTER our
            // initial main-reloc pass. A COPY like the main's `__iob` was therefore
            // copied as zeros. Re-apply the main's COPY/GLOB_DAT relocs for the first N
            // syscalls so those copies refresh once libc has populated the source.
            if self.reloc_reapply > 0 && self.guest_is_illumos && self.ill_main.is_some() {
                self.reloc_reapply -= 1;
                // Only re-run on syscall-EXIT stops (cheap enough; bounded to N).
                self.apply_main_relocs();
                if std::env::var_os("UX_COPYCHK").is_some() {
                    let mut b=[0u8;8]; self.read_mem(0x418e80, &mut b);
                    if u64::from_le_bytes(b) != 0 { eprintln!("[copychk] sort __iob[0]={:#x} at reloc_reapply={}", u64::from_le_bytes(b), self.reloc_reapply); }
                }
            }

            // UX_SSTEP: once we've serviced getsetcontext(SETUSTACK), single-step the
            // guest and log RIPs until it faults, to pinpoint the exact null-jump.
            if std::env::var_os("UX_SSTEP").is_some() && self.guest_is_illumos {
                let hits = crate::translate::ILL_W1_HITS.load(std::sync::atomic::Ordering::Relaxed);
                if hits >= 1 && self.threads.get(&tid).map(|t| t.sstep_budget).unwrap_or(0) == 0 {
                    let rq = self.getregs(tid);
                    let mut loc = String::from("?");
                    if let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.child.id())) {
                        for line in maps.lines() {
                            if let Some(rng)=line.split_whitespace().next() {
                                if let Some((lo,hi))=rng.split_once('-') {
                                    let lo=u64::from_str_radix(lo,16).unwrap_or(0);
                                    let hi=u64::from_str_radix(hi,16).unwrap_or(0);
                                    if rq.rip>=lo && rq.rip<hi {
                                        loc=format!("{} +{:#x}", line.split_whitespace().last().unwrap_or("anon"), rq.rip-lo);
                                    }
                                }
                            }
                        }
                    }
                    eprintln!("[sstep] arming after SETUSTACK hits={} cur_rip={:#x} in {}", hits, rq.rip, loc);
                    self.threads.entry(tid).or_default().sstep_budget = 200000;
                }
            }

            if std::env::var_os("UX_RES").is_some() { eprintln!("[res] tid={} sig={} hs={}", tid, resume_sig, handle_syscall); }
            // Resume just this thread and loop to wait for the next event.
            let sstep_budget = self.threads.get(&tid).map(|t| t.sstep_budget).unwrap_or(0);
            if sstep_budget > 0 {
                let q = self.getregs(tid);
                let st = self.threads.entry(tid).or_default();
                st.prev_sstep_rip = q.rip;
                if std::env::var_os("UX_SSTEPV").is_some() {
                    use std::io::Write;
                    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open("/tmp/sst.log") {
                        let _ = writeln!(f, "{:#x}", q.rip);
                    }
                }
                st.sstep_budget = sstep_budget - 1;
                unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, tid, 0 as *mut libc::c_void, resume_sig as *mut libc::c_void); }
            } else {
                unsafe {
                    libc::ptrace(
                        libc::PTRACE_SYSCALL,
                        tid,
                        0 as *mut libc::c_void,
                        resume_sig as *mut libc::c_void,
                    );
                }
            }
        }
    }

    fn read_mem(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let tid = self.cur;
        let word = std::mem::size_of::<libc::c_long>();
        let mut n = 0usize;
        while n < buf.len() {
            // SAFETY: PTRACE_PEEKDATA returns one word of tracee memory at addr+n.
            let data = unsafe {
                libc::ptrace(
                    libc::PTRACE_PEEKDATA,
                    tid,
                    (addr as usize + n) as *mut libc::c_void,
                    0 as *mut libc::c_void,
                )
            } as libc::c_long;
            let bytes = data.to_ne_bytes();
            let take = (buf.len() - n).min(word);
            buf[n..n + take].copy_from_slice(&bytes[..take]);
            n += take;
        }
        n
    }

    fn write_mem(&mut self, addr: u64, buf: &[u8]) -> usize {
        let tid = self.cur;
        let word = std::mem::size_of::<libc::c_long>();
        let mut n = 0usize;
        while n < buf.len() {
            let take = (buf.len() - n).min(word);
            let mut bytes = [0u8; std::mem::size_of::<libc::c_long>()];
            bytes[..take].copy_from_slice(&buf[n..n + take]);
            let data = libc::c_long::from_ne_bytes(bytes);
            unsafe {
                libc::ptrace(
                    libc::PTRACE_POKEDATA,
                    tid,
                    (addr as usize + n) as *mut libc::c_void,
                    data as *mut libc::c_void,
                );
            }
            n += take;
        }
        n
    }
}

impl PtraceTrap {
    /// Compute the terminal exit code from a wait status, if it is terminal.
    fn terminal_code(&self, status: i32) -> Option<i32> {
        if libc::WIFEXITED(status) {
            Some(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Some(128 + libc::WTERMSIG(status))
        } else {
            None
        }
    }
}
