//! linuxserver — a user-space Linux ABI kernel server on easyos (route B).
//!
//! The server owns the Linux kernel state (processes, address spaces, VFS/fds,
//! ELF loading, mmap/brk, syscall semantics) in ring 3 and uses only the
//! microkernel's mechanism primitives:
//!   * TCB_CREATE / TCB_SET_TRAP_FRAME / TCB_SET_HANDLER / TCB_SET_TLS /
//!     TCB_RESUME (shared trap-frame page per guest task),
//!   * VSPACE_MAP / VSPACE_UNMAP / VSPACE_PROTECT / OBJ_CREATE(Frame|VSpace)
//!     / FRAME_MAP / FRAME_UNMAP.
//!
//! Guest memory is accessed by mapping the guest's Frame caps into the server
//! via FRAME_MAP (zero copy, no cross-address-space memcpy syscalls).
#![no_std]
#![no_main]
#![allow(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use easyrt as e;

// --- bump allocator over a static heap ---
struct Bump;
static mut HEAP: [u8; 64 << 20] = [0; 64 << 20];
static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        let cur = NEXT.load(core::sync::atomic::Ordering::Relaxed);
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = aligned + layout.size();
        if end > (64 << 20) { return core::ptr::null_mut(); }
        NEXT.store(end, core::sync::atomic::Ordering::Relaxed);
        base.add(aligned)
    }
    unsafe fn dealloc(&self, _p: *mut u8, _l: core::alloc::Layout) {}
}
#[global_allocator]
static ALLOC: Bump = Bump;

// TrapFrame word indices (x86_64).
const R_RAX: usize = 14;
const R_RBX: usize = 13;
const R_RCX: usize = 12;
const R_RDX: usize = 11;
const R_RSI: usize = 10;
const R_RDI: usize = 9;
const R_RBP: usize = 8;
const R_R8: usize = 7;
const R_R9: usize = 6;
const R_R10: usize = 5;
const R_R11: usize = 4;
const R_R12: usize = 3;
const R_R13: usize = 2;
const R_R14: usize = 1;
const R_R15: usize = 0;
const R_RIP: usize = 17;
const R_RFLAGS: usize = 19;
const R_RSP: usize = 20;

const P_READ: u8 = 1;
const P_WRITE: u8 = 2;
const P_USER: u8 = 4;

// ---- embedded rootfs + init config (build.rs) ----
include!(concat!(env!("OUT_DIR"), "/lsrv_embed.rs"));

static mut ROOTFS: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
static mut DIRS: Option<Vec<Vec<u8>>> = None;
static mut STDIN: Option<Vec<u8>> = None;

fn rootfs() -> &'static mut Vec<(Vec<u8>, Vec<u8>)> {
    unsafe {
        if ROOTFS.is_none() {
            let mut v: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for (p, d) in ROOTFS_FILES.iter() { v.push((p.to_vec(), d.to_vec())); }
            ROOTFS = Some(v);
        }
        ROOTFS.as_mut().unwrap()
    }
}
fn dirs() -> &'static mut Vec<Vec<u8>> {
    unsafe {
        if DIRS.is_none() {
            let mut v: Vec<Vec<u8>> = Vec::new();
            for d in ROOTFS_DIRS.iter() { v.push(d.to_vec()); }
            DIRS = Some(v);
        }
        DIRS.as_mut().unwrap()
    }
}
fn stdin_buf() -> &'static mut Vec<u8> {
    unsafe {
        if STDIN.is_none() { STDIN = Some(INIT_STDIN.to_vec()); }
        STDIN.as_mut().unwrap()
    }
}

fn console(s: &[u8]) { e::console_write(s); }
fn hex(v: u64) {
    let h = b"0123456789abcdef";
    let mut b = [0u8; 16];
    let mut x = v;
    for i in (0..16).rev() { b[i] = h[(x & 0xf) as usize]; x >>= 4; }
    console(&b);
}
fn putn(v: u64) {
    let mut b = [0u8; 20];
    let mut n = 0usize;
    let mut x = v;
    if x == 0 { b[0] = b'0'; n = 1; }
    while x > 0 { b[n] = b'0' + (x % 10) as u8; n += 1; x /= 10; }
    for i in 0..n { e::console_put(b[n - 1 - i]); }
}

/// Monotonic milliseconds since boot, from the kernel's read-only clock page
/// (CLOCK_VA: magic, ticks, hz, seconds, millis). easyrt::clock_millis() reads
/// only the sub-second `millis` field, which wraps every second; use ticks/hz.
fn mono_ms() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let base = 0x80_2000_0000u64;
        let hz = core::ptr::read_volatile((base + 16) as *const u64);
        let ticks = core::ptr::read_volatile((base + 8) as *const u64);
        if hz != 0 { return ticks * 1000 / hz; }
    }
    e::clock_millis()
}

// ---- little-endian helpers ----
fn rd16(d: &[u8], o: usize) -> u64 { u16::from_le_bytes([d[o], d[o+1]]) as u64 }
fn rd32(d: &[u8], o: usize) -> u64 { u32::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3]]) as u64 }
fn rd64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3],d[o+4],d[o+5],d[o+6],d[o+7]])
}

/// Persistent Frame -> server VA cache.
///
/// The kernel maps a Frame into the server at a VA slot derived from the frame
/// object id (id % 256), so two live Frames can share a VA. Mapping + unmapping
/// on every guest memory access cost two microkernel syscalls per page touched
/// (and FRAME_UNMAP walks the caller's page tables), making guest memory access
/// the dominant cost of every syscall. Instead we keep each Frame mapped and
/// only remap when a different Frame has evicted its VA slot.
static mut F_SLOT_VA: Option<BTreeMap<usize, usize>> = None;
static mut F_VA_OWNER: Option<BTreeMap<usize, usize>> = None;

fn fmap_init() {
    unsafe {
        if F_SLOT_VA.is_none() { F_SLOT_VA = Some(BTreeMap::new()); }
        if F_VA_OWNER.is_none() { F_VA_OWNER = Some(BTreeMap::new()); }
    }
}

/// Return the server VA of Frame `slot`, mapped (or kept mapped).
fn fmap_va(slot: usize) -> Option<usize> {
    unsafe {
        if F_SLOT_VA.is_none() { fmap_init(); }
        let cache = F_SLOT_VA.as_ref().unwrap();
        if let Some(&va) = cache.get(&slot) {
            if F_VA_OWNER.as_ref().unwrap().get(&va) == Some(&slot) {
                return Some(va);
            }
        }
        // The kernel maps a Frame at a VA derived from (frame object id % 256),
        // so another live Frame may already own this VA. A raw FRAME_MAP over an
        // existing PTE does not invalidate the server's TLB, which would keep
        // silently reading/writing the old Frame. Detect the collision, drop the
        // new mapping (FRAME_UNMAP clears the PTE and invlpg's the VA), then map
        // again now that the TLB entry is gone.
        let mut va = e::map_frame(slot)?;
        if let Some(&old) = F_VA_OWNER.as_ref().unwrap().get(&va) {
            if old != slot {
                let _ = e::unmap_frame(slot);
                F_SLOT_VA.as_mut().unwrap().remove(&old);
                F_VA_OWNER.as_mut().unwrap().remove(&va);
                va = e::map_frame(slot)?;
            }
        }
        F_SLOT_VA.as_mut().unwrap().insert(slot, va);
        F_VA_OWNER.as_mut().unwrap().insert(va, slot);
        Some(va)
    }
}

fn frame_read(slot: usize, off: usize, out: &mut [u8]) {
    if let Some(va) = fmap_va(slot) {
        let src = unsafe { core::slice::from_raw_parts((va + off) as *const u8, out.len()) };
        out.copy_from_slice(src);
    }
}
fn frame_write(slot: usize, off: usize, data: &[u8]) {
    if let Some(va) = fmap_va(slot) {
        let dst = unsafe { core::slice::from_raw_parts_mut((va + off) as *mut u8, data.len()) };
        dst.copy_from_slice(data);
    }
}

/// Rootfs lookup: first non-empty match, else any match.
fn fs_find(path: &[u8]) -> Option<usize> {
    let rf = rootfs();
    let mut empty = None;
    for (i, (p, d)) in rf.iter().enumerate() {
        if p.as_slice() == path {
            if !d.is_empty() { return Some(i); }
            if empty.is_none() { empty = Some(i); }
        }
    }
    if let Some(i) = empty { return Some(i); }
    if dirs().iter().any(|d| d.as_slice() == path) {
        // synthesize a directory entry as an empty file
        let rf = rootfs();
        for (i, (p, _)) in rf.iter().enumerate() { if p.as_slice() == path { return Some(i); } }
        let i = rf.len();
        rf.push((path.to_vec(), Vec::new()));
        return Some(i);
    }
    None
}
fn fs_is_dir(path: &[u8]) -> bool {
    dirs().iter().any(|d| d.as_slice() == path)
}
fn fs_stat(path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
    let i = fs_find(path).ok_or(-2i64)?;
    for b in out.iter_mut() { *b = 0; }
    let rf = rootfs();
    let sz = rf[i].1.len() as u64;
    let is_dir = fs_is_dir(path);
    out[0..8].copy_from_slice(&1u64.to_le_bytes());
    out[8..16].copy_from_slice(&((i as u64) + 1).to_le_bytes());
    out[16..24].copy_from_slice(&1u64.to_le_bytes());
    out[24..28].copy_from_slice(&(if is_dir { 0o040755u32 } else { 0o100755u32 }).to_le_bytes());
    out[48..56].copy_from_slice(&sz.to_le_bytes());
    out[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize
    Ok(())
}
fn fs_fstat(file_idx: usize, out: &mut [u8; 144]) -> Result<(), i64> {
    let rf = rootfs();
    if file_idx >= rf.len() { return Err(-9); }
    for b in out.iter_mut() { *b = 0; }
    let sz = rf[file_idx].1.len() as u64;
    out[0..8].copy_from_slice(&1u64.to_le_bytes());
    out[8..16].copy_from_slice(&((file_idx as u64) + 1).to_le_bytes());
    out[16..24].copy_from_slice(&1u64.to_le_bytes());
    out[24..28].copy_from_slice(&0o100755u32.to_le_bytes());
    out[48..56].copy_from_slice(&sz.to_le_bytes());
    out[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize
    Ok(())
}

fn fs_open(path: &[u8], flags: i32) -> Result<usize, i64> {
    let creat = flags & 0x40 != 0;
    let trunc = flags & 0x200 != 0;
    if path == b"/dev/null" || path == b"/dev/zero" || path == b"/dev/urandom" {
        let i = match fs_find(path) {
            Some(i) => i,
            None => { let rf = rootfs(); rf.push((path.to_vec(), Vec::new())); rf.len() - 1 }
        };
        return Ok(i);
    }
    match fs_find(path) {
        Some(i) => {
            if trunc { rootfs()[i].1.clear(); }
            Ok(i)
        }
        None if creat => {
            let rf = rootfs();
            let i = rf.len();
            rf.push((path.to_vec(), Vec::new()));
            Ok(i)
        }
        None => Err(-2),
    }
}

// ---- Linux stat layout helper (x86_64) ----
fn stat_mode(out: &mut [u8; 144], mode: u32, size: u64, ino: u64) {
    for b in out.iter_mut() { *b = 0; }
    out[0..8].copy_from_slice(&1u64.to_le_bytes());
    out[8..16].copy_from_slice(&ino.to_le_bytes());
    out[16..24].copy_from_slice(&1u64.to_le_bytes());
    out[24..28].copy_from_slice(&mode.to_le_bytes());
    out[48..56].copy_from_slice(&size.to_le_bytes());
    out[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize: glibc stdio sizes its buffer from this
}

// ---- open file description ----
#[derive(Clone, Copy)]
struct Fd {
    file: usize,
    pos: usize,
    is_dir: bool,
    is_dev: u8, // 1 null, 2 zero, 3 urandom
}

struct Proc {
    pid: u64,
    tid: usize,
    vspace: usize,
    tf_slot: usize,
    /// guest VA -> Frame cap slot (page granularity)
    pages: BTreeMap<u64, usize>,
    brk_base: u64,
    brk_cur: u64,
    mmap_next: u64,
    fs_base: u64,
    fds: BTreeMap<i32, Fd>,
    exited: bool,
    exit_code: i32,
    parent_pid: u64,
    /// pending exec/fork state
    argv0: Vec<u8>,
    /// blocked in wait4: (want_pid, status_ptr)
    wait_for: Option<(i64, u64)>,
}

impl Proc {
    fn page_slot(&self, va: u64) -> Option<usize> {
        self.pages.get(&(va & !0xfff)).copied()
    }
}

/// Guest memory access (per page via FRAME_MAP).
fn gread(p: &Proc, va: u64, out: &mut [u8]) -> usize {
    let mut done = 0usize;
    while done < out.len() {
        let cur = va + done as u64;
        let page = cur & !0xfff;
        let slot = match p.pages.get(&page) { Some(&s) => s, None => break };
        let off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - off, out.len() - done);
        frame_read(slot, off, &mut out[done..done + chunk]);
        done += chunk;
    }
    done
}
fn gwrite(p: &Proc, va: u64, data: &[u8]) -> usize {
    let mut done = 0usize;
    while done < data.len() {
        let cur = va + done as u64;
        let page = cur & !0xfff;
        let slot = match p.pages.get(&page) { Some(&s) => s, None => break };
        let off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - off, data.len() - done);
        frame_write(slot, off, &data[done..done + chunk]);
        done += chunk;
    }
    done
}
fn gread_cstr(p: &Proc, va: u64, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    let mut a = va;
    while out.len() < max {
        if gread(p, a, &mut b) != 1 { break; }
        if b[0] == 0 { break; }
        out.push(b[0]);
        a += 1;
    }
    out
}

/// Map a fresh zeroed Frame into the process VSpace at `va`.
fn map_fresh(p: &mut Proc, va: u64, rights: u8) -> Option<usize> {
    let slot = e::frame_create()?;
    if !e::vspace_map_rights(p.vspace, slot, va & !0xfff, rights) { return None; }
    p.pages.insert(va & !0xfff, slot);
    Some(slot)
}

/// Read/write the process's shared trap-frame page (always remap: the kernel's
/// FRAME_MAP VA slot can collide across many Frames).
fn tf_load(p: &Proc) -> [u64; 52] {
    let mut w = [0u64; 52];
    if let Some(va) = fmap_va(p.tf_slot) {
        for i in 0..52 {
            let src = unsafe { core::slice::from_raw_parts((va + i * 8) as *const u8, 8) };
            let mut b = [0u8; 8]; b.copy_from_slice(src);
            w[i] = u64::from_le_bytes(b);
        }
    }
    w
}
fn tf_store(p: &Proc, w: &[u64; 52]) {
    if let Some(va) = fmap_va(p.tf_slot) {
        for i in 0..52 {
            let dst = unsafe { core::slice::from_raw_parts_mut((va + i * 8) as *mut u8, 8) };
            dst.copy_from_slice(&w[i].to_le_bytes());
        }
    }
}

/// Build the initial Linux stack: argc/argv/envp/auxv at the top of the stack.
/// Returns the initial rsp. Writes through `p`'s pages (which must include the
/// stack pages).
fn build_initial_stack(p: &Proc, stack_top: u64, argv: &[Vec<u8>], envp: &[Vec<u8>], auxv: &[(u64, u64)]) -> u64 {
    let mut sp = (stack_top - 16) & !0xfu64;
    let mut str_ptrs: Vec<u64> = Vec::new();
    for a in argv {
        let mut s = a.clone(); s.push(0);
        sp -= s.len() as u64;
        sp &= !0x7u64;
        gwrite(p, sp, &s);
        str_ptrs.push(sp);
    }
    let mut env_ptrs: Vec<u64> = Vec::new();
    for e in envp {
        let mut s = e.clone(); s.push(0);
        sp -= s.len() as u64;
        sp &= !0x7u64;
        gwrite(p, sp, &s);
        env_ptrs.push(sp);
    }
    // AT_RANDOM 16 bytes
    sp -= 16; sp &= !0xfu64;
    let rand_va = sp;
    let mut seed: u64 = 0x9e3779b97f4a7c15 ^ sp ^ e::clock_millis();
    let mut rb = [0u8; 16];
    for i in 0..16 { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; rb[i] = seed as u8; }
    gwrite(p, rand_va, &rb);
    // AT_PLATFORM "x86_64\0"
    let plat = b"x86_64\0";
    sp -= plat.len() as u64; sp &= !0x7u64;
    let plat_va = sp;
    gwrite(p, plat_va, plat);
    let execfn_va = str_ptrs.first().copied().unwrap_or(plat_va);

    let mut entries: Vec<(u64, u64)> = auxv.to_vec();
    entries.push((25, rand_va));    // AT_RANDOM
    entries.push((15, plat_va));    // AT_PLATFORM
    entries.push((31, execfn_va));  // AT_EXECFN
    entries.push((17, 100));        // AT_CLKTCK
    entries.push((16, 0));          // AT_HWCAP
    entries.push((11, 0)); entries.push((12, 0)); entries.push((13, 0)); entries.push((14, 0));
    entries.push((23, 0));          // AT_SECURE
    entries.push((8, 0));           // AT_FLAGS
    entries.push((0, 0));           // AT_NULL

    // Push auxv (highest of the block), then envp ptrs + NULL, argv NULL,
    // argv ptrs, argc.
    let mut i = entries.len();
    while i > 0 {
        i -= 1;
        let (k, v) = entries[i];
        sp -= 8; gwrite(p, sp, &v.to_le_bytes());
        sp -= 8; gwrite(p, sp, &k.to_le_bytes());
    }
    let aux_lo = sp;
    sp -= 8; gwrite(p, sp, &0u64.to_le_bytes()); // envp NULL
    let mut j = env_ptrs.len();
    while j > 0 {
        j -= 1;
        sp -= 8; gwrite(p, sp, &env_ptrs[j].to_le_bytes());
    }
    sp -= 8; gwrite(p, sp, &0u64.to_le_bytes()); // argv NULL
    let mut k2 = str_ptrs.len();
    while k2 > 0 {
        k2 -= 1;
        sp -= 8; gwrite(p, sp, &str_ptrs[k2].to_le_bytes());
    }
    sp -= 8; gwrite(p, sp, &(str_ptrs.len() as u64).to_le_bytes()); // argc
    let block_lo = sp;
    let block_hi = aux_lo + entries.len() as u64 * 16;
    // SysV: rsp at entry is 16-byte aligned at the argc slot.
    if sp % 16 != 0 {
        let n = ((block_hi - block_lo) / 8) as usize;
        let mut buf = alloc::vec![0u8; n * 8];
        gread(p, block_lo, &mut buf);
        let mut newbuf = alloc::vec![0u8; n * 8 + 8];
        newbuf[..n * 8].copy_from_slice(&buf);
        gwrite(p, block_lo - 8, &newbuf);
        // fix pointers that point INTO the moved block
        let mut fix = |idx: usize| {
            let a = block_lo - 8 + idx as u64 * 8;
            let mut b = [0u8; 8];
            gread(p, a, &mut b);
            let v = u64::from_le_bytes(b);
            if v >= block_lo && v < block_hi { gwrite(p, a, &(v - 8).to_le_bytes()); }
        };
        let argc = str_ptrs.len();
        for k in 0..argc { fix(1 + k); }
        // envp starts after argv[argc] NULL; skip its NULL terminator too.
        let env_base = 1 + argc + 1;
        let envc = env_ptrs.len();
        for k in 0..envc { fix(env_base + k); }
        let aux_base = env_base + envc + 1;
        for k in 0..entries.len() {
            let key_idx = aux_base + k * 2;
            let mut kb = [0u8; 8];
            gread(p, block_lo - 8 + key_idx as u64 * 8, &mut kb);
            let key = u64::from_le_bytes(kb);
            if key == 25 || key == 15 || key == 31 { fix(key_idx + 1); }
        }
        sp = block_lo - 8;
    }
    sp
}

/// Load an ELF image into a new VSpace. Handles ET_EXEC and ET_DYN (PIE).
/// Returns (vspace_slot, entry, auxv entries for AT_PHDR/AT_ENTRY/AT_BASE/AT_PHENT/AT_PHNUM).
struct Loaded { vspace: usize, entry: u64, phdr: u64, phent: u64, phnum: u64, base: u64, brk_end: u64 }

fn load_elf(image: &[u8], load_bias: Option<u64>) -> Option<Loaded> {
    if image.len() < 64 || &image[0..4] != b"\x7fELF" || image[4] != 2 { return None; }
    let e_type = rd16(image, 16);
    let e_entry = rd64(image, 24);
    let e_phoff = rd64(image, 32);
    let e_phent = rd16(image, 54);
    let e_phnum = rd16(image, 56);

    let vspace = e::vspace_create()?;
    // Determine base bias for ET_DYN.
    let mut bias = 0u64;
    if e_type == 3 {
        bias = load_bias.unwrap_or(0x6000_0000_0000);
    }
    let mut brk_end = 0u64;
    let mut phdr_va = 0u64;
    for i in 0..e_phnum {
        let o = e_phoff as usize + i as usize * e_phent as usize;
        if o + 56 > image.len() { break; }
        let p_type = rd32(image, o);
        if p_type != 1 { continue; } // PT_LOAD
        let p_flags = rd32(image, o + 4);
        let p_offset = rd64(image, o + 8);
        let p_vaddr = rd64(image, o + 16) + bias;
        let p_filesz = rd64(image, o + 32);
        let p_memsz = rd64(image, o + 40);
        if phdr_va == 0 { phdr_va = p_vaddr - (p_vaddr - bias - rd64(image, o + 16)); }
        let mut rights = P_READ | P_USER;
        if p_flags & 2 != 0 { rights |= P_WRITE; }
        let start = p_vaddr & !0xfff;
        let end = (p_vaddr + p_memsz + 0xfff) & !0xfff;
        if end > brk_end { brk_end = end; }
        let mut va = start;
        while va < end {
            let slot = e::frame_create()?;
            if !e::vspace_map_rights(vspace, slot, va, rights) { return None; }
            // copy file bytes in this page
            let f_lo = core::cmp::max(va, p_vaddr);
            let f_hi = core::cmp::min(va + 0x1000, p_vaddr + p_filesz);
            if f_hi > f_lo {
                let len = (f_hi - f_lo) as usize;
                let foff = (p_offset + (f_lo - p_vaddr)) as usize;
                if foff + len <= image.len() {
                    frame_write(slot, (f_lo - va) as usize, &image[foff..foff + len]);
                }
            }
            va += 0x1000;
        }
    }
    // AT_PHDR = bias + e_phoff for ET_DYN; for ET_EXEC the phdrs are mapped at base+e_phoff.
    let _ = phdr_va;
    let base = bias;
    let phdr = base.wrapping_add(e_phoff);
    Some(Loaded {
        vspace,
        entry: e_entry.wrapping_add(bias),
        phdr, phent: e_phent, phnum: e_phnum, base,
        brk_end: (brk_end + 0x1000) & !0xfff,
    })
}

/// Register the loaded segments as pages in a Proc (walk the VSpace pages by
/// re-mapping? We don't know which frames were used). Instead this loader is
/// paired with a variant that records pages: we rebuild via a page table scan
/// is not available, so we re-implement load_elf to record frames in a Proc.
fn load_elf_into(p: &mut Proc, image: &[u8], load_bias: Option<u64>) -> Option<Loaded> {
    if image.len() < 64 || &image[0..4] != b"\x7fELF" || image[4] != 2 { return None; }
    let e_type = rd16(image, 16);
    let e_entry = rd64(image, 24);
    let e_phoff = rd64(image, 32);
    let e_phent = rd16(image, 54);
    let e_phnum = rd16(image, 56);
    let mut bias = 0u64;
    if e_type == 3 { bias = load_bias.unwrap_or(0x6000_0000_0000); }
    let mut brk_end = 0u64;
    for i in 0..e_phnum {
        let o = e_phoff as usize + i as usize * e_phent as usize;
        if o + 56 > image.len() { break; }
        let p_type = rd32(image, o);
        if p_type != 1 { continue; }
        let p_flags = rd32(image, o + 4);
        let p_offset = rd64(image, o + 8);
        let p_vaddr = rd64(image, o + 16) + bias;
        let p_filesz = rd64(image, o + 32);
        let p_memsz = rd64(image, o + 40);
        let mut rights = P_READ | P_USER;
        if p_flags & 2 != 0 { rights |= P_WRITE; }
        let start = p_vaddr & !0xfff;
        let end = (p_vaddr + p_memsz + 0xfff) & !0xfff;
        if end > brk_end { brk_end = end; }
        let mut va = start;
        while va < end {
            let slot = map_fresh(p, va, rights)?;
            let f_lo = core::cmp::max(va, p_vaddr);
            let f_hi = core::cmp::min(va + 0x1000, p_vaddr + p_filesz);
            if f_hi > f_lo {
                let len = (f_hi - f_lo) as usize;
                let foff = (p_offset + (f_lo - p_vaddr)) as usize;
                if foff + len <= image.len() {
                    frame_write(slot, (f_lo - va) as usize, &image[foff..foff + len]);
                }
            }
            va += 0x1000;
        }
    }
    Some(Loaded {
        vspace: p.vspace,
        entry: e_entry.wrapping_add(bias),
        phdr: bias.wrapping_add(e_phoff),
        phent: e_phent, phnum: e_phnum, base: bias,
        brk_end: (brk_end + 0x1000) & !0xfff,
    })
}

/// Map a fresh stack region of `pages` pages ending at `top`, return base.
fn map_stack(p: &mut Proc, top: u64, pages: u64) -> Option<u64> {
    let base = top - pages * 0x1000;
    let mut va = base;
    while va < top {
        map_fresh(p, va, P_READ | P_WRITE | P_USER)?;
        va += 0x1000;
    }
    Some(base)
}

/// Create the guest task for a Proc: create TCB in its VSpace, bind trap frame
/// and handler, start it.
fn start_proc(p: &mut Proc, entry: u64, rsp: u64) -> bool {
    let tid = match e::create_task_in_vspace(p.vspace, entry, rsp, 0) { Some(t) => t, None => return false };
    p.tid = tid;
    if !e::set_trap_frame(tid, Some(p.tf_slot)) { return false; }
    let hn = unsafe { HANDLER_NOTIF };
    if !e::set_handler(tid, hn) { return false; }
    if p.fs_base != 0 { let _ = e::set_tls(tid, p.fs_base); }
    e::start_task(tid)
}

static mut HANDLER_NOTIF: usize = 0;
static mut NEXT_PID: u64 = 1;

/// Locate the guest ELF for execve: returns the rootfs index, or None to use
/// INIT_GUEST_ELF. Avoids cloning the whole ELF (the rootfs already owns it).
fn find_executable(path: &[u8]) -> Option<Option<usize>> {
    if let Some(i) = fs_find(path) {
        if !rootfs()[i].1.is_empty() { return Some(Some(i)); }
    }
    if path == INIT_PROG && !INIT_GUEST_ELF.is_empty() { return Some(None); }
    None
}
fn executable_bytes(which: Option<usize>) -> Vec<u8> {
    match which {
        Some(i) => rootfs()[i].1.clone(),
        None => INIT_GUEST_ELF.to_vec(),
    }
}

/// For a dynamically linked ELF (PT_INTERP), resolve the interpreter path.
fn elf_interp(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if d.len() < 64 || &d[0..4] != b"\x7fELF" || d[4] != 2 { return out; }
    let phoff = rd64(d, 32) as usize;
    let phent = rd16(d, 54) as usize;
    let phnum = rd16(d, 56) as usize;
    for i in 0..phnum {
        let o = phoff + i * phent;
        if o + 56 > d.len() { break; }
        if rd32(d, o) == 3 {
            let off = rd64(d, o + 8) as usize;
            let sz = rd64(d, o + 32) as usize;
            if off + sz <= d.len() {
                for &c in &d[off..off + sz] { if c == 0 { break; } out.push(c); }
            }
            break;
        }
    }
    out
}

/// Conservative guest environment. The kernel does not enable AVX state saving
/// yet (easy-os-kernel #14): the CPUID still advertises AVX2, so glibc's ifunc
/// selects AVX2 string routines that #UD inside the guest. GLIBC_TUNABLES makes
/// glibc's dynamic loader disable AVX/AVX2 ifuncs before they are used.
fn default_env(elf: &[u8]) -> Vec<Vec<u8>> {
    let mut env: Vec<Vec<u8>> = Vec::new();
    env.push(b"GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX2,-AVX".to_vec());
    env.push(b"PATH=/bin:/usr/bin".to_vec());
    env.push(b"HOME=/root".to_vec());
    env.push(b"TERM=dumb".to_vec());
    let _ = elf;
    env
}

/// Create a new process executing `path` with argv. Handles static ELF and
/// dynamic ELF (loads the PT_INTERP ld.so as the initial image and passes the
/// program as its argv[1]). Returns the new Proc (started).
fn spawn_exec(path: &[u8], argv: &[Vec<u8>]) -> Option<Proc> {
    let which = find_executable(path)?;
    let mut elf = executable_bytes(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    let mut used_ldso = false;
    let interp = elf_interp(&elf);
    if !interp.is_empty() {
        // Resolve the interpreter against the rootfs (Debian layout aliases).
        let mut ipath = interp.clone();
        let mut idx = fs_find(&ipath);
        if idx.is_none() {
            for cand in [b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice(),
                         b"/lib/ld-linux-x86-64.so.2".as_slice(),
                         b"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice()] {
                if let Some(i) = fs_find(cand) { idx = Some(i); ipath = cand.to_vec(); break; }
            }
        }
        if let Some(i) = idx {
            let ld = rootfs()[i].1.clone();
            let mut av: Vec<Vec<u8>> = Vec::new();
            av.push(ipath.clone());
            av.push(b"--library-path".to_vec());
            av.push(b"/lib/x86_64-linux-gnu".to_vec());
            av.push(path.to_vec());
            let mut it = args.iter();
            let _ = it.next(); // skip argv[0]
            for a in it { av.push(a.clone()); }
            args = av;
            elf = ld;
            used_ldso = true;
        }
    }
    let _ = used_ldso;

    let vspace = e::vspace_create()?;
    let tf_slot = e::frame_create()?;
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let mut p = Proc {
        pid, tid: 0, vspace, tf_slot, pages: BTreeMap::new(),
        brk_base: 0, brk_cur: 0, mmap_next: 0x7000_0000_0000, fs_base: 0,
        fds: BTreeMap::new(), exited: false, exit_code: 0, parent_pid: 0,
        argv0: if argv.is_empty() { path.to_vec() } else { argv[0].clone() },
        wait_for: None,
    };
    // stdin/stdout/stderr fds: console handled specially (fd 0/1/2 not in map)
    let loaded = load_elf_into(&mut p, &elf, None)?;
    p.brk_base = loaded.brk_end;
    p.brk_cur = loaded.brk_end;
    // stack: 64 pages (256 KiB) at top 0x80_2000_0000
    let stack_top = 0x80_2000_0000u64;
    map_stack(&mut p, stack_top, 64)?;
    let mut auxv: Vec<(u64, u64)> = Vec::new();
    auxv.push((6, 4096));             // AT_PAGESZ
    auxv.push((9, loaded.entry));     // AT_ENTRY
    auxv.push((3, loaded.phdr));      // AT_PHDR
    auxv.push((4, loaded.phent));     // AT_PHENT
    auxv.push((5, loaded.phnum));     // AT_PHNUM
    auxv.push((7, loaded.base));      // AT_BASE
    let envp = default_env(&elf);
    let rsp = build_initial_stack(&p, stack_top, &args, &envp, &auxv);
    if !start_proc(&mut p, loaded.entry, rsp) { return None; }
    Some(p)
}

// ===================== syscall dispatch =====================

struct SysCtx {
    p: *mut Proc,
}

fn set_ret(p: &mut Proc, w: &mut [u64; 52], v: i64) {
    w[R_RAX] = v as u64;
    let _ = p;
}


fn proc_read(p: &mut Proc, fd: i32, ptr: u64, len: usize) -> i64 {
    if fd == 0 {
        let st = stdin_buf();
        let n = core::cmp::min(len, st.len());
        let mut tmp = Vec::new(); tmp.extend_from_slice(&st[..n]);
        st.drain(..n);
        return gwrite(p, ptr, &tmp) as i64;
    }
    if let Some(fdinfo) = p.fds.get(&fd).copied() {
        if fdinfo.is_dev == 2 {
            let tmp = alloc::vec![0u8; len.min(4096)];
            return gwrite(p, ptr, &tmp) as i64;
        }
        if fdinfo.is_dev == 3 {
            let mut tmp = alloc::vec![0u8; len.min(4096)];
            let mut x = e::clock_millis() ^ 0x9e3779b97f4a7c15;
            for b in tmp.iter_mut() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; *b = x as u8; }
            return gwrite(p, ptr, &tmp) as i64;
        }
        if fdinfo.is_dev == 1 { return 0; }
        let rf = rootfs();
        let data = &rf[fdinfo.file].1;
        let n = core::cmp::min(len, data.len().saturating_sub(fdinfo.pos));
        let mut tmp = Vec::new(); tmp.extend_from_slice(&data[fdinfo.pos..fdinfo.pos + n]);
        let written = gwrite(p, ptr, &tmp);
        if let Some(f) = p.fds.get_mut(&fd) { f.pos += written; }
        return written as i64;
    }
    -9
}

fn proc_write(p: &mut Proc, fd: i32, ptr: u64, len: usize) -> i64 {
    let len = len.min(1 << 20);
    if fd == 1 || fd == 2 {
        // console: stream in 256-byte chunks without a big heap buffer
        let mut chunk = [0u8; 256];
        let mut done = 0usize;
        while done < len {
            let n = core::cmp::min(256, len - done);
            let got = gread(p, ptr + done as u64, &mut chunk[..n]);
            if got == 0 { break; }
            console(&chunk[..got]);
            done += got;
        }
        return done as i64;
    }
    let mut tmp = alloc::vec![0u8; len];
    let got = gread(p, ptr, &mut tmp);
    if let Some(fdinfo) = p.fds.get(&fd).copied() {
        if fdinfo.is_dev == 1 { return got as i64; }
        let rf = rootfs();
        let d = &mut rf[fdinfo.file].1;
        let end = fdinfo.pos + got;
        if end > d.len() { d.resize(end, 0); }
        d[fdinfo.pos..end].copy_from_slice(&tmp[..got]);
        if let Some(f) = p.fds.get_mut(&fd) { f.pos = end; }
        return got as i64;
    }
    -9
}

fn do_syscall(procs: &mut Vec<Proc>, pi: usize, nr: u64, a: [u64; 6], w: &mut [u64; 52]) -> Option<i64> {
    let p = &mut procs[pi];
    let mut ret: i64 = -38; // -ENOSYS
    match nr {
        0 => { // read(fd, buf, len)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            ret = proc_read(p, fd, ptr, len);
        }
        1 => { // write(fd, buf, len)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            ret = proc_write(p, fd, ptr, len);
        }
        2 | 257 => { // open / openat
            let (ptr, flags) = if nr == 2 { (a[0], a[1] as i32) } else { (a[1], a[2] as i32) };
            let path = gread_cstr(p, ptr, 256);
            match fs_open(&path, flags) {
                Ok(file) => {
                    let is_dir = fs_is_dir(&path);
                    let is_dev = if path == b"/dev/null" { 1 } else if path == b"/dev/zero" { 2 } else if path == b"/dev/urandom" { 3 } else { 0 };
                    // allocate lowest free fd >= 3
                    let mut fd = 3i32;
                    while p.fds.contains_key(&fd) { fd += 1; }
                    p.fds.insert(fd, Fd { file, pos: 0, is_dir, is_dev });
                    ret = fd as i64;
                }
                Err(e) => ret = e,
            }
        }
        3 => { // close
            let fd = a[0] as i32;
            if fd <= 2 { ret = 0; }
            else if p.fds.remove(&fd).is_some() { ret = 0; } else { ret = -9; }
        }
        8 => { // lseek(fd, off, whence)
            let fd = a[0] as i32; let off = a[1] as i64; let whence = a[2] as i32;
            if let Some(f) = p.fds.get_mut(&fd) {
                let sz = rootfs()[f.file].1.len() as i64;
                let np = match whence { 0 => off, 1 => f.pos as i64 + off, 2 => sz + off, _ => -22 };
                if np < 0 { ret = -22; } else { f.pos = np as usize; ret = np; }
            } else { ret = -9; }
        }
        17 => { // pread64(fd, buf, len, off)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize; let off = a[3] as usize;
            if let Some(f) = p.fds.get(&fd).copied() {
                let rf = rootfs();
                let data = &rf[f.file].1;
                let n = if off >= data.len() { 0 } else { core::cmp::min(len, data.len() - off) };
                let mut tmp = Vec::new(); tmp.extend_from_slice(&data[off..off + n]);
                ret = gwrite(p, ptr, &tmp) as i64;
            } else { ret = -9; }
        }
        18 => { // pwrite64
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize; let off = a[3] as usize;
            if let Some(f) = p.fds.get(&fd).copied() {
                let mut tmp = alloc::vec![0u8; len];
                let got = gread(p, ptr, &mut tmp);
                let rf = rootfs();
                let d = &mut rf[f.file].1;
                let end = off + got;
                if end > d.len() { d.resize(end, 0); }
                d[off..end].copy_from_slice(&tmp[..got]);
                ret = got as i64;
            } else { ret = -9; }
        }
        19 => { // readv(fd, iov, iovcnt)
            let fd = a[0] as i32; let iov = a[1]; let cnt = (a[2] as usize).min(64);
            let mut total = 0i64;
            for i in 0..cnt {
                let mut b = [0u8; 16];
                if gread(p, iov + (i * 16) as u64, &mut b) < 16 { break; }
                let base = rd64(&b, 0); let len = rd64(&b, 8) as usize;
                let sub = proc_read(p, fd, base, len);
                if sub <= 0 { if total == 0 { total = sub; } break; }
                total += sub;
                if (sub as usize) < len { break; }
            }
            ret = total;
        }
        20 => { // writev(fd, iov, iovcnt)
            let fd = a[0] as i32; let iov = a[1]; let cnt = (a[2] as usize).min(64);
            let mut total = 0i64;
            for i in 0..cnt {
                let mut b = [0u8; 16];
                if gread(p, iov + (i * 16) as u64, &mut b) < 16 { break; }
                let base = rd64(&b, 0); let len = rd64(&b, 8);
                let sub = proc_write(p, fd, base, len as usize);
                if sub <= 0 { if total == 0 { total = sub; } break; }
                total += sub;
            }
            ret = total;
        }
        4 | 5 | 6 | 262 => { // stat / fstat / lstat / newfstatat
            let mut st = [0u8; 144];
            let r = if nr == 5 {
                let fd = a[0] as i32;
                if fd <= 2 { stat_mode(&mut st, 0o010600, 0, 100 + fd as u64); Ok(()) } // FIFO (pipe), not a tty: matches the real serial/pipe stdout
                else if let Some(f) = p.fds.get(&fd).copied() { fs_fstat(f.file, &mut st) } else { Err(-9) }
            } else {
                let (ptr, outptr) = if nr == 262 { (a[1], a[2]) } else { (a[0], a[1]) };
                let path = gread_cstr(p, ptr, 256);
                match fs_stat(&path, &mut st) { Ok(()) => { gwrite(p, outptr, &st); Ok(()) } Err(e) => Err(e) }
            };
            ret = match r { Ok(()) => { if nr == 5 { gwrite(p, a[1], &st); } 0 } Err(e) => e };
        }
        9 => { // mmap(addr, len, prot, flags, fd, off)
            let addr = a[0]; let len = (a[1] + 0xfff) & !0xfff;
            let prot = a[2]; let flags = a[3]; let fd = a[4] as i32; let off = a[5];
            let fixed = flags & 0x10 != 0;
            let anon = (flags & 0x20 != 0) || fd < 0 || (fd as u32) == 0xffff_ffff;
            let base = if fixed && addr != 0 { addr & !0xfff } else {
                let b = p.mmap_next;
                p.mmap_next = (b + len + 0x1000) & !0xfff;
                b
            };
            let mut rights = P_READ | P_USER;
            if prot & 2 != 0 { rights |= P_WRITE; }
            let mut ok = true;
            let mut va = base;
            if anon {
                while va < base + len {
                    if map_fresh(p, va, rights).is_none() { ok = false; break; }
                    va += 0x1000;
                }
                ret = if ok { base as i64 } else { -12 };
            } else {
                // file-backed: read bytes from the rootfs file into fresh frames
                let file = match p.fds.get(&fd).copied() { Some(f) => f.file, None => { ret = -9; return Some(ret); } };
                let rf = rootfs();
                let data = &rf[file].1;
                while va < base + len {
                    let slot = match map_fresh(p, va, rights) { Some(s) => s, None => { ok = false; break; } };
                    let foff = off as usize + (va - base) as usize;
                    if foff < data.len() {
                        let n = core::cmp::min(0x1000, data.len() - foff);
                        frame_write(slot, 0, &data[foff..foff + n]);
                    }
                    va += 0x1000;
                }
                ret = if ok { base as i64 } else { -12 };
            }
        }
        10 => { // mprotect(addr, len, prot)
            let addr = a[0] & !0xfff; let len = (a[1] + 0xfff) & !0xfff; let prot = a[2];
            let mut rights = P_READ | P_USER;
            if prot & 2 != 0 { rights |= P_WRITE; }
            let mut va = addr;
            while va < addr + len {
                if p.pages.contains_key(&va) {
                    let _ = e::vspace_protect(p.vspace, va, rights);
                } else if prot & 7 != 0 {
                    let _ = map_fresh(p, va, rights);
                }
                va += 0x1000;
            }
            ret = 0;
        }
        11 => { // munmap(addr, len)
            let addr = a[0] & !0xfff; let len = (a[1] + 0xfff) & !0xfff;
            let mut va = addr;
            while va < addr + len {
                let _ = e::vspace_unmap_va(p.vspace, va);
                p.pages.remove(&va);
                va += 0x1000;
            }
            ret = 0;
        }
        12 => { // brk(nva)
            let nva = a[0];
            if nva == 0 { ret = p.brk_cur as i64; }
            else if nva <= p.brk_cur { p.brk_cur = nva; ret = nva as i64; }
            else {
                let from = (p.brk_cur + 0xfff) & !0xfff;
                let to = (nva + 0xfff) & !0xfff;
                let mut va = from;
                let mut ok = true;
                while va < to {
                    if map_fresh(p, va, P_READ | P_WRITE | P_USER).is_none() { ok = false; break; }
                    va += 0x1000;
                }
                if ok { p.brk_cur = nva; ret = nva as i64; } else { ret = p.brk_cur as i64; }
            }
        }
        21 => { // access(path, mode)
            let path = gread_cstr(p, a[0], 256);
            let mut st = [0u8; 144];
            ret = match fs_stat(&path, &mut st) { Ok(()) => 0, Err(e) => e };
        }
        24 => { ret = 0; } // sched_yield
        28 => { ret = 0; } // madvise
        32 => { // dup
            let old = a[0] as i32;
            if let Some(f) = p.fds.get(&old).copied() {
                let mut fd = 3i32; while p.fds.contains_key(&fd) { fd += 1; }
                p.fds.insert(fd, f); ret = fd as i64;
            } else { ret = -9; }
        }
        33 => { // dup2
            let old = a[0] as i32; let new = a[1] as i32;
            if old == new { ret = new as i64; }
            else if let Some(f) = p.fds.get(&old).copied() {
                p.fds.insert(new, f); ret = new as i64;
            } else if old <= 2 { ret = new as i64; } else { ret = -9; }
        }
        39 => { ret = p.pid as i64; } // getpid
        102 => { ret = 0; } // getuid
        104 => { ret = 0; } // getgid
        107 => { ret = 0; } // geteuid
        108 => { ret = 0; } // getegid
        105 | 106 | 116 | 117 => { ret = 0; } // setuid/setgid/setgroups/getgroups
        110 => { ret = p.parent_pid as i64; } // getppid
        186 => { ret = p.tid as i64; } // gettid
        218 => { ret = p.tid as i64; } // set_tid_address
        273 => { ret = 0; } // set_robust_list
        63 => { // uname
            let ptr = a[0];
            if ptr != 0 {
                let mut b = [0u8; 390];
                let put = |b: &mut [u8; 390], off: usize, s: &[u8]| {
                    let n = s.len().min(64); b[off..off+n].copy_from_slice(&s[..n]);
                };
                put(&mut b, 0, b"Linux"); put(&mut b, 65, b"easyos"); put(&mut b, 130, b"6.1.0");
                put(&mut b, 195, b"#1 SMP"); put(&mut b, 260, b"x86_64"); put(&mut b, 325, b"(none)");
                gwrite(p, ptr, &b);
            }
            ret = 0;
        }
        79 => { // getcwd
            let ptr = a[0]; let size = a[1] as usize;
            if ptr != 0 && size >= 2 { gwrite(p, ptr, b"/\0"); ret = ptr as i64; } else { ret = -22; }
        }
        80 => { ret = 0; } // chdir
        83 => { // mkdir
            let path = gread_cstr(p, a[0], 256);
            if fs_is_dir(&path) { ret = -17; }
            else {
                let rf = rootfs();
                let pth = path.clone();
                let mut exists = false;
                for (q, _) in rf.iter() { if q.as_slice() == pth.as_slice() { exists = true; break; } }
                if exists { ret = -17; } else { dirs().push(pth); ret = 0; }
            }
        }
        87 => { // unlink
            let path = gread_cstr(p, a[0], 256);
            let rf = rootfs();
            if let Some(i) = fs_find(&path) {
                rf[i].1.clear();
                // remove entry
                rf.remove(i);
                ret = 0;
            } else { ret = -2; }
        }
        96 => { // gettimeofday
            let tv = a[0];
            if tv != 0 {
                let ms = mono_ms();
                let sec = 1704067200u64 + ms / 1000;
                let usec = (ms % 1000) * 1000;
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&sec.to_le_bytes());
                b[8..16].copy_from_slice(&usec.to_le_bytes());
                gwrite(p, tv, &b);
            }
            ret = 0;
        }
        97 => { // getrlimit
            if a[1] != 0 { let v = 64u64 * 1024 * 1024; gwrite(p, a[1], &v.to_le_bytes()); gwrite(p, a[1] + 8, &v.to_le_bytes()); }
            ret = 0;
        }
        201 => { // time
            let sec = 1704067200u64 + mono_ms() / 1000;
            if a[0] != 0 { gwrite(p, a[0], &sec.to_le_bytes()); }
            ret = sec as i64;
        }
        228 => { // clock_gettime
            let ts = a[1];
            if ts != 0 {
                let ms = mono_ms();
                let sec = 1704067200u64 + ms / 1000;
                let nsec = (ms % 1000) * 1_000_000;
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&sec.to_le_bytes());
                b[8..16].copy_from_slice(&nsec.to_le_bytes());
                gwrite(p, ts, &b);
            }
            ret = 0;
        }
        158 => { // arch_prctl
            match a[0] {
                0x1002 => { // SET_FS
                    p.fs_base = a[1];
                    let _ = e::set_tls(p.tid, a[1]);
                    ret = 0;
                }
                0x1003 => { // GET_FS: read the live TLS base from the kernel
                    let base = e::get_tls(p.tid).unwrap_or(p.fs_base);
                    if a[1] != 0 { gwrite(p, a[1], &base.to_le_bytes()); }
                    ret = 0;
                }
                _ => { ret = -22; }
            }
        }
        131 => { ret = 0; } // sigaltstack
        14 => { ret = 0; } // rt_sigprocmask
        13 => { ret = 0; } // rt_sigaction
        200 => { ret = 0; } // tkill
        130 => { e::sleep(5); ret = -4; } // rt_sigsuspend
        34 => { ret = 0; } // pause
        334 => { ret = -38; } // rseq ENOSYS
        204 => { // sched_getaffinity
            let ptr = a[2]; let len = a[1] as usize;
            if ptr != 0 && len > 0 {
                let mut m = [0u8; 16]; m[0] = 1;
                gwrite(p, ptr, &m[..len.min(16)]);
            }
            ret = 8;
        }
        302 => { // prlimit64
            let oldp = a[3];
            if oldp != 0 {
                let res = a[1];
                let v: u64 = if res == 3 { 64 * 1024 * 1024 } else { 0x7fff_ffff_ffff_ffff };
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&v.to_le_bytes());
                b[8..16].copy_from_slice(&v.to_le_bytes());
                gwrite(p, oldp, &b);
            }
            ret = 0;
        }
        318 => { // getrandom
            let ptr = a[0]; let len = (a[1] as usize).min(256);
            let mut b = [0u8; 256];
            let mut x: u64 = 0x9e3779b97f4a7c15u64 ^ p.tid as u64 ^ e::clock_millis();
            for i in 0..len { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[i] = x as u8; }
            if len > 0 { gwrite(p, ptr, &b[..len]); }
            ret = len as i64;
        }
        7 | 271 => { // poll / ppoll
            let fds_ptr = a[0]; let nfds = (a[1] as usize).min(256);
            let mut out = alloc::vec![0u8; nfds * 8];
            gread(p, fds_ptr, &mut out);
            let mut ready = 0i64;
            for i in 0..nfds {
                let o = i * 8;
                let fd = i32::from_le_bytes([out[o],out[o+1],out[o+2],out[o+3]]);
                if fd < 0 { continue; }
                let events = u16::from_le_bytes([out[o+4],out[o+5]]);
                let mut rev = 0u16;
                if fd == 0 {
                    if !stdin_buf().is_empty() && events & 1 != 0 { rev = 1; }
                } else if events & 0x005 != 0 {
                    rev = events & 0x005;
                }
                out[o+6..o+8].copy_from_slice(&rev.to_le_bytes());
                if rev != 0 { ready += 1; }
            }
            if ready == 0 && a[2] != 0 { e::sleep(2); }
            gwrite(p, fds_ptr, &out);
            ret = ready;
        }
        16 => { // ioctl: stdout/stderr/stdin are NOT ttys here -> ENOTTY for
            // terminal queries (TCGETS 0x5401, TCSETS 0x5402, TIOCGWINSZ 0x5413,
            // TIOCSPGRP 0x5410, FIONREAD 0x541B, etc). Returning success with an
            // uninitialised buffer makes programs (jq, glibc isatty) think they
            // are on a tty and block or misbehave.
            let req = a[1];
            // fd 0/1/2 are a serial/pipe console, never a tty: answer ENOTTY for
            // the whole tty/termios ioctl family (TCGETS 0x5401, TCSETS, TCGETS2
            // 0x802c542a, TIOCGWINSZ 0x5413, FIONREAD, TIOCGPGRP, ...). glibc's
            // isatty() uses TCGETS2 on modern systems; missing it makes programs
            // (jq) think stdout is a tty and then block reading stdin.
            let is_tty_req = (req >= 0x5400 && req <= 0x54ff) || (req & 0xffff_f000) == 0x802c_5000;
            if a[0] <= 2 && is_tty_req {
                ret = -25; // ENOTTY
            } else {
                ret = 0;
            }
        }
        72 => { // fcntl
            match a[1] {
                1 | 2 => { ret = 0; }
                3 | 4 => { ret = 0x800; }
                _ => { ret = 0; }
            }
        }
        202 => { // futex
            let op = a[1] & 0x7f;
            if op == 0 {
                let mut b = [0u8; 4];
                gread(p, a[0], &mut b);
                let cur = u32::from_le_bytes(b);
                if cur != a[2] as u32 { ret = -11; } else { ret = 0; }
            } else { ret = 0; }
        }
        56 => { // clone(flags, stack, ptid, ctid, tls)
            // Only fork-like clone (no CLONE_VM) is supported for now: create a
            // child process by copying pages. Threads (CLONE_VM) return ENOSYS.
            let flags = a[0];
            if flags & 0x100 != 0 { ret = -38; }
            else {
                // handled below in do_fork path: set up via helper after match
                ret = -38;
            }
        }
        57 | 58 => { // fork / vfork
            ret = -38; // handled by outer loop (needs mutable procs)
        }
        59 => { // execve
            let path = gread_cstr(p, a[0], 256);
            let mut argv: Vec<Vec<u8>> = Vec::new();
            if a[1] != 0 {
                for i in 0..64u64 {
                    let mut pb = [0u8; 8];
                    if gread(p, a[1] + i * 8, &mut pb) < 8 { break; }
                    let pp = rd64(&pb, 0);
                    if pp == 0 { break; }
                    argv.push(gread_cstr(p, pp, 512));
                }
            }
            // Load the new image into the same process's VSpace: unmap all pages,
            // load ELF, build stack, restart the TCB at the new entry.
            match exec_into(p, &path, &argv) {
                Ok((entry, rsp)) => {
                    // Update the trap frame: when the syscall returns, jump to entry.
                    w[R_RAX] = 0;
                    w[R_RIP] = entry;
                    w[R_RSP] = rsp;
                    // wipe other registers
                    for i in 0..16 { if i != R_RAX { w[i] = 0; } }
                    // the caller (outer loop) will write back w and resume
                    ret = 0;
                }
                Err(e) => { ret = e; }
            }
        }
        60 | 231 => { // exit / exit_group
            p.exited = true;
            p.exit_code = a[0] as i32;
            ret = 0;
        }
        61 => { // wait4(pid, status*, options, rusage*)
            // handled by outer loop (needs to see child processes)
            ret = -38;
        }
        _ => { ret = -38; }
    }
    Some(ret)
}

/// execve into an existing Proc: unmap all pages, load the ELF, build stack.
fn exec_into(p: &mut Proc, path: &[u8], argv: &[Vec<u8>]) -> Result<(u64, u64), i64> {
    let which = find_executable(path).ok_or(-2i64)?;
    let mut elf = executable_bytes(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    if args.is_empty() { args.push(path.to_vec()); }
    let interp = elf_interp(&elf);
    if !interp.is_empty() {
        let mut ipath = interp.clone();
        let mut idx = fs_find(&ipath);
        if idx.is_none() {
            for cand in [b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice(),
                         b"/lib/ld-linux-x86-64.so.2".as_slice(),
                         b"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice()] {
                if let Some(i) = fs_find(cand) { idx = Some(i); ipath = cand.to_vec(); break; }
            }
        }
        if let Some(i) = idx {
            let ld = rootfs()[i].1.clone();
            let mut av: Vec<Vec<u8>> = Vec::new();
            av.push(ipath.clone());
            av.push(b"--library-path".to_vec());
            av.push(b"/lib/x86_64-linux-gnu".to_vec());
            av.push(path.to_vec());
            for a in args.iter().skip(1) { av.push(a.clone()); }
            args = av;
            elf = ld;
        }
    }
    // unmap all existing pages
    let old: Vec<u64> = p.pages.keys().copied().collect();
    for va in old {
        let _ = e::vspace_unmap_va(p.vspace, va);
        p.pages.remove(&va);
    }
    let loaded = load_elf_into(p, &elf, None).ok_or(-12i64)?;
    p.brk_base = loaded.brk_end;
    p.brk_cur = loaded.brk_end;
    let stack_top = 0x80_2000_0000u64;
    map_stack(p, stack_top, 64).ok_or(-12i64)?;
    let mut auxv: Vec<(u64, u64)> = Vec::new();
    auxv.push((6, 4096));
    auxv.push((9, loaded.entry));
    auxv.push((3, loaded.phdr));
    auxv.push((4, loaded.phent));
    auxv.push((5, loaded.phnum));
    auxv.push((7, loaded.base));
    let envp = default_env(&elf);
    let rsp = build_initial_stack(p, stack_top, &args, &envp, &auxv);
    p.argv0 = args.first().cloned().unwrap_or_default();
    Ok((loaded.entry, rsp))
}

fn main() -> ! {
    console(b"[lsrv] linux server up\n");
    // handler notification
    let notif = match e::create_notification(e::CAP_RECV | e::CAP_GRANT) {
        Some(n) => n, None => { console(b"[lsrv] notif fail\n"); e::exit(1) }
    };
    unsafe { HANDLER_NOTIF = notif; }

    // Initial argv from build config.
    let mut argv: Vec<Vec<u8>> = Vec::new();
    if !INIT_ARGV.is_empty() {
        for part in INIT_ARGV.split(|&c| c == 0) {
            if !part.is_empty() { argv.push(part.to_vec()); }
        }
    }
    if argv.is_empty() { argv.push(INIT_PROG.to_vec()); }
    let mut procs: Vec<Proc> = Vec::new();
    let mut init = match spawn_exec(INIT_PROG, &argv) {
        Some(p) => p,
        None => { console(b"[lsrv] spawn init fail\n"); e::exit(2) }
    };
    init.parent_pid = 0;
    procs.push(init);

    let mut rr: usize = 0;
    loop {
        // Reap/wake: for each blocked waiter whose child has exited, complete
        // wait4. Iterate by re-scanning after every removal: removing the child
        // shifts indices, and a fixed `0..len` range would index past the end
        // (panicking the server task).
        loop {
            let mut woken = false;
            'scan: for i in 0..procs.len() {
                if procs[i].exited { continue; }
                if let Some((want, st_ptr)) = procs[i].wait_for {
                    let mut target: Option<usize> = None;
                    for (j, cp) in procs.iter().enumerate() {
                        if j == i { continue; }
                        if cp.parent_pid != procs[i].pid { continue; }
                        if want > 0 && cp.pid != want as u64 { continue; }
                        if cp.exited { target = Some(j); break; }
                    }
                    if let Some(j) = target {
                        let code = procs[j].exit_code;
                        let pid = procs[j].pid;
                        let mut w = tf_load(&procs[i]);
                        if st_ptr != 0 {
                            let st = ((code as u32) & 0xff) << 8;
                            gwrite(&procs[i], st_ptr, &st.to_le_bytes());
                        }
                        w[R_RAX] = pid;
                        tf_store(&procs[i], &w);
                        let tid = procs[i].tid;
                        procs[i].wait_for = None;
                        let _ = e::resume_task(tid);
                        procs.remove(j);
                        woken = true;
                        break 'scan;
                    }
                }
            }
            if !woken { break; }
        }
        // Pick a parked, non-blocked process (round-robin).
        let mut found: Option<usize> = None;
        let n = procs.len();
        for k in 0..n {
            let i = (rr + k) % n;
            if procs[i].exited || procs[i].wait_for.is_some() { continue; }
            let st = e::task_state(procs[i].tid);
            if st == 6 || st == 4 { found = Some(i); rr = (i + 1) % n; break; }
        }
        if found.is_none() {
            // Nothing parked: consume any pending notification bits, check
            // whether any guest is still alive, and ALWAYS yield so a running
            // guest reaches its next trap. (If a notification bit stays pending,
            // skipping the yield would busy-spin the server and starve the guest.)
            let _ = e::notify_try(notif);
            let mut running = false;
            for p in procs.iter() {
                if p.exited { continue; }
                let st = e::task_state(p.tid);
                if st != 3 && st != 0 { running = true; }
            }
            if !running {
                console(b"[lsrv] all guests exited\n");
                e::exit(0);
            }
            e::yield_now();
            continue;
        }
        let pi = found.unwrap();
        let st = e::task_state(procs[pi].tid);
        if st == 4 {
            let faddr = { let w = tf_load(&procs[pi]); w[e::TF_FAULT_ADDR] };
            let page = faddr & !0xfff;
            if procs[pi].pages.contains_key(&page) {
                let _ = e::task_kill(procs[pi].tid);
                procs[pi].exited = true;
                procs[pi].exit_code = -11; // SIGSEGV-like
                continue;
            }
            if map_fresh(&mut procs[pi], page, P_READ | P_WRITE | P_USER).is_none() {
                let _ = e::task_kill(procs[pi].tid);
                procs[pi].exited = true;
                continue;
            }
            let _ = e::resume_task(procs[pi].tid);
            continue;
        }
        let mut w = tf_load(&procs[pi]);
        let event = w[e::TF_EVENT];
        if event != e::TF_EVENT_SYSCALL {
            let _ = e::resume_task(procs[pi].tid);
            continue;
        }
        let nr = w[R_RAX];
        let a = [w[R_RDI], w[R_RSI], w[R_RDX], w[R_R10], w[R_R8], w[R_R9]];

        if nr == 60 || nr == 231 { // exit / exit_group
            procs[pi].exited = true;
            procs[pi].exit_code = a[0] as i32;
            let _ = e::task_kill(procs[pi].tid);
            continue;
        }
        if nr == 61 { // wait4
            let want = a[0] as i64;
            let st_ptr = a[1];
            let mut target: Option<usize> = None;
            for (j, cp) in procs.iter().enumerate() {
                if j == pi { continue; }
                if cp.parent_pid != procs[pi].pid { continue; }
                if want > 0 && cp.pid != want as u64 { continue; }
                if cp.exited { target = Some(j); break; }
            }
            if let Some(j) = target {
                let code = procs[j].exit_code;
                let pid = procs[j].pid;
                if st_ptr != 0 {
                    let st = ((code as u32) & 0xff) << 8;
                    gwrite(&procs[pi], st_ptr, &st.to_le_bytes());
                }
                w[R_RAX] = pid;
                tf_store(&procs[pi], &w);
                let tid = procs[pi].tid;
                procs.remove(j);
                let pi2 = if j < pi { pi - 1 } else { pi };
                let _ = e::resume_task(procs[pi2].tid);
            } else {
                // block the parent until a child exits
                procs[pi].wait_for = Some((want, st_ptr));
            }
            continue;
        }
        if nr == 57 || nr == 58 || nr == 56 {
            let flags = if nr == 56 { a[0] } else { 0x11 };
            if nr == 56 && flags & 0x100 != 0 {
                w[R_RAX] = (-38i64) as u64;
                tf_store(&procs[pi], &w);
                let _ = e::resume_task(procs[pi].tid);
                continue;
            }
            match do_fork(&procs, pi, &w) {
                Some(child) => {
                    let child_pid = child.pid;
                    procs.push(child);
                    w[R_RAX] = child_pid;
                    tf_store(&procs[pi], &w);
                    let _ = e::resume_task(procs[pi].tid);
                }
                None => {
                    w[R_RAX] = (-11i64) as u64;
                    tf_store(&procs[pi], &w);
                    let _ = e::resume_task(procs[pi].tid);
                }
            }
            continue;
        }

        let ret = do_syscall(&mut procs, pi, nr, a, &mut w);
        if let Some(v) = ret {
            w[R_RAX] = v as u64;
            tf_store(&procs[pi], &w);
            let _ = e::resume_task(procs[pi].tid);
        }
    }
}

/// Fork a process: create a new VSpace, copy every page, create a TCB with the
/// parent's full register state (via the initial-stack trampoline).
fn do_fork(procs: &[Proc], pi: usize, parent_w: &[u64; 52]) -> Option<Proc> {
    let parent = &procs[pi];
    let vspace = e::vspace_create()?;
    let tf_slot = e::frame_create()?;
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let mut child = Proc {
        pid, tid: 0, vspace, tf_slot, pages: BTreeMap::new(),
        brk_base: parent.brk_base, brk_cur: parent.brk_cur, mmap_next: parent.mmap_next,
        fs_base: parent.fs_base, fds: parent.fds.clone(), exited: false, exit_code: 0,
        parent_pid: parent.pid, argv0: parent.argv0.clone(), wait_for: None,
    };
    for (&va, &slot) in parent.pages.iter() {
        let nslot = e::frame_create()?;
        if !e::vspace_map_rights(vspace, nslot, va, P_READ | P_WRITE | P_USER) { return None; }
        // copy the page content
        let mut tmp = [0u8; 4096];
        frame_read(slot, 0, &mut tmp);
        frame_write(nslot, 0, &tmp);
        child.pages.insert(va, nslot);
    }
    // Child starts from its shared trap-frame page: the kernel's task_bootstrap
    // loads the full register frame (enter_user_frame) when RIP != 0.
    let mut w = [0u64; 52];
    w[R_R15] = parent_w[R_R15]; w[R_R14] = parent_w[R_R14]; w[R_R13] = parent_w[R_R13];
    w[R_R12] = parent_w[R_R12]; w[R_R11] = parent_w[R_R11]; w[R_R10] = parent_w[R_R10];
    w[R_R9] = parent_w[R_R9]; w[R_R8] = parent_w[R_R8]; w[R_RBP] = parent_w[R_RBP];
    w[R_RDI] = parent_w[R_RDI]; w[R_RSI] = parent_w[R_RSI]; w[R_RDX] = parent_w[R_RDX];
    w[R_RCX] = parent_w[R_RCX]; w[R_RBX] = parent_w[R_RBX];
    w[R_RAX] = 0; // child sees fork() == 0
    w[R_RIP] = parent_w[R_RIP];
    w[R_RFLAGS] = parent_w[R_RFLAGS];
    w[R_RSP] = parent_w[R_RSP];
    tf_store(&child, &w);

    // create the child TCB in the new VSpace; the bound trap frame supplies the
    // full initial register set.
    let tid = e::create_task_in_vspace(child.vspace, parent_w[R_RIP], parent_w[R_RSP], 0)?;
    child.tid = tid;
    if !e::set_trap_frame(tid, Some(child.tf_slot)) { return None; }
    if !e::set_handler(tid, unsafe { HANDLER_NOTIF }) { return None; }
    if child.fs_base != 0 { let _ = e::set_tls(tid, child.fs_base); }
    if !e::start_task(tid) { return None; }
    Some(child)
}

e::easy_entry!(main);
