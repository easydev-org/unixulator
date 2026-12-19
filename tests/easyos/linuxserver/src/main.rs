//! linuxserver — a user-space Linux ABI kernel server on easyos (route B).
//!
//! The server owns the Linux kernel state (processes, address spaces, VFS/fds,
//! ELF loading, mmap/brk, syscall semantics) in ring 3 and uses only the
//! microkernel's mechanism primitives (seL4 model):
//!   * TCB_CREATE / TCB_SET_FAULT_ENDPOINT / TCB_SET_DELEGATE / TCB_SET_TLS /
//!     TCB_READ_REGS / TCB_WRITE_REGS / TCB_SAVE_CALLER / TCB_TASK_START:
//!     every guest syscall and fault is delivered as a one-shot Call on the
//!     server's fault endpoint (message [kind, addr, rip, err], badge = tid);
//!     the server edits the TCB register context and resumes with SYS_REPLY
//!     (or a saved Reply capability for deferred replies such as wait4),
//!   * VSPACE_MAP / VSPACE_UNMAP / VSPACE_PROTECT / UNTYPED_RETYPE(Frame|VSpace)
//!     / FRAME_MAP / FRAME_UNMAP / CAP_DELETE.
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
/// Kernel map::EXEC (bit 3). All mappings are NX by default since kernel
/// bdd0e10; executable pages must request this bit explicitly.
const P_EXEC: u8 = 8;

// ---- embedded rootfs + init config (build.rs) ----
include!(concat!(env!("OUT_DIR"), "/lsrv_embed.rs"));

static mut ROOTFS: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
static mut VDSO_IMAGE: Option<Vec<u8>> = None;
/// Guest-side fast path library (LD_PRELOAD): answers getpid/getuid/... from a
/// read-only info page the server maps into every guest (Wine's "keep the
/// server out of the hot path").
static mut FASTLIB_IMAGE: Option<Vec<u8>> = None;
fn fastlib_image() -> &'static [u8] {
    unsafe {
        if FASTLIB_IMAGE.is_none() { FASTLIB_IMAGE = Some(FASTLIB_ELF.to_vec()); }
        FASTLIB_IMAGE.as_ref().unwrap().as_slice()
    }
}
const EASYINFO_VA: u64 = 0x7f00_0000_1000;
const FASTLIB_GUEST_PATH: &[u8] = b"/lib/x86_64-linux-gnu/libeasyfast.so";
fn vdso_image() -> &'static [u8] {
    unsafe {
        if VDSO_IMAGE.is_none() {
            let img = if VDSO_ELF.is_empty() { None } else { Some(VDSO_ELF.to_vec()) };
            VDSO_IMAGE = Some(img.unwrap_or_default());
        }
        VDSO_IMAGE.as_ref().unwrap().as_slice()
    }
}

/// Map the read-only identity page at EASYINFO_VA and fill it. Returns true on
/// success (base-linux returns false: its guest monitor uses its own info page).
fn map_info_page(p: &mut Proc) -> bool {
    #[cfg(target_os = "linux")]
    { let _ = p; return false; }
    #[allow(unreachable_code)]
    {
        if map_fresh_page(p, EASYINFO_VA, P_READ | P_USER).is_none() { return false; }
        let mut info = [0u64; 16];
        info[0] = 0x45415359494e464f; // "EASYINFO"
        info[1] = p.pid;              // pid
        info[2] = p.parent_pid;       // ppid
        info[3] = 0;                  // uid
        info[4] = 0;                  // gid
        info[5] = 0;                  // euid
        info[6] = 0;                  // egid
        info[7] = p.pid;              // tid
        info[8] = 4096;               // pagesize
        info[9] = 1;                  // ncpu
        let mut b = [0u8; 128];
        for i in 0..16 { b[i*8..i*8+8].copy_from_slice(&info[i].to_le_bytes()); }
        gwrite(p, EASYINFO_VA, &b);
        true
    }
}

/// Map the vDSO image into the process at VDSO_BASE (a fixed high VA, 16 pages
/// reserved for the ELF's segments) and return the base VA, or 0 if no image.
const VDSO_BASE: u64 = 0x7f00_0000_0000;
const VDSO_PAGES: u64 = 8;
fn map_vdso(p: &mut Proc) -> u64 {
    #[cfg(target_os = "linux")]
    { let _ = p; return 0; }
    #[allow(unreachable_code)]
    let img = vdso_image();
    if img.len() < 64 || &img[0..4] != b"\x7fELF" || img[4] != 2 { return 0; }
    // Map VDSO_PAGES zero pages at VDSO_BASE; copy each PT_LOAD segment in.
    // vDSO pages are mapped RWX: a self-relocating static glibc (static-pie)
    // adjusts the vDSO's dynamic section (RW segment) at startup, and the
    // RELRO/GNU_RELRO mprotect then makes it read-only.
    let mut slots = [0usize; VDSO_PAGES as usize];
    let mut objs = [0u64; VDSO_PAGES as usize];
    for i in 0..VDSO_PAGES as usize {
        let (slot, objid) = match alloc_frame_zeroed() { Some(x) => x, None => return 0 };
        slots[i] = slot; objs[i] = objid;
    }
    let rwx = P_READ | P_WRITE | P_USER | P_EXEC;
    if e::vspace_map_range(p.vspace, &slots[..VDSO_PAGES as usize], VDSO_BASE, rwx) != VDSO_PAGES {
        for i in 0..VDSO_PAGES as usize { let _ = e::vspace_map_rights(p.vspace, slots[i], VDSO_BASE + i as u64 * 0x1000, rwx); }
    }
    for i in 0..VDSO_PAGES as usize {
        p.pages.insert(VDSO_BASE + i as u64 * 0x1000, Page { slot: slots[i], objid: 0, cow: false });
    }
    let e_phoff = rd64(img, 32) as usize;
    let e_phent = rd16(img, 54) as usize;
    let e_phnum = rd16(img, 56) as usize;
    for i in 0..e_phnum {
        let o = e_phoff + i * e_phent;
        if o + 56 > img.len() { break; }
        if rd32(img, o) != 1 { continue; } // PT_LOAD
        let p_offset = rd64(img, o + 8) as usize;
        let p_vaddr = rd64(img, o + 16);
        let p_filesz = rd64(img, o + 32) as usize;
        let p_memsz = rd64(img, o + 40) as usize;
        if p_filesz > 0 {
            // copy into guest pages
            let mut done = 0usize;
            while done < p_filesz {
                let cur = p_vaddr + done as u64;
                let page = VDSO_BASE + (cur & !0xfff);
                let off = (cur & 0xfff) as usize;
                let chunk = core::cmp::min(0x1000 - off, p_filesz - done);
                if let Some(pg) = p.pages.get(&page).copied() {
                    let src_off = p_offset + done;
                    if src_off + chunk <= img.len() {
                        frame_write(pg.slot, off, &img[src_off..src_off + chunk]);
                    }
                }
                done += chunk;
            }
        }
        let _ = p_memsz;
    }
    p.vdso_base = VDSO_BASE;
    VDSO_BASE
}

static mut DIRS: Option<Vec<Vec<u8>>> = None;
static mut STDIN: Option<Vec<u8>> = None;

fn rootfs() -> &'static mut Vec<(Vec<u8>, Vec<u8>)> {
    unsafe {
        if ROOTFS.is_none() {
            let mut v: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for (p, d) in ROOTFS_FILES.iter() { v.push((p.to_vec(), d.to_vec())); }
            if !FASTLIB_ELF.is_empty() { v.push((FASTLIB_GUEST_PATH.to_vec(), FASTLIB_ELF.to_vec())); }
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
/// Monotonic nanoseconds: on easyos use the kernel clock page's TSC-interpolated
/// ns field (easyrt::clock_ns), so guest clock_gettime is no longer quantised
/// to the 100 Hz tick; on base-linux clock_ns() maps to clock_gettime.
fn mono_ns() -> u64 { e::clock_ns() }

fn mono_ms() -> u64 {
    return mono_ns() / 1_000_000;
    #[allow(unreachable_code)]
    {
    // On easyos the kernel maps its read-only clock page at 0x80_2000_0000.
    // On base-linux there is no clock page; easyrt::clock_millis() already
    // returns monotonic milliseconds via clock_gettime.
    #[cfg(all(target_arch = "x86_64", not(target_os = "linux")))]
    unsafe {
        let base = 0x80_2000_0000u64;
        let hz = core::ptr::read_volatile((base + 16) as *const u64);
        let ticks = core::ptr::read_volatile((base + 8) as *const u64);
        if hz != 0 { return ticks * 1000 / hz; }
    }
    e::clock_millis()
    }
}

// ---- little-endian helpers ----
fn rd16(d: &[u8], o: usize) -> u64 { u16::from_le_bytes([d[o], d[o+1]]) as u64 }
fn rd32(d: &[u8], o: usize) -> u64 { u32::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3]]) as u64 }
fn rd64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3],d[o+4],d[o+5],d[o+6],d[o+7]])
}

/// Persistent Frame -> server VA cache.
///
/// The kernel maps a Frame into the server at a VA derived from (frame object
/// id % 256), so once >256 Frames are alive two Frames share a VA. A raw
/// FRAME_MAP over an existing PTE does NOT invalidate the server's TLB, which
/// would silently keep reading the old Frame. On a VA collision we drop the new
/// mapping with FRAME_UNMAP (clears the PTE and invlpg's the VA), then map
/// again now that the stale TLB entry is gone. Keeping mappings cached avoids
/// the two microkernel syscalls per guest-memory page access.
static mut F_SLOT_VA: Option<Vec<usize>> = None;        // slot -> VA (0 = none), O(1) hit
static mut F_VA_OWNER: Option<BTreeMap<usize, usize>> = None; // VA -> owner slot (miss path only)
const F_SLOT_CAP: usize = 1 << 20; // 1M slots (a server maps at most ~64k Frames)

fn fmap_init() {
    unsafe {
        if F_SLOT_VA.is_none() { F_SLOT_VA = Some(alloc::vec![0usize; F_SLOT_CAP]); }
        if F_VA_OWNER.is_none() { F_VA_OWNER = Some(BTreeMap::new()); }
    }
}

fn fmap_forget(slot: usize) {
    unsafe {
        if F_SLOT_VA.is_none() { fmap_init(); }
        if slot < F_SLOT_CAP {
            let va = F_SLOT_VA.as_ref().unwrap()[slot];
            if va != 0 {
                F_SLOT_VA.as_mut().unwrap()[slot] = 0;
                if F_VA_OWNER.as_ref().unwrap().get(&va) == Some(&slot) {
                    F_VA_OWNER.as_mut().unwrap().remove(&va);
                }
            }
            // release the kernel's FRAME_MAP mapping reference
            let _ = e::unmap_frame(slot);
        }
    }
}

#[inline]
fn fmap_va(slot: usize) -> Option<usize> {
    unsafe {
        if F_SLOT_VA.is_none() { fmap_init(); }
        if slot < F_SLOT_CAP {
            let cached = F_SLOT_VA.as_ref().unwrap()[slot];
            if cached != 0 { return Some(cached); }
        }
        let mut va = e::map_frame(slot)?;
        if let Some(&old) = F_VA_OWNER.as_ref().unwrap().get(&va) {
            if old != slot {
                // Drop the just-installed PTE and invalidate its TLB entry, then
                // re-install now that no stale translation exists at this VA.
                let _ = e::unmap_frame(slot);
                if old < F_SLOT_CAP { F_SLOT_VA.as_mut().unwrap()[old] = 0; }
                F_VA_OWNER.as_mut().unwrap().remove(&va);
                va = e::map_frame(slot)?;
            }
        }
        if slot < F_SLOT_CAP { F_SLOT_VA.as_mut().unwrap()[slot] = va; }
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

    let t = 1704067200u64;
    out[72..80].copy_from_slice(&t.to_le_bytes());
    out[88..96].copy_from_slice(&t.to_le_bytes());
    out[104..112].copy_from_slice(&t.to_le_bytes());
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

    let t = 1704067200u64;
    out[72..80].copy_from_slice(&t.to_le_bytes());
    out[88..96].copy_from_slice(&t.to_le_bytes());
    out[104..112].copy_from_slice(&t.to_le_bytes());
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

/// Where a lazy VMA's contents come from when a page is first touched.
#[derive(Clone, Copy)]
enum Backing {
    /// zero-filled anonymous page
    Anon,
    /// bytes from rootfs entry `idx` at file offset `off + (va - vaddr)`,
    /// for the first `filesz` bytes of the region [vaddr, vaddr+filesz)
    Rootfs { idx: Option<usize>, vaddr: u64, off: u64, filesz: u64 },
}

/// A lazily-populated virtual memory region. Pages are materialised on first
/// access (fault or server gread/gwrite), so mmap/brk/stack/exec cost is O(1)
/// in the kernel instead of 2 microkernel syscalls per page.
#[derive(Clone, Copy)]
struct Vma {
    start: u64,
    end: u64,
    rights: u8,
    backing: Backing,
}

/// A materialised guest page: its Frame cap slot, object id (for reclaim),
/// and COW state (shared read-only after fork; copied on first write).
#[derive(Clone, Copy)]
struct Page {
    slot: usize,
    objid: u64,
    cow: bool,
}

/// A 2 MiB huge page (Frame of FRAME_SIZE_2M) mapped at a 2 MiB-aligned VA.
#[derive(Clone, Copy)]
struct HugePage {
    slot: usize,
    objid: u64,
    rights: u8,
}

struct Proc {
    pid: u64,
    tid: usize,
    vspace: usize,
    /// guest VA -> Page (page granularity)
    pages: BTreeMap<u64, Page>,
    /// 2 MiB huge pages: 2 MiB-aligned VA -> HugePage (anonymous mmap/brk only;
    /// split back into 4 KiB Pages on partial munmap/mprotect or fork)
    huge: BTreeMap<u64, HugePage>,
    /// lazy memory regions
    vmas: Vec<Vma>,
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
    /// saved one-shot Reply capability (TCB_SaveCaller) for a task parked on
    /// its wait4 fault message until a child exits
    wait_reply: Option<usize>,
    /// guest VA where the vDSO image is mapped (0 = none)
    vdso_base: u64,
}

impl Proc {
    fn page_slot(&self, va: u64) -> Option<usize> {
        self.pages.get(&(va & !0xfff)).map(|p| p.slot)
    }
}

/// Global reference counts for Frame objects (keyed by object id). Frames are
/// shared read-only between parent and child by `fork`; each Proc that maps a
/// Frame holds one reference. When the last reference drops, the Frame object
/// is destroyed (which also frees its physical page).
static mut FRAME_REFS: Option<BTreeMap<u64, u32>> = None;
fn frame_refs() -> &'static mut BTreeMap<u64, u32> {
    unsafe { if FRAME_REFS.is_none() { FRAME_REFS = Some(BTreeMap::new()); } FRAME_REFS.as_mut().unwrap() }
}
fn frame_ref_inc(objid: u64) {
    if objid == 0 { return; } // private page: no shared refcount
    *frame_refs().entry(objid).or_insert(0) += 1;
}
/// Resolve a Page's Frame object id lazily (0 = not resolved yet) and register
/// this Proc's own mapping reference. Only pages that are actually shared
/// (fork) need the server-side refcount, so a private page never pays a
/// CAP_OBJID invoke.
fn resolve_page_objid(pg: &mut Page) -> u64 {
    if pg.objid == 0 {
        if let Some(oid) = e::cap_objid(pg.slot) {
            pg.objid = oid;
            frame_ref_inc(oid);
        }
    }
    pg.objid
}
/// Release one Proc's reference to `pg`; pool/destroy the Frame when it was the
/// last reference. objid == 0 means a private (never shared) page.
fn release_page(pg: &Page) {
    if pg.objid == 0 { free_frame(pg.slot, 0); return; }
    let rf = frame_refs();
    let last = match rf.get(&pg.objid) { Some(&c) => c <= 1, None => true };
    if last { rf.remove(&pg.objid); free_frame(pg.slot, pg.objid); }
    else { *rf.get_mut(&pg.objid).unwrap() -= 1; }
}
/// Recycled Frame pool: OBJ_DESTROY still revokes caps across tasks and is too
/// expensive per page on the munmap/exit path; reuse Frames (zeroed) instead.
/// Each entry carries a `dirty` flag: a Frame that was mapped into a guest must
/// be zeroed before reuse, while a freshly retyped Frame is already zeroed by
/// the kernel (seL4 Untyped_Retype clearing).
static mut FRAME_POOL: Option<Vec<(usize, u64, bool)>> = None;
fn frame_pool() -> &'static mut Vec<(usize, u64, bool)> {
    unsafe { if FRAME_POOL.is_none() { FRAME_POOL = Some(Vec::new()); } FRAME_POOL.as_mut().unwrap() }
}
fn free_frame(slot: usize, objid: u64) {
    // Keep the server's FRAME_MAP of a pooled Frame alive: forgetting it costs
    // an UNMAP_FRAME invoke and reusing it costs a FRAME_MAP invoke per page.
    // The mapping is still valid for the pooled Frame; the VA is revalidated by
    // fmap_va() (which handles VA collisions with other live Frames).
    frame_pool().push((slot, objid, true));
}
/// 2 MiB Frame pool (slots of retyped 2 MiB frames, kept for reuse).
static mut HUGE_POOL: Option<Vec<(usize, u64)>> = None;
fn huge_pool() -> &'static mut Vec<(usize, u64)> {
    unsafe { if HUGE_POOL.is_none() { HUGE_POOL = Some(Vec::new()); } HUGE_POOL.as_mut().unwrap() }
}
/// Cached untyped region for carving 2 MiB frames: (untyped cap slot, next
/// byte offset, total bytes). One 16 MiB untyped yields eight 2 MiB frames.
static mut HUGE_UNTYPED: Option<(usize, u64, u64)> = None;
fn alloc_huge_frame() -> Option<(usize, u64)> {
    #[cfg(target_os = "linux")]
    { return None; }
    #[allow(unreachable_code)]
    {
        if let Some((slot, objid)) = huge_pool().pop() {
            if let Some(va) = fmap_va(slot) {
                unsafe { core::ptr::write_bytes(va as *mut u8, 0, 0x20_0000); }
                return Some((slot, objid));
            }
        }
        let (uslot, off, total) = unsafe {
            match HUGE_UNTYPED {
                Some((u, o, t)) if o + 0x20_0000 <= t => (u, o, t),
                _ => {
                    let u = e::untyped_create(4096)?; // 16 MiB, 2 MiB aligned
                    HUGE_UNTYPED = Some((u, 0, 4096 * 4096));
                    (u, 0, 4096 * 4096)
                }
            }
        };
        let _ = total;
        let slot = e::untyped_retype_frame_sized(uslot, off, e::FRAME_SIZE_2M)?;
        unsafe { HUGE_UNTYPED = Some((uslot, off + 0x20_0000, 4096 * 4096)); }
        let objid = e::cap_objid(slot)?;
        // ensure the server can access the 2 MiB frame (FRAME_MAP supports 2M
        // on kernel bdd0e10+; failure is not fatal: the guest mapping is what
        // matters, server-side reads/writes will just skip).
        let _ = fmap_va(slot);
        Some((slot, objid))
    }
}
/// True if objid belongs to a 2 MiB Frame (kept in the huge pool on free).
static mut HUGE_OBJIDS: Option<BTreeMap<u64, bool>> = None;
fn huge_objids() -> &'static mut BTreeMap<u64, bool> {
    unsafe { if HUGE_OBJIDS.is_none() { HUGE_OBJIDS = Some(BTreeMap::new()); } HUGE_OBJIDS.as_mut().unwrap() }
}
fn free_frame_maybe_huge(slot: usize, objid: u64) {
    if huge_objids().remove(&objid).is_some() {
        huge_pool().push((slot, objid));
    } else {
        free_frame(slot, objid);
    }
}
/// Try to map the 2 MiB huge page covering `page` for an anonymous VMA.
/// Returns true if the whole 2 MiB range is now mapped (via a huge Frame).
fn try_map_huge(p: &mut Proc, page: u64, vma: &Vma) -> bool {
    // Anonymous VMAs only: file-backed segments are copied lazily and eagerly
    // filling a whole 2 MiB frame per segment costs more than it saves.
    if !matches!(vma.backing, Backing::Anon) { return false; }
    if p.pages.contains_key(&page) || p.huge.contains_key(&(page & !0x1f_ffff)) { return false; }
    let hb = page & !(0x20_0000u64 - 1);
    // The whole 2 MiB range must lie inside the VMA.
    if hb < vma.start || hb + 0x20_0000 > vma.end { return false; }
    // No 4 KiB page may already be materialised inside the range.
    if p.pages.range(hb..hb + 0x20_0000).next().is_some() { return false; }
    let (slot, objid) = match alloc_huge_frame() { Some(x) => x, None => return false };
    if !e::vspace_map_rights(p.vspace, slot, hb, vma.rights) {
        free_frame_maybe_huge(slot, objid);
        return false;
    }
    huge_objids().insert(objid, true);
    frame_ref_inc(objid);
    p.huge.insert(hb, HugePage { slot, objid, rights: vma.rights });
    true
}
/// Split a 2 MiB huge page into 512 materialised 4 KiB Pages (keeps the same
/// Frame object; kernel VSPACE_SPLIT installs the 512 PTEs and bumps the
/// frame's mapping refs to 512). Returns false if the split failed.
fn split_huge_page(p: &mut Proc, hb: u64) -> bool {
    let hp = match p.huge.get(&hb).copied() { Some(h) => h, None => return false };
    if !e::vspace_split(p.vspace, hb) { return false; }
    p.huge.remove(&hb);
    // server-side refcount: one mapping ref per 4 KiB leaf now.
    {
        let rf = frame_refs();
        rf.insert(hp.objid, 512);
    }
    for k in 0..512u64 {
        p.pages.insert(hb + k * 0x1000, Page { slot: hp.slot, objid: hp.objid, cow: false });
    }
    true
}
/// Split every huge page of `p` (used before fork, which COW-shares 4 KiB
/// pages).
fn split_all_huge(p: &mut Proc) {
    let bases: Vec<u64> = p.huge.keys().copied().collect();
    for hb in bases { let _ = split_huge_page(p, hb); }
}
/// Dedicated Untyped capability the server owns for 4 KiB Frame retype:
/// (untyped cap slot, next page offset, total pages). Mirrors the seL4 model:
/// the caller supplies the untyped memory and the destination range; easyrt
/// only wraps the batched Untyped_Retype invoke (no hidden arena).
static mut FRAME_UNTYPED: Option<(usize, u64, u64)> = None;
const FRAME_BATCH: usize = 64;
const FRAME_ARENA_PAGES: u64 = 1024;

/// Allocate a Frame, reusing a pooled one when available, zeroed.
/// Refills the pool with ONE batched Untyped_Retype (up to 64 Frames) from the
/// server-owned untyped region, so the syscall round-trip is amortised on the
/// demand-paging hot path.
fn alloc_frame_zeroed() -> Option<(usize, u64)> {
    alloc_frame_inner(true)
}
/// Allocate a Frame without zeroing it. The caller must overwrite the whole
/// page (e.g. a full-page rootfs copy) before exposing it to the guest.
fn alloc_frame_uninit() -> Option<(usize, u64)> {
    alloc_frame_inner(false)
}
fn alloc_frame_inner(need_zero: bool) -> Option<(usize, u64)> {
    // Pooled Frames are zeroed when returned by free_frame(); retyped Frames
    // are zeroed by the kernel (seL4 Untyped_Retype clearing). Neither needs a
    // server-side FRAME_MAP here.
    if let Some((slot, _objid, dirty)) = frame_pool().pop() {
        if dirty && need_zero {
            if let Some(va) = fmap_va(slot) {
                unsafe { core::ptr::write_bytes(va as *mut u8, 0, 4096); }
            }
        }
        return Some((slot, 0));
    }
    let mut first: Option<usize> = None;
    for _ in 0..4 {
        let (u, mut off, total) = unsafe {
            match FRAME_UNTYPED {
                Some(v) => v,
                None => {
                    // Carve a fresh untyped region owned by this server. Try a
                    // 4 MiB (power-of-two aligned) arena first, then smaller
                    // power-of-two runs under PMM fragmentation.
                    let mut u = None;
                    let mut cap = FRAME_ARENA_PAGES;
                    while cap >= FRAME_BATCH as u64 {
                        if let Some(s) = e::untyped_create(cap) { u = Some((s, cap)); break; }
                        cap /= 2;
                    }
                    let (s, cap) = u?;
                    FRAME_UNTYPED = Some((s, 0, cap));
                    (s, 0, cap)
                }
            }
        };
        if off + FRAME_BATCH as u64 > total { off = 0; }
        match e::untyped_retype_frames(u, off * e::FRAME_SIZE_4K, FRAME_BATCH as u64) {
            Some(f) => {
                unsafe { FRAME_UNTYPED = Some((u, off + FRAME_BATCH as u64, total)); }
                first = Some(f);
                break;
            }
            None if off != 0 => {
                // Wrap to the start of the same arena (destroyed Frames freed
                // their untyped bitmap bits, so earlier pages may be reusable).
                unsafe { FRAME_UNTYPED = Some((u, 0, total)); }
            }
            None => {
                // Whole arena still occupied by live Frames: keep it alive and
                // retype from a fresh untyped region.
                unsafe { FRAME_UNTYPED = None; }
            }
        }
    }
    let f = first?;
    // Pool the remaining Frames of the batch (already zeroed by the kernel).
    // Object ids stay unresolved (0) until a Frame is actually shared.
    for k in (1..FRAME_BATCH).rev() {
        frame_pool().push((f + k, 0, false));
    }
    Some((f, 0))
}
/// Guest memory access. Materialises lazy VMA pages on demand so server-side
/// writes (initial stack, stat results) land in real Frames.
fn gread(p: &mut Proc, va: u64, out: &mut [u8]) -> usize {
    ensure_pages(p, va, out.len());
    let mut done = 0usize;
    while done < out.len() {
        let cur = va + done as u64;
        let page = cur & !0xfff;
        let hb = page & !(0x20_0000u64 - 1);
        if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
        if !p.pages.contains_key(&page) { let _ = populate_page(p, page); }
        let slot = match p.pages.get(&page) { Some(pg) => pg.slot, None => break };
        let off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - off, out.len() - done);
        frame_read(slot, off, &mut out[done..done + chunk]);
        done += chunk;
    }
    done
}
/// Batch-materialise the missing VMA-backed pages of [va, va+len) using
/// VSPACE_MAP_RANGE (up to 64 pages per invoke). Pages without a VMA (or
/// already present) are left for the per-page fallback in gwrite/gread.
fn ensure_pages(p: &mut Proc, va: u64, len: usize) {
    if len == 0 { return; }
    let first = va & !0xfff;
    let last = (va + len as u64 - 1) & !0xfff;
    let mut page = first;
    while page <= last {
        if p.pages.contains_key(&page) || p.huge.contains_key(&(page & !(0x20_0000u64 - 1))) {
            page += 0x1000;
            continue;
        }
        let vma = match vma_for(p, page) { Some(v) => v, None => { page += 0x1000; continue; } };
        let end = core::cmp::min(last + 0x1000, vma.end);
        // Build one batch of up to 64 contiguous missing pages.
        let mut vas = [0u64; 64];
        let mut slots = [0usize; 64];
        let mut n = 0usize;
        let mut q = page;
        while q < end && n < 64 && !p.pages.contains_key(&q) {
            let full_page = match vma.backing {
                Backing::Rootfs { idx, vaddr, off, filesz } => {
                    if q >= vaddr && q + 0x1000 <= vaddr + filesz {
                        let fpos = off + (q - vaddr);
                        match idx {
                            Some(i) => { let rf = rootfs(); i < rf.len() && fpos + 0x1000 <= rf[i].1.len() as u64 }
                            None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                        }
                    } else { false }
                }
                Backing::Anon => false,
            };
            let (slot, _) = match if full_page { alloc_frame_uninit() } else { alloc_frame_zeroed() } {
                Some(x) => x,
                None => break,
            };
            vas[n] = q; slots[n] = slot;
            n += 1;
            q += 0x1000;
        }
        if n == 0 { page += 0x1000; continue; }
        let mut ok = 0usize;
        if e::vspace_map_range(p.vspace, &slots[..n], vas[0], vma.rights) == n as u64 {
            ok = n;
        } else {
            for k in 0..n {
                if e::vspace_map_rights(p.vspace, slots[k], vas[k], vma.rights) { ok = k + 1; } else { break; }
            }
        }
        for k in 0..ok {
            let qv = vas[k];
            if let Backing::Rootfs { idx, vaddr, off, filesz } = vma.backing {
                let poff = qv + 0x1000;
                let lo = core::cmp::max(qv, vaddr);
                let hi = core::cmp::min(poff, vaddr + filesz);
                if hi > lo {
                    let fpos = off + (lo - vaddr);
                    let want = (hi - lo) as usize;
                    if let Some(i) = idx {
                        let rf = rootfs();
                        if i < rf.len() {
                            let data = &rf[i].1;
                            let start = fpos as usize;
                            if start < data.len() {
                                let cnt = core::cmp::min(want, data.len() - start);
                                frame_write(slots[k], (lo - qv) as usize, &data[start..start + cnt]);
                            }
                        }
                    } else {
                        let data = INIT_GUEST_ELF;
                        let start = fpos as usize;
                        if start < data.len() {
                            let cnt = core::cmp::min(want, data.len() - start);
                            frame_write(slots[k], (lo - qv) as usize, &data[start..start + cnt]);
                        }
                    }
                }
            }
            p.pages.insert(qv, Page { slot: slots[k], objid: 0, cow: false });
        }
        for k in ok..n { free_frame(slots[k], 0); }
        page = q;
    }
}

fn gwrite(p: &mut Proc, va: u64, data: &[u8]) -> usize {
    let mut done = 0usize;
    while done < data.len() {
        let cur = va + done as u64;
        let page = cur & !0xfff;
        let hb = page & !(0x20_0000u64 - 1);
        if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
        if !p.pages.contains_key(&page) {
            // Materialise from VMA if present, else create a plain RW page
            // (guest writes to brk/mmap/stack regions always have a VMA;
            // fallback preserves the old permissive pager behaviour).
            if populate_page(p, page).is_none() {
                if map_fresh_page(p, page, P_READ | P_WRITE | P_USER).is_none() { break; }
            }
        }
        let slot = match p.pages.get(&page) { Some(pg) => pg.slot, None => break };
        let off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - off, data.len() - done);
        // Fast path: a full-page write into a server-owned mapping can copy
        // straight through the cached FRAME_MAP view (frame_write would look
        // the mapping up again).
        frame_write(slot, off, &data[done..done + chunk]);
        done += chunk;
    }
    done
}
fn gread_cstr(p: &mut Proc, va: u64, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    // bulk-read a page at a time to avoid one gread per byte
    let mut buf = [0u8; 256];
    let mut a = va;
    while out.len() < max {
        let page_off = (a & 0xfff) as usize;
        let want = core::cmp::min(256 - page_off, core::cmp::min(256, max - out.len()));
        let got = gread(p, a, &mut buf[..want]);
        if got == 0 { break; }
        let mut stop = false;
        for &c in &buf[..got] {
            if c == 0 { stop = true; break; }
            out.push(c);
        }
        if stop { break; }
        a += got as u64;
    }
    out
}

/// Allocate a Frame and map it into the process VSpace at `va`.
fn map_fresh_page(p: &mut Proc, va: u64, rights: u8) -> Option<usize> {
    let (slot, objid) = alloc_frame_zeroed()?;
    map_frame_slot(p, va, rights, slot, objid)
}
fn map_fresh_page_uninit(p: &mut Proc, va: u64, rights: u8) -> Option<usize> {
    let (slot, objid) = alloc_frame_uninit()?;
    map_frame_slot(p, va, rights, slot, objid)
}
fn map_frame_slot(p: &mut Proc, va: u64, rights: u8, slot: usize, objid: u64) -> Option<usize> {
    if !e::vspace_map_rights(p.vspace, slot, va & !0xfff, rights) {
        free_frame(slot, objid);
        return None;
    }
    // objid stays 0 (unresolved) for a private page; resolve_page_objid is
    // called lazily if the page is shared by fork.
    p.pages.insert(va & !0xfff, Page { slot, objid, cow: false });
    Some(slot)
}

/// Find the VMA covering `page`.
fn vma_for<'a>(p: &'a Proc, page: u64) -> Option<Vma> {
    // VMAs are kept sorted by start (push_vma/remove_vmas/set_vma_prot all
    // rebuild in order), so binary search instead of a linear scan: a process
    // with dozens of mappings (libc, libs, stack, heap, mmaps) hits this on
    // every fault and every server-side memory access.
    let mut lo = 0usize;
    let mut hi = p.vmas.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        let v = p.vmas[mid];
        if page < v.start { hi = mid; }
        else if page >= v.end { lo = mid + 1; }
        else { return Some(v); }
    }
    None
}

/// Materialise a lazy page from its VMA (if any). Returns the Frame slot.
fn populate_page(p: &mut Proc, page: u64) -> Option<usize> {
    let vma = vma_for(p, page)?;
    // If the page is covered by a 2 MiB huge page, split it so a 4 KiB Frame
    // slot exists (gread/gwrite already split before calling; handle_fault
    // returns early for huge pages).
    let hb = page & !(0x20_0000u64 - 1);
    if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
    let full_page = match vma.backing {
        Backing::Rootfs { idx, vaddr, off, filesz } => {
            if page >= vaddr && page + 0x1000 <= vaddr + filesz {
                // Also require that the rootfs image actually holds all bytes of
                // this page; a truncated image leaves a tail that must be zero.
                let fpos = off + (page - vaddr);
                match idx {
                    Some(i) => { let rf = rootfs(); i < rf.len() && fpos + 0x1000 <= rf[i].1.len() as u64 }
                    None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                }
            } else { false }
        }
        Backing::Anon => false,
    };
    let slot = if full_page { map_fresh_page_uninit(p, page, vma.rights)? }
               else { map_fresh_page(p, page, vma.rights)? };
    match vma.backing {
        Backing::Anon => {}
        Backing::Rootfs { idx, vaddr, off, filesz } => {
            let poff = page + 0x1000;
            let lo = core::cmp::max(page, vaddr);
            let hi = core::cmp::min(poff, vaddr + filesz);
            if hi > lo {
                let fpos = off + (lo - vaddr);
                let want = (hi - lo) as usize;
                // copy from rootfs entry (or INIT_GUEST_ELF when idx is None)
                let mut done = 0usize;
                if let Some(i) = idx {
                    let rf = rootfs();
                    if i < rf.len() {
                        let data = &rf[i].1;
                        let start = fpos as usize;
                        if start < data.len() {
                            let n = core::cmp::min(want, data.len() - start);
                            frame_write(slot, (lo - page) as usize, &data[start..start + n]);
                            done = n;
                        }
                    }
                } else {
                    let data = INIT_GUEST_ELF;
                    let start = fpos as usize;
                    if start < data.len() {
                        let n = core::cmp::min(want, data.len() - start);
                        frame_write(slot, (lo - page) as usize, &data[start..start + n]);
                    }
                }
                let _ = done;
            }
        }
    }
    Some(slot)
}

/// TCB register context size (seL4 TCB_ReadRegisters/WriteRegisters words).
const TF_WORDS: usize = 22;

fn tf_load(p: &Proc) -> [u64; 52] {
    let mut w = [0u64; 52];
    if p.tid != 0 { let _ = e::read_regs(p.tid, &mut w[..TF_WORDS]); }
    w
}
fn tf_store(p: &Proc, w: &[u64; 52]) {
    if p.tid != 0 { let _ = e::write_regs(p.tid, &w[..TF_WORDS]); }
}

/// Build the initial Linux stack: argc/argv/envp/auxv at the top of the stack.
/// Returns the initial rsp. Writes through `p`'s pages (which must include the
/// stack pages).
fn build_initial_stack(p: &mut Proc, stack_top: u64, argv: &[Vec<u8>], envp: &[Vec<u8>], auxv: &[(u64, u64)]) -> u64 {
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
        // fix pointers that point INTO the moved block (helper fn, not closure,
        // so the &mut Proc borrow does not conflict)
        fn fix_ptr(p: &mut Proc, block_lo: u64, block_hi: u64, idx: usize) {
            let a = block_lo - 8 + idx as u64 * 8;
            let mut b = [0u8; 8];
            gread(p, a, &mut b);
            let v = u64::from_le_bytes(b);
            if v >= block_lo && v < block_hi { gwrite(p, a, &(v - 8).to_le_bytes()); }
        }
        let argc = str_ptrs.len();
        for k in 0..argc { fix_ptr(p, block_lo, block_hi, 1 + k); }
        // envp starts after argv[argc] NULL; skip its NULL terminator too.
        let env_base = 1 + argc + 1;
        let envc = env_ptrs.len();
        for k in 0..envc { fix_ptr(p, block_lo, block_hi, env_base + k); }
        let aux_base = env_base + envc + 1;
        for k in 0..entries.len() {
            let key_idx = aux_base + k * 2;
            let mut kb = [0u8; 8];
            gread(p, block_lo - 8 + key_idx as u64 * 8, &mut kb);
            let key = u64::from_le_bytes(kb);
            if key == 25 || key == 15 || key == 31 { fix_ptr(p, block_lo, block_hi, key_idx + 1); }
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
        if p_flags & 1 != 0 { rights |= P_EXEC; }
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
fn load_elf_into(p: &mut Proc, image: &[u8], elf_idx: Option<usize>, load_bias: Option<u64>) -> Option<Loaded> {
    if image.len() < 64 || &image[0..4] != b"\x7fELF" || image[4] != 2 { return None; }
    let e_type = rd16(image, 16);
    let e_entry = rd64(image, 24);
    let e_phoff = rd64(image, 32);
    let e_phent = rd16(image, 54);
    let e_phnum = rd16(image, 56);
    let mut bias = 0u64;
    if e_type == 3 { bias = load_bias.unwrap_or(0x6000_0000_0000); }
    let mut brk_end = 0u64;
    let mut phdr = 0u64;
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
        // AT_PHDR: the virtual address of the program headers. For a non-PIE
        // ET_EXEC not linked at the same base as its file offset (e.g. a static
        // binary at 0x40000000) this is NOT e_phoff; compute it from the load
        // segment that contains e_phoff.
        if phdr == 0 && e_phoff >= p_offset && e_phoff < p_offset + core::cmp::max(p_filesz, p_memsz) {
            phdr = p_vaddr + (e_phoff - p_offset);
        }
        let mut rights = P_READ | P_USER;
        if p_flags & 2 != 0 { rights |= P_WRITE; }
        if p_flags & 1 != 0 { rights |= P_EXEC; }
        let start = p_vaddr & !0xfff;
        let end = (p_vaddr + p_memsz + 0xfff) & !0xfff;
        if end > brk_end { brk_end = end; }
        // Lazy: register a VMA; pages are materialised on first access.
        push_vma(p, Vma {
            start, end, rights,
            backing: Backing::Rootfs { idx: elf_idx, vaddr: p_vaddr, off: p_offset, filesz: p_filesz },
        });
    }
    if phdr == 0 { phdr = bias.wrapping_add(e_phoff); }
    Some(Loaded {
        vspace: p.vspace,
        entry: e_entry.wrapping_add(bias),
        phdr,
        phent: e_phent, phnum: e_phnum, base: bias,
        brk_end: (brk_end + 0x1000) & !0xfff,
    })
}

/// Insert a VMA, clipping/splitting any existing VMAs that overlap it.
fn push_vma(p: &mut Proc, v: Vma) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas.iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= v.start || os >= v.end { out.push(*old); continue; }
        if os < v.start { out.push(Vma { start: os, end: v.start, ..*old }); }
        if oe > v.end { out.push(Vma { start: v.end, end: oe, ..*old }); }
    }
    out.push(v);
    // Keep the list sorted by start for vma_for's binary search.
    out.sort_by_key(|v| v.start);
    p.vmas = out;
}

/// Remove VMAs overlapping [start, end), trimming partial ones.
fn remove_vmas(p: &mut Proc, start: u64, end: u64) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas.iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= start || os >= end { out.push(*old); continue; }
        if os < start { out.push(Vma { start: os, end: start, ..*old }); }
        if oe > end { out.push(Vma { start: end, end: oe, ..*old }); }
    }
    out.sort_by_key(|v| v.start);
    p.vmas = out;
}

/// Set protection on an existing VMA range (split at boundaries).
fn set_vma_prot(p: &mut Proc, start: u64, end: u64, rights: u8) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas.iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= start || os >= end { out.push(*old); continue; }
        if os < start { out.push(Vma { start: os, end: start, ..*old }); }
        let ls = core::cmp::max(os, start);
        let le = core::cmp::min(oe, end);
        out.push(Vma { start: ls, end: le, rights, ..*old });
        if oe > end { out.push(Vma { start: end, end: oe, ..*old }); }
    }
    out.sort_by_key(|v| v.start);
    p.vmas = out;
}

/// Drop a materialised page: unmap from VSpace, release its Frame reference.
fn remove_page(p: &mut Proc, page: u64) {
    let hb = page & !(0x20_0000u64 - 1);
    if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
    if let Some(pg) = p.pages.remove(&page) {
        let _ = e::vspace_unmap_va(p.vspace, page);
        // drop this Proc's reference; destroy the Frame at 0 refs
        release_page(&pg);
    }
}

/// Destroy every mapping of a Proc (exec path: the VSpace is reused, so each
/// old mapping must be unmapped before the new image is loaded).
/// skip_unmap: proc exit destroys the whole VSpace right afterwards, and the
/// kernel's OBJ_DESTROY(VSpace) tears down the page tables in one pass; per-page
/// VSPACE_UNMAP there costs a synchronous TLB shootdown each (~105M cycles /
/// 5862 unmaps on jq before this). Dropping the pages locally only releases
/// this Proc's Frame references; Frames in the server's pool stay mapped in the
/// server (kept valid by frame refs) and are reused as-is.
fn clear_proc_mem(p: &mut Proc) { clear_proc_mem_opt(p, false); }
fn clear_proc_mem_opt(p: &mut Proc, skip_unmap: bool) {
    let hbases: Vec<u64> = p.huge.keys().copied().collect();
    for hb in hbases {
        if let Some(hp) = p.huge.remove(&hb) {
            if !skip_unmap { let _ = e::vspace_unmap_va(p.vspace, hb); }
            let rf = frame_refs();
            let last = match rf.get(&hp.objid) { Some(&c) => c <= 1, None => true };
            if last { rf.remove(&hp.objid); free_frame_maybe_huge(hp.slot, hp.objid); }
            else { *rf.get_mut(&hp.objid).unwrap() -= 1; }
        }
    }
    let pages: Vec<u64> = p.pages.keys().copied().collect();
    // Batch-unmap contiguous runs of 4 KiB pages (one shootdown per run instead
    // of one per page).
    let mut run_start: u64 = 0;
    let mut run_len: u64 = 0;
    let mut flush = |p: &mut Proc, start: u64, len: u64| {
        if len == 0 { return; }
        let mut va = start;
        let mut left = len;
        while left > 0 {
            let chunk = core::cmp::min(left, 4096);
            let _ = e::vspace_unmap_range(p.vspace, va, chunk);
            va += chunk * 0x1000;
            left -= chunk;
        }
    };
    for page in pages {
        let hb = page & !(0x20_0000u64 - 1);
        if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
        if let Some(pg) = p.pages.remove(&page) {
            if !skip_unmap {
                if run_len > 0 && page == run_start + run_len * 0x1000 {
                    run_len += 1;
                } else {
                    flush(p, run_start, run_len);
                    run_start = page; run_len = 1;
                }
            }
            release_page(&pg);
        }
    }
    flush(p, run_start, run_len);
    p.vmas.clear();
}

/// Release a dead process's VSpace (page tables / mapping tables).
fn destroy_proc_space(p: &mut Proc) {
    clear_proc_mem_opt(p, true);
    if p.vspace != 0 {
        // seL4 CNode_Delete: holding the VSpace cap is the authority to destroy it.
        let _ = e::cap_delete(p.vspace);
        p.vspace = 0;
    }
}

/// Register the lazy stack region [top-pages*0x1000, top); return base.
fn map_stack(p: &mut Proc, top: u64, pages: u64) -> Option<u64> {
    let base = top - pages * 0x1000;
    push_vma(p, Vma { start: base, end: top, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon });
    Some(base)
}

/// Create the guest task for a Proc: create TCB in its VSpace, bind the server's
/// fault endpoint, enable syscall delegation, start it.
fn start_proc(p: &mut Proc, entry: u64, rsp: u64) -> bool {
    let tid = match e::create_task_in_vspace(p.vspace, entry, rsp, 0) { Some(t) => t, None => return false };
    p.tid = tid;
    let ep = unsafe { HANDLER_EP };
    if !e::set_fault_endpoint(tid, Some(ep)) { return false; }
    if !e::set_delegate(tid, true) { return false; }
    if p.fs_base != 0 { let _ = e::set_tls(tid, p.fs_base); }
    e::start_task(tid)
}

/// The server's fault endpoint: cap slot (for TCB_SetFaultEndpoint) and object
/// id (for receiving messages). Badge of every received message is the tid.
static mut HANDLER_EP: usize = 0;
static mut HANDLER_EP_ID: u64 = 0;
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
/// Borrow an ELF image from the rootfs (or INIT_GUEST_ELF) WITHOUT cloning it:
/// the server's bump allocator never frees, and cloning libc (~2 MiB) on every
/// execve leaked megabytes and cost ~3-4 M cycles per exec. The returned slice
/// is valid while the rootfs entries are not mutated (the caller must not
/// write to the rootfs while holding it).
fn executable_slice(which: Option<usize>) -> &'static [u8] {
    match which {
        Some(i) => { let v = &rootfs()[i].1; unsafe { core::slice::from_raw_parts(v.as_ptr(), v.len()) } }
        None => INIT_GUEST_ELF,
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
    // The fast path lib reads the EASYINFO page that map_info_page maps; on
    // base-linux that page is not mapped (the guest monitor has its own info
    // path), so only preload it on easyos.
    #[cfg(not(target_os = "linux"))]
    if !FASTLIB_ELF.is_empty() {
        env.push(b"LD_PRELOAD=/lib/x86_64-linux-gnu/libeasyfast.so".to_vec());
    }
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
    let mut elf: &[u8] = executable_slice(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    let mut used_ldso = false;
    let mut ld_idx: Option<usize> = None;
    let interp = elf_interp(elf);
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
            let mut av: Vec<Vec<u8>> = Vec::new();
            av.push(ipath.clone());
            av.push(b"--library-path".to_vec());
            av.push(b"/lib/x86_64-linux-gnu".to_vec());
            av.push(path.to_vec());
            let mut it = args.iter();
            let _ = it.next(); // skip argv[0]
            for a in it { av.push(a.clone()); }
            args = av;
            elf = executable_slice(Some(i));
            used_ldso = true;
            ld_idx = Some(i);
        }
    }
    let _ = used_ldso;
    // index of the image loaded into memory (Some(rootfs index) or None for INIT_GUEST_ELF)
    let mut elf_idx: Option<usize> = which;

    let vspace = e::vspace_create()?;
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let mut p = Proc {
        pid, tid: 0, vspace, pages: BTreeMap::new(), huge: BTreeMap::new(), vmas: Vec::new(),
        brk_base: 0, brk_cur: 0, mmap_next: 0x7000_0000_0000, fs_base: 0,
        fds: BTreeMap::new(), exited: false, exit_code: 0, parent_pid: 0,
        argv0: if argv.is_empty() { path.to_vec() } else { argv[0].clone() },
        wait_for: None, wait_reply: None, vdso_base: 0,
    };
    if used_ldso { elf_idx = ld_idx; }
    // stdin/stdout/stderr fds: console handled specially (fd 0/1/2 not in map)
    let loaded = load_elf_into(&mut p, elf, elf_idx, None)?;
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
    let _ = map_info_page(&mut p);
    let vdso = map_vdso(&mut p);
    if vdso != 0 { auxv.push((33, vdso)); } // AT_SYSINFO_EHDR
    let envp = default_env(elf);
    let rsp = build_initial_stack(&mut p, stack_top, &args, &envp, &auxv);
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
    if fd == 0 && !p.fds.contains_key(&fd) {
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
        // Copy straight from the rootfs slice into guest pages: no per-read
        // heap allocation (the server's bump allocator never frees, so cloning
        // multi-MB files per read would exhaust the heap).
        let rf = rootfs();
        let data = &rf[fdinfo.file].1;
        if fdinfo.pos >= data.len() { return 0; }
        let n = core::cmp::min(len, data.len() - fdinfo.pos);
        let written = gwrite(p, ptr, &data[fdinfo.pos..fdinfo.pos + n]);
        if let Some(f) = p.fds.get_mut(&fd) { f.pos += written; }
        return written as i64;
    }
    -9
}

fn proc_write(p: &mut Proc, fd: i32, ptr: u64, len: usize) -> i64 {
    let len = len.min(1 << 20);
    // A dup2'ed fd 1/2 (e.g. `cat file > /dev/null`) refers to a real file/dev,
    // not the console.
    if (fd == 1 || fd == 2) && !p.fds.contains_key(&fd) {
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
    if let Some(fdinfo) = p.fds.get(&fd).copied() {
        if fdinfo.is_dev == 1 { return len as i64; } // /dev/null: no copy at all
        if len > 65536 { return 0; }
        let mut tmp = alloc::vec![0u8; len];
        let got = gread(p, ptr, &mut tmp);
        if got == 0 { return 0; }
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
                if off >= data.len() { ret = 0; }
                else {
                    let n = core::cmp::min(len, data.len() - off);
                    let written = gwrite(p, ptr, &data[off..off + n]) as i64;
                    ret = written;
                }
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
        89 | 267 => { // readlink / readlinkat(path, buf, bufsiz)
            let (ptr, outptr, len) = if nr == 267 { (a[1], a[2], a[3] as usize) } else { (a[0], a[1], a[2] as usize) };
            let path = gread_cstr(p, ptr, 256);
            let val: Vec<u8> = if path == b"/proc/self/exe" { p.argv0.clone() } else { Vec::new() };
            let n = core::cmp::min(core::cmp::min(val.len(), len), 4000);
            if n > 0 { gwrite(p, outptr, &val[..n]); }
            ret = n as i64;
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
            if prot & 4 != 0 { rights |= P_EXEC; }
            if anon {
                // Lazy: register the VMA; pages are materialised on first touch.
                push_vma(p, Vma { start: base, end: base + len, rights, backing: Backing::Anon });
                ret = base as i64;
            } else {
                let file = match p.fds.get(&fd).copied() { Some(f) => f.file, None => { ret = -9; return Some(ret); } };
                let filesz = {
                    let rf = rootfs();
                    (rf[file].1.len() as u64).saturating_sub(off).min(len)
                };
                push_vma(p, Vma {
                    start: base, end: base + len, rights,
                    backing: Backing::Rootfs { idx: Some(file), vaddr: base, off, filesz },
                });
                ret = base as i64;
            }
        }
        10 => { // mprotect(addr, len, prot)
            let addr = a[0] & !0xfff; let len = (a[1] + 0xfff) & !0xfff; let prot = a[2];
            let mut rights = P_READ | P_USER;
            if prot & 2 != 0 { rights |= P_WRITE; }
            if prot & 4 != 0 { rights |= P_EXEC; }
            let hbases: Vec<u64> = p.huge.keys().copied()
                .filter(|&hb| hb < addr + len && hb + 0x20_0000 > addr).collect();
            for hb in hbases {
                if hb >= addr && hb + 0x20_0000 <= addr + len {
                    let _ = e::vspace_protect(p.vspace, hb, rights);
                    if let Some(hp) = p.huge.get_mut(&hb) { hp.rights = rights; }
                } else {
                    let _ = split_huge_page(p, hb);
                }
            }
            set_vma_prot(p, addr, addr + len, rights);
            let mut va = addr;
            while va < addr + len {
                if p.pages.contains_key(&va) {
                    let _ = e::vspace_protect(p.vspace, va, rights);
                    if let Some(pg) = p.pages.get_mut(&va) { if rights & P_WRITE != 0 { pg.cow = false; } }
                }
                va += 0x1000;
            }
            ret = 0;
        }
        11 => { // munmap(addr, len)
            let addr = a[0] & !0xfff; let len = (a[1] + 0xfff) & !0xfff;
            // Split any huge page partially covered by this munmap; a fully
            // covered huge page is unmapped whole below.
            let hbases: Vec<u64> = p.huge.keys().copied()
                .filter(|&hb| hb < addr + len && hb + 0x20_0000 > addr).collect();
            for hb in hbases {
                if hb >= addr && hb + 0x20_0000 <= addr + len {
                    // whole huge page removed: unmap it directly
                    if let Some(hp) = p.huge.remove(&hb) {
                        let _ = e::vspace_unmap_va(p.vspace, hb);
                        let rf = frame_refs();
                        let last = match rf.get(&hp.objid) { Some(&c) => c <= 1, None => true };
                        if last { rf.remove(&hp.objid); free_frame_maybe_huge(hp.slot, hp.objid); }
                        else { *rf.get_mut(&hp.objid).unwrap() -= 1; }
                    }
                } else {
                    let _ = split_huge_page(p, hb);
                }
            }
            remove_vmas(p, addr, addr + len);
            // only walk pages that actually exist in this range
            let victims: Vec<u64> = p.pages.keys().copied()
                .filter(|&va| va >= addr && va < addr + len).collect();
            for va in victims { remove_page(p, va); }
            ret = 0;
        }
        12 => { // brk(nva)
            let nva = a[0];
            if nva == 0 { ret = p.brk_cur as i64; }
            else if nva <= p.brk_cur { p.brk_cur = nva; ret = nva as i64; }
            else {
                let from = (p.brk_cur + 0xfff) & !0xfff;
                let to = (nva + 0xfff) & !0xfff;
                // Lazy heap: one VMA; pages materialise on first access.
                push_vma(p, Vma { start: from, end: to, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon });
                p.brk_cur = nva; ret = nva as i64;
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
                let ns = mono_ns();
                let sec = 1704067200u64 + ns / 1_000_000_000;
                let usec = (ns % 1_000_000_000) / 1000;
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
            let sec = 1704067200u64 + mono_ns() / 1_000_000_000;
            if a[0] != 0 { gwrite(p, a[0], &sec.to_le_bytes()); }
            ret = sec as i64;
        }
        228 => { // clock_gettime
            let ts = a[1];
            if ts != 0 {
                let ns = mono_ns();
                let sec = 1704067200u64 + ns / 1_000_000_000;
                let nsec = ns % 1_000_000_000;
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
    let mut elf: &[u8] = executable_slice(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    if args.is_empty() { args.push(path.to_vec()); }
    let mut elf_idx = which;
    let interp = elf_interp(elf);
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
            let mut av: Vec<Vec<u8>> = Vec::new();
            av.push(ipath.clone());
            av.push(b"--library-path".to_vec());
            av.push(b"/lib/x86_64-linux-gnu".to_vec());
            av.push(path.to_vec());
            for a in args.iter().skip(1) { av.push(a.clone()); }
            args = av;
            elf = executable_slice(Some(i));
            elf_idx = Some(i);
        }
    }
    // unmap all existing pages
    clear_proc_mem(p);
    let loaded = load_elf_into(p, elf, elf_idx, None).ok_or(-12i64)?;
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
    let _ = map_info_page(p);
    let vdso = map_vdso(p);
    if vdso != 0 { auxv.push((33, vdso)); } // AT_SYSINFO_EHDR
    let envp = default_env(elf);
    let rsp = build_initial_stack(p, stack_top, &args, &envp, &auxv);
    p.argv0 = args.first().cloned().unwrap_or_default();
    Ok((loaded.entry, rsp))
}

fn main() -> ! {
    console(b"[lsrv] linux server up\n");
    // Fault endpoint: every guest syscall/fault is delivered here as a one-shot
    // Call with the faulting tid as its badge (seL4 TCB_SetFaultEndpoint).
    let ep = match e::create_endpoint(e::CAP_SEND | e::CAP_RECV | e::CAP_GRANT) {
        Some(n) => n, None => { console(b"[lsrv] ep fail\n"); e::exit(1) }
    };
    let ep_id = match e::cap_objid(ep) {
        Some(x) => x, None => { console(b"[lsrv] ep objid fail\n"); e::exit(1) }
    };
    unsafe { HANDLER_EP = ep; HANDLER_EP_ID = ep_id; }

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

    // Next fault-endpoint message: either received by recvv (initial event,
    // fault, exit, fork) or already delivered by the previous reply_recv_regs
    // (the syscall fast path combines register write-back + reply + next recv).
    let mut w = [0u64; 9];
    let mut n = 0usize;
    let mut have_msg = false;
    loop {
        if procs.iter().all(|p| p.exited) { break; }
        // Wait for the next guest event on the fault endpoint. Every delegated
        // syscall / fault arrives as a one-shot Call: words [kind, addr, rip,
        // err] (kind 1=VM fault, 2=user exception, 3=delegated syscall) and the
        // faulting task's tid as the message badge (seL4 fault endpoint).
        if !have_msg {
            n = e::recvv(ep_id, &mut w[..8]);
        }
        have_msg = false;
        if n == 0 || n == usize::MAX {
            // Aborted wait (endpoint gone) or all tasks gone.
            if procs.iter().all(|p| p.exited) { break; }
            continue;
        }
        let tid = e::msg_badge() as usize;
        let pi = match procs.iter().position(|p| p.tid == tid && !p.exited) {
            Some(i) => i,
            None => { let _ = e::reply(0); continue; }
        };
        let kind = w[0];
        // Reply to the current event and receive the next one in one syscall
        // (reply_recv_regs with no register write-back) when other guests are
        // still alive; otherwise a plain reply.
        if kind == e::FAULT_VM || kind == e::FAULT_USER {
            let faddr = w[1];
            let ferr = w[3];
            let page = faddr & !0xfff;
            let is_write = ferr & 2 != 0;
            let ok = handle_fault(&mut procs[pi], page, is_write);
            if !ok {
                let mut rw = tf_load(&procs[pi]);
                let fpc = rw[R_RIP];
                let frsp = rw[R_RSP];
                console(b"[lsrv] segv pid="); putn(procs[pi].pid); console(b" addr="); hex(faddr); console(b" pc="); hex(fpc); console(b" rsp="); hex(frsp); console(b"\n");
                let _ = e::task_kill(procs[pi].tid);
                procs[pi].exited = true;
                procs[pi].exit_code = -11; // SIGSEGV-like
                destroy_proc_space(&mut procs[pi]);
                reap_waiters(&mut procs);
                continue;
            }
            if procs.iter().any(|p| !p.exited) {
                let k = e::reply_recv_regs(ep_id, 0, &mut w, &[]);
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        if kind != e::FAULT_SYSCALL {
            if procs.iter().any(|p| !p.exited) {
                let k = e::reply_recv_regs(ep_id, 0, &mut w, &[]);
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        let mut wregs = tf_load(&procs[pi]);
        let nr = wregs[R_RAX];
        let a = [wregs[R_RDI], wregs[R_RSI], wregs[R_RDX], wregs[R_R10], wregs[R_R8], wregs[R_R9]];

        if nr == 60 || nr == 231 { // exit / exit_group
            procs[pi].exited = true;
            procs[pi].exit_code = a[0] as i32;
            let _ = e::task_kill(procs[pi].tid);
            destroy_proc_space(&mut procs[pi]);
            reap_waiters(&mut procs);
            if procs.iter().any(|p| !p.exited) {
                let k = e::reply_recv_regs(ep_id, 0, &mut w, &[]);
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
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
                    gwrite(&mut procs[pi], st_ptr, &st.to_le_bytes());
                }
                wregs[R_RAX] = pid;
                tf_store(&procs[pi], &wregs);
                let mut dead = procs.remove(j);
                destroy_proc_space(&mut dead);
                let _ = e::reply(0);
            } else {
                // No exited child yet: if the caller has NO matching child at
                // all, Linux returns -ECHILD instead of blocking (dash waits in
                // a loop until wait4 reports ECHILD). Also honour WNOHANG.
                let has_child = procs.iter().enumerate().any(|(j, cp)| {
                    j != pi && cp.parent_pid == procs[pi].pid
                        && (want <= 0 || cp.pid == want as u64)
                });
                let nohang = (a[2] as i32) & 1 != 0;
                if !has_child || nohang {
                    wregs[R_RAX] = if has_child { 0 } else { (-10i64) as u64 }; // 0 / -ECHILD
                    tf_store(&procs[pi], &wregs);
                    let _ = e::reply(0);
                } else {
                    // Block the parent until a child exits: save the one-shot
                    // reply capability (seL4 TCB_SaveCaller) and resume it later
                    // with CNode_Invoke(Reply) from reap_waiters.
                    match e::save_caller() {
                        Some(rc) => {
                            procs[pi].wait_for = Some((want, st_ptr));
                            procs[pi].wait_reply = Some(rc);
                        }
                        None => {
                            wregs[R_RAX] = (-11i64) as u64;
                            tf_store(&procs[pi], &wregs);
                            let _ = e::reply(0);
                        }
                    }
                }
            }
            continue;
        }
        if nr == 57 || nr == 58 || nr == 56 {
            let flags = if nr == 56 { a[0] } else { 0x11 };
            if nr == 56 && flags & 0x100 != 0 {
                wregs[R_RAX] = (-38i64) as u64;
                tf_store(&procs[pi], &wregs);
                let _ = e::reply(0);
                continue;
            }
            let child_opt = do_fork(&mut procs[pi], &wregs);
            match child_opt {
                Some(child) => {
                    let child_pid = child.pid;
                    procs.push(child);
                    wregs[R_RAX] = child_pid;
                    tf_store(&procs[pi], &wregs);
                    let _ = e::reply(0);
                }
                None => {
                    wregs[R_RAX] = (-11i64) as u64;
                    tf_store(&procs[pi], &wregs);
                    let _ = e::reply(0);
                }
            }
            continue;
        }

        let ret = do_syscall(&mut procs, pi, nr, a, &mut wregs);
        if let Some(v) = ret { wregs[R_RAX] = v as u64; }
        // One syscall: write the edited register context into the TCB, reply to
        // the guest, and block for the next fault-endpoint message (L4
        // reply_and_wait + seL4 ReplyRecv).
        let nrx = e::reply_recv_regs(ep_id, 0, &mut w, &wregs[..TF_WORDS]);

        if nrx == usize::MAX { continue; }
        n = nrx;
        have_msg = true;
    }
    console(b"[lsrv] all guests exited\n");
    e::exit(0)
}

/// Complete wait4 calls of parents blocked on a now-exited child: write the
/// exit status, resume the parent through its saved Reply capability, and
/// destroy the reaped child's address space.
fn reap_waiters(procs: &mut Vec<Proc>) {
    // Wait-table style pass: index the exited children by (parent_pid, pid)
    // once, then complete every blocked waiter that has a matching exited child
    // in a single sweep instead of an O(procs^2) rescan after each reaped child.
    loop {
        let mut exited: Vec<(u64, u64, usize)> = Vec::new(); // (parent_pid, pid, idx)
        for (j, cp) in procs.iter().enumerate() {
            if cp.exited { exited.push((cp.parent_pid, cp.pid, j)); }
        }
        if exited.is_empty() { break; }
        // (waiter index, reaped child index) pairs, resolved first.
        let mut done: Vec<(usize, usize)> = Vec::new();
        let mut used = alloc::vec![false; procs.len()];
        for i in 0..procs.len() {
            if procs[i].exited { continue; }
            let (want, _) = match procs[i].wait_for { Some(v) => v, None => continue };
            let parent_pid = procs[i].pid;
            let mut found = None;
            for &(pp, pid, j) in exited.iter() {
                if used[j] || j == i { continue; }
                if pp != parent_pid { continue; }
                if want > 0 && pid != want as u64 { continue; }
                found = Some(j);
                break;
            }
            if let Some(j) = found {
                used[j] = true;
                done.push((i, j));
            }
        }
        if done.is_empty() { break; }
        // Apply the wakeups before removing children (indices are stable).
        for &(i, j) in done.iter() {
            let code = procs[j].exit_code;
            let pid = procs[j].pid;
            let st_ptr = procs[i].wait_for.map(|(_, p)| p).unwrap_or(0);
            let mut w = tf_load(&procs[i]);
            if st_ptr != 0 {
                let st = ((code as u32) & 0xff) << 8;
                gwrite(&mut procs[i], st_ptr, &st.to_le_bytes());
            }
            w[R_RAX] = pid;
            tf_store(&procs[i], &w);
            procs[i].wait_for = None;
            if let Some(cap) = procs[i].wait_reply.take() {
                let ok = e::reply_cap(cap, 0);
            }
        }
        // Remove reaped children from highest index to lowest.
        let mut dead_idx: Vec<usize> = done.iter().map(|&(_, j)| j).collect();
        dead_idx.sort_unstable();
        dead_idx.reverse();
        for j in dead_idx {
            let mut dead = procs.remove(j);
            destroy_proc_space(&mut dead);
        }
    }
}

/// Resolve a guest page fault: lazily materialise a VMA page, or copy a
/// copy-on-write page. Returns false to kill the task (segfault).
fn handle_fault(p: &mut Proc, page: u64, is_write: bool) -> bool {
    let _ = is_write;
    let vma = match vma_for(p, page) {
        Some(v) => v,
        None => {
            // Legacy permissive pager: a fault on an unmapped page with no VMA
            // gets a fresh RW page (kept for raw guests that touch fixed high
            // addresses without mmap). A fault on an already-mapped page with no
            // VMA is a protection violation -> SIGSEGV.
            if p.pages.contains_key(&page) { return false; }
            return map_fresh_page(p, page, P_READ | P_WRITE | P_USER).is_some();
        }
    };
    if is_write && vma.rights & P_WRITE == 0 { return false; }
    // A page already covered by a 2 MiB huge page: mapping is installed, just
    // re-execute (the kernel refuses to map a 4 KiB page over a huge leaf).
    if p.huge.contains_key(&(page & !(0x20_0000u64 - 1))) { return true; }
    if let Some(pg) = p.pages.get(&page).copied() {
        if pg.cow && is_write {
            // COW break: copy the shared Frame into a fresh writable Frame.
            let (nslot, _nobjid) = match alloc_frame_zeroed() { Some(x) => x, None => return false };
            let mut tmp = [0u8; 4096];
            frame_read(pg.slot, 0, &mut tmp);
            frame_write(nslot, 0, &tmp);
            let rights = vma.rights | P_WRITE;
            if !e::vspace_map_rights(p.vspace, nslot, page, rights) {
                free_frame(nslot, 0); return false;
            }
            // release this Proc's reference to the shared old Frame
            release_page(&pg);
            p.pages.insert(page, Page { slot: nslot, objid: 0, cow: false });
            return true;
        }
        // Already mapped and writable (or a read fault): re-execute.
        return true;
    }
    // Anonymous VMAs that fully cover a 2 MiB-aligned range get one huge Frame
    // (one fault for 512 pages). Otherwise fall through to the 4 KiB path.
    if try_map_huge(p, page, &vma) { return true; }
    // Lazy first touch: materialise a forward window of the VMA from the
    // faulting page in one trap. File-backed (rootfs) segments are dense and
    // read through at startup, so they get a much larger window than anonymous
    // mappings (which may be large and sparse, e.g. a 2 MiB heap or a mmap).
    let win_pages: u64 = match vma.backing { Backing::Rootfs { .. } => 512, Backing::Anon => 64 };
    populate_window(p, page, win_pages, &vma)
}

/// Materialise the faulting page and a forward window of its VMA, mapping the
/// new Frames in batches (VSPACE_MAP_RANGE: up to 64 pages per invoke) instead
/// of one VSPACE_MAP per page. The faulting page is mandatory; the rest of the
/// window is best-effort (stops at the first page that cannot be materialised).
fn populate_window(p: &mut Proc, page: u64, win_pages: u64, vma: &Vma) -> bool {
    // If the page is covered by a 2 MiB huge page, split it so a 4 KiB Frame
    // slot exists (handle_fault returns early for huge pages).
    let hb = page & !(0x20_0000u64 - 1);
    if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
    let win_end = core::cmp::min(page + win_pages * 0x1000, vma.end);
    let mut cur = page;
    while cur < win_end {
        // Build the next batch: skip pages already materialised, stop at the
        // first gap that is not contiguous or beyond the window/VMA end.
        let mut va_list = [0u64; 64];
        let mut slots = [0usize; 64];
        let mut objs = [0u64; 64];
        let mut n = 0usize;
        let mut q = cur;
        while q < win_end && n < 64 {
            if p.pages.contains_key(&q) {
                // Already present: advance past it (a batch cannot span a hole
                // in the VA sequence because MAP_RANGE maps consecutive pages).
                if n == 0 { cur = q + 0x1000; q += 0x1000; continue; }
                break;
            }
            let full_page = match vma.backing {
                Backing::Rootfs { idx, vaddr, off, filesz } => {
                    if q >= vaddr && q + 0x1000 <= vaddr + filesz {
                        let fpos = off + (q - vaddr);
                        match idx {
                            Some(i) => { let rf = rootfs(); i < rf.len() && fpos + 0x1000 <= rf[i].1.len() as u64 }
                            None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                        }
                    } else { false }
                }
                Backing::Anon => false,
            };
            let (slot, objid) = match if full_page { alloc_frame_uninit() } else { alloc_frame_zeroed() } {
                Some(x) => x,
                None => break,
            };
            va_list[n] = q; slots[n] = slot; objs[n] = objid;
            n += 1;
            q += 0x1000;
        }
        if n == 0 {
            if cur == page { return false; }
            break;
        }
        // Map the batch in one invoke (<=64 pages); fall back per page.
        let mapped = e::vspace_map_range(p.vspace, &slots[..n], va_list[0], vma.rights);
        let mut ok = 0usize;
        if mapped == n as u64 {
            ok = n;
        } else {
            for k in 0..n {
                if e::vspace_map_rights(p.vspace, slots[k], va_list[k], vma.rights) { ok = k + 1; } else { break; }
            }
        }
        // Copy contents and register the successfully mapped pages.
        for k in 0..ok {
            let va = va_list[k];
            if let Backing::Rootfs { idx, vaddr, off, filesz } = vma.backing {
                let poff = va + 0x1000;
                let lo = core::cmp::max(va, vaddr);
                let hi = core::cmp::min(poff, vaddr + filesz);
                if hi > lo {
                    let fpos = off + (lo - vaddr);
                    let want = (hi - lo) as usize;
                    if let Some(i) = idx {
                        let rf = rootfs();
                        if i < rf.len() {
                            let data = &rf[i].1;
                            let start = fpos as usize;
                            if start < data.len() {
                                let cnt = core::cmp::min(want, data.len() - start);
                                frame_write(slots[k], (lo - va) as usize, &data[start..start + cnt]);
                            }
                        }
                    } else {
                        let data = INIT_GUEST_ELF;
                        let start = fpos as usize;
                        if start < data.len() {
                            let cnt = core::cmp::min(want, data.len() - start);
                            frame_write(slots[k], (lo - va) as usize, &data[start..start + cnt]);
                        }
                    }
                }
            }
            p.pages.insert(va, Page { slot: slots[k], objid: 0, cow: false });
        }
        // Release any frames that failed to map (or were never mapped).
        for k in ok..n { free_frame(slots[k], objs[k]); }
        if ok < n { break; }
        cur = q;
    }
    // Success means the faulting page itself is now materialised (a later
    // window page may legitimately fail under memory pressure).
    p.pages.contains_key(&page)
}

/// Fork a process: new VSpace, share every materialised Frame copy-on-write,
/// copy VMAs, create a TCB with the parent's full register state.
fn do_fork(parent: &mut Proc, parent_w: &[u64; 52]) -> Option<Proc> {
    let vspace = e::vspace_create()?;
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let mut child = Proc {
        pid, tid: 0, vspace, pages: BTreeMap::new(), huge: BTreeMap::new(), vmas: parent.vmas.clone(),
        brk_base: parent.brk_base, brk_cur: parent.brk_cur, mmap_next: parent.mmap_next,
        fs_base: parent.fs_base, fds: parent.fds.clone(), exited: false, exit_code: 0,
        parent_pid: parent.pid, argv0: parent.argv0.clone(), wait_for: None, wait_reply: None, vdso_base: 0,
    };
    // COW fork: share the parent's materialised Frames read-only with the child
    // and protect the parent's PTEs read-only. The first write in either process
    // faults and handle_fault copies the page. Kernel c035a4f fixed the #PF
    // shared-IST stack bug that corrupted the child's trap frame (#18), and
    // #16 (cf76bcc) made VSPACE_PROTECT invalidate the parent's writable TLB.
    split_all_huge(parent);
    // Collect the parent's pages in VA order so contiguous runs can be mapped
    // into the child and protected in the parent with batched invokes
    // (VSPACE_MAP_RANGE / VSPACE_PROTECT_RANGE: one TLB shootdown per run).
    let mut pages_sorted: Vec<(u64, Page)> = parent.pages.iter().map(|(&va, &pg)| (va, pg)).collect();
    pages_sorted.sort_unstable_by_key(|&(va, _)| va);
    let mut i = 0usize;
    while i < pages_sorted.len() {
        let (va0, pg0) = pages_sorted[i];
        let vma0 = vma_for(parent, va0);
        let x0 = if vma0.map(|v| v.rights & P_EXEC != 0).unwrap_or(false) { P_EXEC } else { 0 };
        let ro0 = P_READ | P_USER | x0;
        let np0 = pg0.cow || vma0.map(|v| v.rights & P_WRITE != 0).unwrap_or(true);
        // Extend the run while pages are contiguous and share the same ro rights
        // and the same protect decision.
        let mut j = i + 1;
        while j < pages_sorted.len() && j - i < 64 {
            let (va, pg) = pages_sorted[j];
            if va != va0 + (j - i) as u64 * 0x1000 { break; }
            let vma = vma_for(parent, va);
            let x = if vma.map(|v| v.rights & P_EXEC != 0).unwrap_or(false) { P_EXEC } else { 0 };
            let ro = P_READ | P_USER | x;
            let np = pg.cow || vma.map(|v| v.rights & P_WRITE != 0).unwrap_or(true);
            if ro != ro0 || np != np0 { break; }
            j += 1;
        }
        let n = j - i;
        let mut slots = [0usize; 64];
        for k in 0..n { slots[k] = pages_sorted[i + k].1.slot; }
        let mapped = e::vspace_map_range(vspace, &slots[..n], va0, ro0);
        if mapped != n as u64 {
            // Fall back to per-page mapping for the run (and fail if any fails).
            for k in i..j {
                let (va, pg) = pages_sorted[k];
                if !e::vspace_map_rights(vspace, pg.slot, va, ro0) { return None; }
            }
        }
        for k in i..j {
            let (va, pg) = pages_sorted[k];
            // Resolve the Frame object id (adds the parent's own mapping ref the
            // first time the page is shared) and add the child's reference.
            let oid = if let Some(p) = parent.pages.get_mut(&va) {
                let o = resolve_page_objid(p);
                p.cow = true;
                o
            } else { 0 };
            frame_ref_inc(oid);
            child.pages.insert(va, Page { slot: pg.slot, objid: oid, cow: np0 });
        }
        if np0 {
            let r = e::vspace_protect_range(parent.vspace, va0, n as u64, ro0);
            if r != n as u64 {
                for k in i..j {
                    let (va, _) = pages_sorted[k];
                    let _ = e::vspace_protect(parent.vspace, va, ro0);
                }
            }
        }
        i = j;
    }
    let _ = map_info_page(&mut child);
    let _ = map_vdso(&mut child);
    // Child starts from a TCB register context seeded with the parent's full
    // register frame (TCB_WriteRegisters before start; enter_user_frame).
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

    // create the child TCB in the new VSpace, seed its register context, bind
    // the fault endpoint and start it.
    let tid = e::create_task_in_vspace(child.vspace, parent_w[R_RIP], parent_w[R_RSP], 0)?;
    child.tid = tid;
    if e::write_regs(tid, &w[..TF_WORDS]).is_none() { return None; }
    if !e::set_fault_endpoint(tid, Some(unsafe { HANDLER_EP })) { return None; }
    if !e::set_delegate(tid, true) { return None; }
    if child.fs_base != 0 { let _ = e::set_tls(tid, child.fs_base); }
    if !e::start_task(tid) { return None; }
    Some(child)
}

e::easy_entry!(main);
