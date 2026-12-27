//! common — reusable ABI-agnostic mechanism layer for easyos ring-3 servers
//! (linuxserver today; freebsdserver / illumosserver next).
//!
//! Owns the machinery every ABI server needs on easyos, independent of the
//! guest ABI:
//!   * the free-list global allocator (small static heap + untyped-backed
//!     arenas grown on demand),
//!   * persistent FRAME_MAP caching (frame_read/frame_write) and SharedPage
//!     tracking,
//!   * the 4 KiB / 2 MiB Frame pool, Frame object refcounts and retype arena,
//!   * guest address-space state: lazy VMAs, materialised Pages, huge pages,
//!     gread/gwrite, shared read-only file-page cache (FCACHE),
//!   * ELF64 loading (ET_EXEC/ET_DYN) and PT_INTERP parsing.
//!
//! An ABI server embeds this module (`mod common; use common::*;`) and
//! provides two hooks:
//!   * `GuestFs` — how its VFS sizes/reads file-backed VMA pages into Frames,
//!   * `AsCtx` — how its process type exposes VSpace / pages / huge / vmas.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use crate::compat as e;

/// Reference-counted mutable state shared between the threads of a process
/// (CLONE_VM/CLONE_FILES): every thread of a thread group points at the same
/// `Shared` instance, so mmap/fault/fd-table updates by one thread are
/// immediately visible to all of them. The Linux ABI server is single-threaded
/// and never holds two overlapping mutable borrows, so interior mutability
/// through UnsafeCell is safe here.
pub struct Shared<T>(Rc<UnsafeCell<T>>);
impl<T> Shared<T> {
    pub fn new(v: T) -> Self { Shared(Rc::new(UnsafeCell::new(v))) }
    pub fn clone_shallow(&self) -> Self { Shared(self.0.clone()) }
}
impl<T> core::ops::Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T { unsafe { &*self.0.get() } }
}
impl<T> core::ops::DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T { unsafe { &mut *self.0.get() } }
}
impl<T: Clone> Clone for Shared<T> {
    fn clone(&self) -> Self { Shared::new((**self).clone()) }
}

// --- free-list allocator over a static heap ---
// linuxserver is long-lived: guest processes (Xorg, X clients) make many
// short-lived allocations per syscall (Vecs, BTreeMap nodes, path buffers), so
// a bump allocator exhausts the heap. This is a first-fit allocator with a
// sorted free list and coalescing; every allocation carries a 16-byte header
// immediately before the returned pointer holding its block start and size,
// so arbitrary power-of-two alignment is supported.
// The static part of the heap lives in .bss and must stay small: the kernel
// loads each task's ELF from the small kernel-private PMM pool (32 MiB reserve
// in the seL4-align boot model), so a multi-megabyte static heap would make
// spawning linuxserver fail or fragment the pool. The heap grows on demand in
// 16 MiB arenas carved from this task's untyped memory (seL4: all memory comes
// from untyped caps) and mapped through SharedRegion capabilities.
pub const HEAP_SIZE: usize = 1 << 20;
pub const HEAP_ARENA_PAGES: u64 = 4096; // 16 MiB growth arena
/// Upper bound on server heap growth (regions are 2 MiB chunks; 2048 regions
/// = 4 GiB, well above any desktop session's needs).  The previous cap of
/// 256 regions silently limited the heap to 512 MiB and caused OOM panics
/// under 4 GiB guests.
#[repr(align(16))]
pub struct HeapMem([u8; HEAP_SIZE]);
static mut HEAP: HeapMem = HeapMem([0; HEAP_SIZE]);

#[repr(C)]
pub struct FreeBlk { size: usize, next: *mut FreeBlk }
#[repr(C)]
pub struct AllocHdr { block: *mut u8, size: usize }

static mut FREE_HEAD: *mut FreeBlk = core::ptr::null_mut();
static mut HEAP_READY: bool = false;
// Region caps backing growth arenas (kept alive; the kernel object persists
// while any cap references it, and the VA mapping lives in our VSpace).
static mut HEAP_ARENAS: Option<Vec<usize>> = None;

/// Add a free block (arena) to the address-sorted free list, coalescing with
/// neighbours when the VA happens to be adjacent.
unsafe fn heap_add_arena(block: *mut u8, size: usize) {
    let mut prev: *mut FreeBlk = core::ptr::null_mut();
    let mut cur = FREE_HEAD;
    while !cur.is_null() && (cur as usize) < (block as usize) {
        prev = cur;
        cur = (*cur).next;
    }
    let nb = block as *mut FreeBlk;
    (*nb).size = size;
    (*nb).next = cur;
    if prev.is_null() { FREE_HEAD = nb; } else { (*prev).next = nb; }
    if !cur.is_null() && (nb as usize) + (*nb).size == cur as usize {
        (*nb).size += (*cur).size;
        (*nb).next = (*cur).next;
    }
    if !prev.is_null() && (prev as usize) + (*prev).size == nb as usize {
        (*prev).size += (*nb).size;
        (*prev).next = (*nb).next;
    }
}

/// Grow the heap by one untyped-backed arena. Returns false if the untyped
/// pool cannot supply it (or we are not running on easyos).
unsafe fn heap_grow(need: usize) -> bool {
    if HEAP_ARENAS.is_none() { HEAP_ARENAS = Some(Vec::new()); }
    if HEAP_ARENAS.as_ref().unwrap().len() >= 2048 { return false; }
    // A single allocation can be larger than the default 16 MiB arena (e.g.
    // reading a large ELF like Hyprland's 17 MB binary). Size the arena so the
    // request fits, with 16 MiB of slack for smaller allocations.
    let mut pages = HEAP_ARENA_PAGES;
    let want = ((need as u64 + 0x1000 - 1) / 0x1000) + HEAP_ARENA_PAGES;
    if want > pages { pages = want; }
    if pages > 4096 { pages = 4096; } // 16 MiB cap per arena (24-bit untyped)
    // Grow in 2 MiB (512-page) chunks: each chunk is one 2 MiB Frame from the
    // service RAM untyped; a large arena request simply adds several chunks.
    let mut left = pages;
    while left > 0 {
        let chunk = core::cmp::min(left, 512);
        let rgn = match e::region_create_scatter(chunk) { Some(r) => r, None => return false };
        let va = match e::region_map(rgn) { Some(v) => v, None => return false };
        HEAP_ARENAS.as_mut().unwrap().push(rgn);
        heap_add_arena(va as *mut u8, (chunk as usize) * 4096);
        left -= chunk;
    }
    true
}

pub struct HeapAlloc;
unsafe impl core::alloc::GlobalAlloc for HeapAlloc {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let heap_base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        if !HEAP_READY {
            let b = heap_base as *mut FreeBlk;
            (*b).size = HEAP_SIZE;
            (*b).next = core::ptr::null_mut();
            FREE_HEAD = b;
            HEAP_READY = true;
        }
        let align = if layout.align() < 16 { 16 } else { layout.align() };
        let size = (layout.size().max(1) + 15) & !15;
        for _attempt in 0..65 {
            // First fit over the address-sorted free list.
            let mut prev: *mut FreeBlk = core::ptr::null_mut();
            let mut cur = FREE_HEAD;
            while !cur.is_null() {
                let base = cur as usize;
                let blk_size = (*cur).size;
                let user = (base + 16 + align - 1) & !(align - 1);
                let need_end = user + size;
                if need_end <= base + blk_size {
                    let next = (*cur).next;
                    let total = base + blk_size - base;
                    let mut used = need_end - base;
                    let rem = base + blk_size - need_end;
                    if rem >= 32 {
                        // Split: keep the leading allocated part, free the tail.
                        let tail = need_end as *mut FreeBlk;
                        (*tail).size = rem;
                        (*tail).next = next;
                        if prev.is_null() { FREE_HEAD = tail; } else { (*prev).next = tail; }
                        used = need_end - base;
                    } else {
                        used = total;
                        if prev.is_null() { FREE_HEAD = next; } else { (*prev).next = next; }
                    }
                    let hdr = (user - 16) as *mut AllocHdr;
                    (*hdr).block = base as *mut u8;
                    (*hdr).size = used;
                    return user as *mut u8;
                }
                prev = cur;
                cur = (*cur).next;
            }
            // Out of free space: grow with an untyped-backed arena and retry.
            // (Growth uses only kernel invokes, never the Rust allocator.)
            if !heap_grow(size + 16) { break; }
        }
        e::console_write(b"[lsrv] OOM heap size="); putn(layout.size() as u64); e::console_write(b"\n");
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: core::alloc::Layout) {
        if ptr.is_null() { return; }
        let hdr = (ptr as usize - 16) as *mut AllocHdr;
        let block = (*hdr).block;
        let size = (*hdr).size;
        if size < 16 { return; }
        // Insert into the address-sorted free list (coalescing neighbours).
        heap_add_arena(block, size);
    }
}
#[global_allocator]
static ALLOC: HeapAlloc = HeapAlloc;

pub const P_READ: u8 = 1;
pub const P_WRITE: u8 = 2;
pub const P_USER: u8 = 4;
/// Kernel map::EXEC (bit 3). All mappings are NX by default since kernel
/// bdd0e10; executable pages must request this bit explicitly.
pub const P_EXEC: u8 = 8;

pub fn console(s: &[u8]) { e::console_write(s); }

pub fn hex(v: u64) {
    let h = b"0123456789abcdef";
    let mut b = [0u8; 16];
    let mut x = v;
    for i in (0..16).rev() { b[i] = h[(x & 0xf) as usize]; x >>= 4; }
    console(&b);
}
pub fn putn(v: u64) {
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
pub fn mono_ns() -> u64 { e::clock_ns() }

pub fn mono_ms() -> u64 {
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
    mono_ms()
    }
}

// ---- little-endian helpers ----
pub fn rd16(d: &[u8], o: usize) -> u64 { u16::from_le_bytes([d[o], d[o+1]]) as u64 }
pub fn rd32(d: &[u8], o: usize) -> u64 { u32::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3]]) as u64 }
pub fn rd64(d: &[u8], o: usize) -> u64 {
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
pub const F_SLOT_CAP: usize = 1 << 16; // 64k slots (bounded server-side frame cache)

pub fn fmap_init() {
    unsafe {
        if F_SLOT_VA.is_none() { F_SLOT_VA = Some(alloc::vec![0usize; F_SLOT_CAP]); }
        if F_VA_OWNER.is_none() { F_VA_OWNER = Some(BTreeMap::new()); }
    }
}

pub fn fmap_forget(slot: usize) {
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

/// The kernel's FRAME_MAP 4 KiB window has a finite number of slots (16K).
/// linuxserver keeps FRAME_MAP mappings cached per Frame slot for fast
/// server-side access (frame_read/frame_write), but a guest with many large
/// shared libraries can have more live guest pages than the window holds. Keep
/// the cache bounded and evict the oldest mappings (FIFO) so a new FRAME_MAP
/// always succeeds; an evicted Frame is simply re-mapped on next access.
pub const FMAP_MAX: usize = 8192;
static mut FMAP_RING: Option<Vec<usize>> = None;
static mut FMAP_RING_HEAD: usize = 0;
static mut FMAP_COUNT: usize = 0;

pub fn fmap_evict_oldest() -> bool {
    unsafe {
        if FMAP_RING.is_none() { FMAP_RING = Some(Vec::with_capacity(FMAP_MAX)); }
        let ring = FMAP_RING.as_mut().unwrap();
        while !ring.is_empty() {
            let idx = FMAP_RING_HEAD % ring.len();
            let slot = ring[idx];
            FMAP_RING_HEAD += 1;
            let va = if slot < F_SLOT_CAP { F_SLOT_VA.as_ref().unwrap()[slot] } else { 0 };
            if va != 0 {
                fmap_forget(slot);
                FMAP_COUNT = FMAP_COUNT.saturating_sub(1);
                return true;
            }
            // Already forgotten through another path; drop the stale entry.
            ring.remove(idx);
        }
        false
    }
}
pub fn fmap_remember(slot: usize) {
    unsafe {
        if FMAP_RING.is_none() { FMAP_RING = Some(Vec::with_capacity(FMAP_MAX)); }
        if slot < F_SLOT_CAP {
            FMAP_RING.as_mut().unwrap().push(slot);
            FMAP_COUNT += 1;
        }
    }
}

#[inline]
pub fn fmap_va(slot: usize) -> Option<usize> {
    unsafe {
        if F_SLOT_VA.is_none() { fmap_init(); }
        if slot < F_SLOT_CAP {
            let cached = F_SLOT_VA.as_ref().unwrap()[slot];
            if cached != 0 { return Some(cached); }
        }
        // Bound the cache: evict oldest mappings before adding a new one.
        while FMAP_COUNT >= FMAP_MAX {
            if !fmap_evict_oldest() { break; }
        }
        let mut va = match e::map_frame(slot) {
            Some(v) => v,
            None => {
                // Window still full of live mappings: evict a batch and retry.
                let mut evicted = 0usize;
                while evicted < 512 {
                    if !fmap_evict_oldest() { break; }
                    evicted += 1;
                }
                if evicted == 0 { return None; }
                e::map_frame(slot)?
            }
        };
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
        fmap_remember(slot);
        Some(va)
    }
}

/// Map a SharedPage into the server and drop any stale cached FRAME_MAP
/// entry at the returned VA.
///
/// The kernel's FRAME_MAP and PAGE_MAP VA windows overlap on x86_64: FRAME_MAP
/// uses slots 0x80..0x4080 and SharedPage PAGE_MAP slots start at 0x2000, so a
/// PAGE_MAP can silently replace a server's cached Frame PTE. If we keep using
/// the cached VA, frame_read/frame_write then touch the shared page instead of
/// the guest Frame (observed as an Xfce client's stdout turning into fb pixel
/// bytes). Invalidate the Frame slot that owned this VA; the PTE now belongs to
/// the SharedPage, so we must NOT FRAME_UNMAP it.
pub fn map_shared_tracked(slot: usize) -> Option<usize> {
    let va = e::map_shared(slot)?;
    unsafe {
        if F_VA_OWNER.is_none() { fmap_init(); }
        if let Some(&old) = F_VA_OWNER.as_ref().unwrap().get(&va) {
            if old < F_SLOT_CAP {
                F_SLOT_VA.as_mut().unwrap()[old] = 0;
            }
            F_VA_OWNER.as_mut().unwrap().remove(&va);
        }
    }
    Some(va)
}

pub fn frame_read(slot: usize, off: usize, out: &mut [u8]) {
    if let Some(va) = fmap_va(slot) {
        let src = unsafe { core::slice::from_raw_parts((va + off) as *const u8, out.len()) };
        out.copy_from_slice(src);
    }
}
pub fn frame_write(slot: usize, off: usize, data: &[u8]) {
    if let Some(va) = fmap_va(slot) {
        let dst = unsafe { core::slice::from_raw_parts_mut((va + off) as *mut u8, data.len()) };
        dst.copy_from_slice(data);
    }
}

/// Where a lazy VMA's contents come from when a page is first touched.
#[derive(Clone, Copy)]
pub enum Backing {
    /// zero-filled anonymous page
    Anon,
    /// virtual /dev/fb0: pages are pre-mapped SharedPages (Page.fb = true)
    Fb,
    /// shared memory object (memfd / /dev/shm): pages live in SHM_FILES and are
    /// mapped into every process that maps the same object (MAP_SHARED).
    Shm { id: usize },
    /// phantom DRM dumb buffer mmap (drm_virt.rs): pages are the dumb
    /// buffer's own Frames owned by DrmState (not the process, not pooled).
    Drm { handle: u32 },
    /// bytes from VFS node `idx` at file offset `off + (va - vaddr)`,
    /// for the first `filesz` bytes of the region [vaddr, vaddr+filesz);
    /// `None` = INIT_GUEST_ELF (the compile-time single-guest fast path)
    File { idx: Option<usize>, vaddr: u64, off: u64, filesz: u64 },
}

/// Clip a VMA to [new_start, new_end) (which must be inside the old range),
/// adjusting file-backed offsets so a split piece still maps the right bytes.
pub fn clip_vma(v: &Vma, new_start: u64, new_end: u64) -> Vma {
    let delta = new_start - v.start;
    let mut out = Vma { start: new_start, end: new_end, rights: v.rights, backing: v.backing };
    if delta != 0 {
        if let Backing::File { idx, vaddr, off, filesz } = out.backing {
            let fsz = filesz.saturating_sub(delta);
            out.backing = Backing::File { idx, vaddr: vaddr + delta, off: off + delta, filesz: fsz };
        }
    }
    out
}

/// A lazily-populated virtual memory region. Pages are materialised on first
/// access (fault or server gread/gwrite), so mmap/brk/stack/exec cost is O(1)
/// in the kernel instead of 2 microkernel syscalls per page.
#[derive(Clone, Copy)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub rights: u8,
    pub backing: Backing,
}

/// A materialised guest page: its Frame cap slot, object id (for reclaim),
/// and COW state (shared read-only after fork; copied on first write).
#[derive(Clone, Copy)]
pub struct Page {
    pub slot: usize,
    pub objid: u64,
    pub cow: bool,
    /// true for a page directly mapped from the zone framebuffer SharedPages
    /// (owned by the zone fb, not pooled/freed by linuxserver)
    pub fb: bool,
    /// true for a page mapped from a shared-memory object (memfd / /dev/shm).
    /// The Frame is owned by the ShmFile page table and shared by every
    /// mapping of that object: it must NOT be released into the frame pool
    /// when one mapping is unmapped (doing so would recycle a live shared
    /// Frame into an unrelated process's heap -> cross-process memory
    /// corruption). Fork keeps these mappings shared (not COW).
    pub shm: bool,
    /// true for a read-only file-backed page from the shared page cache
    /// (FCACHE). The Frame is owned by the cache and mapped read-only into
    /// every process loading the same file page; never pooled/freed here.
    pub fcache: bool,
    /// true when this executable page had one or more `syscall` instructions
    /// rewritten to `ud2` (seL4 has no syscall delegation; #UD traps to the
    /// server as a UserException fault). A #UD on a patched page is a Linux
    /// syscall, a #UD elsewhere is a real SIGILL.
    pub patched: bool,
}

/// A 2 MiB huge page (Frame of FRAME_SIZE_2M) mapped at a 2 MiB-aligned VA.
#[derive(Clone, Copy)]
pub struct HugePage {
    pub slot: usize,
    pub objid: u64,
    pub rights: u8,
    /// Shared / device-backed (fb, shm, ...) huge mappings are never split,
    /// COW-shared or freed into the pool (same ownership rule as Page::fb).
    pub shared: bool,
}

/// File-backed VMA hook: how the ABI server's VFS provides file pages.
pub trait GuestFs {
    /// Byte size of VFS node `idx`.
    fn size_of(&self, idx: usize) -> u64;
    /// True if node `idx` is lazily backed (eligible for the shared page cache).
    fn is_lazy(&self, idx: usize) -> bool;
    /// Copy up to `want` bytes at file offset `fpos` of node `idx` (None =
    /// the server's compile-time fallback image) into Frame `slot` at `dst_off`.
    fn copy_to_frame(&self, idx: Option<usize>, fpos: usize, want: usize, slot: usize, dst_off: usize);
    /// Byte size of the fallback embedded image (0 if none).
    fn fallback_size(&self) -> u64;
    /// A page owned outside the Frame pool (fb / shm / fcache) was dropped by
    /// one process (munmap or exit); release any server-side reference.
    fn release_shared(&self, _pg: &Page) {}
    /// Rewrite guest `syscall` instructions in one executable page to
    /// `ud2`. `idx`/`fpos` identify the backing file page so the
    /// implementation can use the ELF's own metadata (`.eh_frame_hdr`) to
    /// tell a real `syscall` from a `0f 05` byte pair inside another
    /// instruction. `fpos` is the file offset of `buf[0]` (may be negative
    /// for a partial leading page). Returns true when the page was patched.
    fn patch_exec_page(&self, _buf: &mut [u8], _idx: Option<usize>, _fpos: i64) -> bool { false }
}

static mut FS_HOOK: Option<&'static dyn GuestFs> = None;

/// Register the ABI server's VFS hook (called once at startup).
pub fn set_guest_fs(fs: &'static dyn GuestFs) {
    unsafe { FS_HOOK = Some(fs); }
}

fn fs_size_of(idx: usize) -> u64 {
    unsafe { match FS_HOOK { Some(f) => f.size_of(idx), None => 0 } }
}
fn fs_is_lazy(idx: usize) -> bool {
    unsafe { match FS_HOOK { Some(f) => f.is_lazy(idx), None => false } }
}
fn fs_copy_to_frame(idx: Option<usize>, fpos: usize, want: usize, slot: usize, dst_off: usize) {
    unsafe { if let Some(f) = FS_HOOK { f.copy_to_frame(idx, fpos, want, slot, dst_off); } }
}
fn fs_fallback_size() -> u64 {
    unsafe { match FS_HOOK { Some(f) => f.fallback_size(), None => 0 } }
}
pub fn fs_patch_exec_page(buf: &mut [u8], idx: Option<usize>, fpos: i64) -> bool {
    unsafe { match FS_HOOK { Some(f) => f.patch_exec_page(buf, idx, fpos), None => false } }
}

/// Address-space hook: exposes a process's VSpace and guest memory maps to
/// the mechanism layer without coupling `common` to the ABI's Proc type.
pub trait AsCtx {
    fn vspace(&self) -> usize;
    fn vspace_mut(&mut self) -> &mut usize;
    fn pages(&self) -> &BTreeMap<u64, Page>;
    fn pages_mut(&mut self) -> &mut BTreeMap<u64, Page>;
    fn huge(&self) -> &BTreeMap<u64, HugePage>;
    fn huge_mut(&mut self) -> &mut BTreeMap<u64, HugePage>;
    fn vmas(&self) -> &Vec<Vma>;
    fn vmas_mut(&mut self) -> &mut Vec<Vma>;
}

/// Global reference counts for Frame objects (keyed by object id). Frames are
/// shared read-only between parent and child by `fork`; each Proc that maps a
/// Frame holds one reference. When the last reference drops, the Frame object
/// is destroyed (which also frees its physical page).
static mut FRAME_REFS: Option<BTreeMap<u64, u32>> = None;
pub fn frame_refs() -> &'static mut BTreeMap<u64, u32> {
    unsafe { if FRAME_REFS.is_none() { FRAME_REFS = Some(BTreeMap::new()); } FRAME_REFS.as_mut().unwrap() }
}
pub fn frame_ref_inc(objid: u64) {
    if objid == 0 { return; } // private page: no shared refcount
    *frame_refs().entry(objid).or_insert(0) += 1;
}
/// Resolve a Page's Frame object id lazily (0 = not resolved yet) and register
/// this Proc's own mapping reference. Only pages that are actually shared
/// (fork) need the server-side refcount, so a private page never pays a
/// CAP_OBJID invoke.
pub fn resolve_page_objid(pg: &mut Page) -> u64 {
    if pg.objid == 0 {
        // seL4 has no kernel object ids; the server-side Frame cap slot is
        // the stable identity of the Frame (dup caps are per-mapping only).
        if let Some(oid) = e::cap_objid(pg.slot) {
            pg.objid = oid;
            frame_ref_inc(oid);
        }
    }
    pg.objid
}
/// Release one Proc's reference to `pg`; pool/destroy the Frame when it was the
/// last reference. objid == 0 means a private (never shared) page.
pub fn release_page(pg: &Page) {
    if pg.fb || pg.shm || pg.fcache { // owned by the zone fb / shm / file cache, not pooled
        unsafe { if let Some(f) = FS_HOOK { f.release_shared(pg); } }
        return;
    }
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
pub fn frame_pool() -> &'static mut Vec<(usize, u64, bool)> {
    unsafe { if FRAME_POOL.is_none() { FRAME_POOL = Some(Vec::new()); } FRAME_POOL.as_mut().unwrap() }
}
pub fn free_frame(slot: usize, objid: u64) {
    // Keep the server's FRAME_MAP of a pooled Frame alive: forgetting it costs
    // an UNMAP_FRAME invoke and reusing it costs a FRAME_MAP invoke per page.
    // The mapping is still valid for the pooled Frame; the VA is revalidated by
    // fmap_va() (which handles VA collisions with other live Frames).
    frame_pool().push((slot, objid, true));
}
/// 2 MiB Frame pool (slots of retyped 2 MiB frames, kept for reuse).
static mut HUGE_POOL: Option<Vec<(usize, u64)>> = None;
pub fn huge_pool() -> &'static mut Vec<(usize, u64)> {
    unsafe { if HUGE_POOL.is_none() { HUGE_POOL = Some(Vec::new()); } HUGE_POOL.as_mut().unwrap() }
}
/// Cached untyped region for carving 2 MiB frames: (untyped cap slot, next
/// byte offset, total bytes). One 16 MiB untyped yields eight 2 MiB frames.
static mut HUGE_UNTYPED: Option<(usize, u64, u64)> = None;
pub fn alloc_huge_frame() -> Option<(usize, u64)> {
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
pub fn huge_objids() -> &'static mut BTreeMap<u64, bool> {
    unsafe { if HUGE_OBJIDS.is_none() { HUGE_OBJIDS = Some(BTreeMap::new()); } HUGE_OBJIDS.as_mut().unwrap() }
}
pub fn free_frame_maybe_huge(slot: usize, objid: u64) {
    if huge_objids().remove(&objid).is_some() {
        huge_pool().push((slot, objid));
    } else {
        free_frame(slot, objid);
    }
}
/// Try to map the 2 MiB huge page covering `page` for an anonymous VMA.
/// Returns true if the whole 2 MiB range is now mapped (via a huge Frame).
pub fn try_map_huge<P: AsCtx>(p: &mut P, page: u64, vma: &Vma) -> bool {
    // seL4 has no VSPACE_SPLIT: a 2 MiB huge Frame cannot be split into 4 KiB
    // leaves for COW/fork, so huge pages stay disabled on this ABI and all
    // mappings use 4 KiB Frames.
    let _ = (p, page, vma);
    false
}

/// Split a 2 MiB huge page into 512 materialised 4 KiB Pages (keeps the same
/// Frame object; kernel VSPACE_SPLIT installs the 512 PTEs and bumps the
/// frame's mapping refs to 512). Returns false if the split failed.
pub fn split_huge_page<P: AsCtx>(p: &mut P, hb: u64) -> bool {
    let hp = match p.huge().get(&hb).copied() { Some(h) => h, None => return false };
    if hp.shared { return false; }
    if !e::vspace_split(p.vspace(), hb) { return false; }
    p.huge_mut().remove(&hb);
    // server-side refcount: one mapping ref per 4 KiB leaf now.
    {
        let rf = frame_refs();
        rf.insert(hp.objid, 512);
    }
    for k in 0..512u64 {
        p.pages_mut().insert(hb + k * 0x1000, Page { slot: hp.slot, objid: hp.objid, cow: false, fb: false, shm: false, fcache: false, patched: false });
    }
    true
}
/// Split every huge page of `p` (used before fork, which COW-shares 4 KiB
/// pages).
pub fn split_all_huge<P: AsCtx>(p: &mut P) {
    let bases: Vec<u64> = p.huge().keys().copied().collect();
    for hb in bases { let _ = split_huge_page(p, hb); }
}
/// Dedicated Untyped capability the server owns for 4 KiB Frame retype:
/// (untyped cap slot, next page offset, total pages). Mirrors the seL4 model:
/// the caller supplies the untyped memory and the destination range; easyrt
/// only wraps the batched Untyped_Retype invoke (no hidden arena).
static mut FRAME_UNTYPED: Option<(usize, u64, u64)> = None;
pub const FRAME_BATCH: usize = 64;
pub const FRAME_ARENA_PAGES: u64 = 1024;

/// Allocate a Frame, reusing a pooled one when available, zeroed.
/// Refills the pool with ONE batched Untyped_Retype (up to 64 Frames) from the
/// server-owned untyped region, so the syscall round-trip is amortised on the
/// demand-paging hot path.
pub fn alloc_frame_zeroed() -> Option<(usize, u64)> {
    alloc_frame_inner(true)
}
/// Allocate a Frame without zeroing it. The caller must overwrite the whole
/// page (e.g. a full-page rootfs copy) before exposing it to the guest.
pub fn alloc_frame_uninit() -> Option<(usize, u64)> {
    alloc_frame_inner(false)
}
pub fn alloc_frame_inner(need_zero: bool) -> Option<(usize, u64)> {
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
pub fn gread<P: AsCtx>(p: &mut P, va: u64, out: &mut [u8]) -> usize {
    ensure_pages(p, va, out.len());
    let mut done = 0usize;
    while done < out.len() {
        let cur = va + done as u64;
        let page = cur & !0xfff;
        let hb = page & !(0x20_0000u64 - 1);
        if let Some(hp) = p.huge().get(&hb).copied() {
            // 2 MiB mapping (e.g. the displayd framebuffer arena): read through
            // the server's own mapping of the frame at the in-page offset.
            let slot = hp.slot;
            let off = (cur & 0x1f_ffff) as usize;
            let chunk = core::cmp::min(0x20_0000 - off, out.len() - done);
            frame_read(slot, off, &mut out[done..done + chunk]);
            done += chunk;
            continue;
        }
        if !p.pages().contains_key(&page) { let _ = populate_page(p, page); }
        let slot = match p.pages().get(&page) { Some(pg) => pg.slot, None => break };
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
pub fn ensure_pages<P: AsCtx>(p: &mut P, va: u64, len: usize) {
    if len == 0 { return; }
    let first = va & !0xfff;
    let last = (va + len as u64 - 1) & !0xfff;
    let mut page = first;
    while page <= last {
        if p.pages().contains_key(&page) || p.huge().contains_key(&(page & !(0x20_0000u64 - 1))) {
            page += 0x1000;
            continue;
        }
        let vma = match vma_for(p, page) { Some(v) => v, None => { page += 0x1000; continue; } };
        if matches!(vma.backing, Backing::Drm { .. }) { page += 0x1000; continue; }
        let end = core::cmp::min(last + 0x1000, vma.end);
        // Build one batch of up to 64 contiguous missing pages.
        let mut vas = [0u64; 64];
        let mut slots = [0usize; 64];
        let mut cached = [false; 64];
        let mut n = 0usize;
        let mut q = page;
        while q < end && n < 64 && !p.pages().contains_key(&q) {
            if let Some(cslot) = fcache_for_vma(&vma, q) {
                vas[n] = q; slots[n] = cslot; cached[n] = true;
                n += 1; q += 0x1000;
                continue;
            }
            let full_page = match vma.backing {
                Backing::File { idx, vaddr, off, filesz } => {
                    if q >= vaddr && q + 0x1000 <= vaddr + filesz {
                        let fpos = off + (q - vaddr);
                        match idx {
                            Some(i) => fpos + 0x1000 <= fs_size_of(i),
                            None => fpos + 0x1000 <= fs_fallback_size(),
                        }
                    } else { false }
                }
                Backing::Anon | Backing::Fb | Backing::Shm { .. } | Backing::Drm { .. } => false,
            };
            let (slot, _) = match if full_page { alloc_frame_uninit() } else { alloc_frame_zeroed() } {
                Some(x) => x,
                None => break,
            };
            vas[n] = q; slots[n] = slot; cached[n] = false;
            n += 1;
            q += 0x1000;
        }
        if n == 0 { page += 0x1000; continue; }
        let mut ok = 0usize;
        // Cached pages must be mapped read-only (they are shared across
        // processes); writable private pages use the VMA rights.
        let all_cached = cached[..n].iter().all(|&c| c);
        let any_cached = cached[..n].iter().any(|&c| c);
        if !any_cached {
            if e::vspace_map_range(p.vspace(), &slots[..n], vas[0], vma.rights) == n as u64 {
                ok = n;
            } else {
                for k in 0..n {
                    if e::vspace_map_rights(p.vspace(), slots[k], vas[k], vma.rights) { ok = k + 1; } else { break; }
                }
            }
        } else if all_cached {
            // All shared cache pages: one range map with read-only rights.
            if e::vspace_map_range(p.vspace(), &slots[..n], vas[0], vma.rights & !P_WRITE) == n as u64 {
                ok = n;
            } else {
                for k in 0..n {
                    if e::vspace_map_rights(p.vspace(), slots[k], vas[k], vma.rights & !P_WRITE) { ok = k + 1; } else { break; }
                }
            }
        } else {
            let mut all_ok = true;
            for k in 0..n {
                let r = if cached[k] { vma.rights & !P_WRITE } else { vma.rights };
                if !e::vspace_map_rights(p.vspace(), slots[k], vas[k], r) { all_ok = false; break; }
            }
            if all_ok { ok = n; }
        }
        for k in 0..ok {
            let qv = vas[k];
            if cached[k] {
                let patched = fcache_is_patched(slots[k]);
                p.pages_mut().insert(qv, Page { slot: slots[k], objid: 0, cow: true, fb: false, shm: false, fcache: true, patched });
                continue;
            }
            if let Backing::File { idx, vaddr, off, filesz } = vma.backing {
                let poff = qv + 0x1000;
                let lo = core::cmp::max(qv, vaddr);
                let hi = core::cmp::min(poff, vaddr + filesz);
                if hi > lo {
                    let fpos = (off + (lo - vaddr)) as usize;
                    let want = (hi - lo) as usize;
                    fs_copy_to_frame(idx, fpos, want, slots[k], (lo - qv) as usize);
                }
            }
            let (pidx, pfpos) = match vma.backing {
                Backing::File { idx, vaddr, off, .. } => (idx, off as i64 + qv as i64 - vaddr as i64),
                _ => (None, 0i64),
            };
            let patched = if vma.rights & P_EXEC != 0 { patch_private_exec_page(slots[k], pidx, pfpos) } else { false };
            p.pages_mut().insert(qv, Page { slot: slots[k], objid: 0, cow: false, fb: false, shm: false, fcache: false, patched });
        }
        for k in ok..n { if !cached[k] { free_frame(slots[k], 0); } }
        page = q;
    }
}

pub fn gwrite<P: AsCtx>(p: &mut P, va: u64, data: &[u8]) -> usize {
    let mut done = 0usize;
    while done < data.len() {
        let cur = va + done as u64;
        let page = cur & !0xfff;
        let hb = page & !(0x20_0000u64 - 1);
        if let Some(hp) = p.huge().get(&hb).copied() {
            let slot = hp.slot;
            let off = (cur & 0x1f_ffff) as usize;
            let chunk = core::cmp::min(0x20_0000 - off, data.len() - done);
            frame_write(slot, off, &data[done..done + chunk]);
            done += chunk;
            continue;
        }
        if !p.pages().contains_key(&page) {
            // Materialise from VMA if present, else create a plain RW page
            // (guest writes to brk/mmap/stack regions always have a VMA;
            // fallback preserves the old permissive pager behaviour).
            if populate_page(p, page).is_none() {
                if map_fresh_page(p, page, P_READ | P_WRITE | P_USER).is_none() { break; }
            }
        }
        if let Some(pg) = p.pages().get(&page).copied() {
            if pg.fcache {
                let r = vma_for(p, page).map(|v| v.rights | P_WRITE | P_USER).unwrap_or(P_READ | P_WRITE | P_USER);
                if !fcache_break(p, page, r, pg) { break; }
            }
        }
        let slot = match p.pages().get(&page) { Some(pg) => pg.slot, None => break };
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
pub fn gread_cstr<P: AsCtx>(p: &mut P, va: u64, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    // Bulk-read up to 256 bytes at a time (gread spans pages itself); the
    // earlier `256 - page_off` cap truncated strings that started near the end
    // of a page (e.g. "./compat/complete" at offset 240 became "./compat/complet").
    let mut buf = [0u8; 256];
    let mut a = va;
    while out.len() < max {
        let want = core::cmp::min(256, max - out.len());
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
pub fn map_fresh_page<P: AsCtx>(p: &mut P, va: u64, rights: u8) -> Option<usize> {
    let (slot, objid) = alloc_frame_zeroed()?;
    map_frame_slot(p, va, rights, slot, objid)
}
pub fn map_fresh_page_uninit<P: AsCtx>(p: &mut P, va: u64, rights: u8) -> Option<usize> {
    let (slot, objid) = alloc_frame_uninit()?;
    map_frame_slot(p, va, rights, slot, objid)
}
pub fn map_frame_slot<P: AsCtx>(p: &mut P, va: u64, rights: u8, slot: usize, objid: u64) -> Option<usize> {
    if !e::vspace_map_rights(p.vspace(), slot, va & !0xfff, rights) {
        free_frame(slot, objid);
        return None;
    }
    // objid stays 0 (unresolved) for a private page; resolve_page_objid is
    // called lazily if the page is shared by fork.
    p.pages_mut().insert(va & !0xfff, Page { slot, objid, cow: false, fb: false, shm: false, fcache: false, patched: false });
    Some(slot)
}

/// Find the VMA covering `page`.
pub fn vma_for<'a, P: AsCtx>(p: &'a P, page: u64) -> Option<Vma> {
    // VMAs are kept sorted by start (push_vma/remove_vmas/set_vma_prot all
    // rebuild in order), so binary search instead of a linear scan: a process
    // with dozens of mappings (libc, libs, stack, heap, mmaps) hits this on
    // every fault and every server-side memory access.
    let mut lo = 0usize;
    let mut hi = p.vmas().len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        let v = p.vmas()[mid];
        if page < v.start { hi = mid; }
        else if page >= v.end { lo = mid + 1; }
        else { return Some(v); }
    }
    None
}

/// Returns Some(cache slot) when this rootfs page is a full, page-aligned,
/// read-only file page that can be served from the shared file cache.
pub fn fcache_for_vma(vma: &Vma, page: u64) -> Option<usize> {
    // Private writable segments can use the shared read-only cache page too:
    // it is mapped read-only with cow=true, so the first guest write breaks
    // COW into a private Frame (handle_fault). This avoids re-reading and
    // copying file pages that are never written.
    match vma.backing {
        Backing::File { idx: Some(i), vaddr, off, filesz } => {
            if page >= vaddr && page + 0x1000 <= vaddr + filesz && fs_is_lazy(i) {
                let fpos = (off + (page - vaddr)) as usize;
                if fpos & 0xfff == 0 { return fcache_get(i, fpos, vma.rights & P_EXEC != 0); }
            }
            None
        }
        _ => None,
    }
}

/// Break a shared file-cache page into a private writable Frame (copy once).
pub fn fcache_break<P: AsCtx>(p: &mut P, page: u64, rights: u8, old: Page) -> bool {
    let (nslot, _) = match alloc_frame_uninit() { Some(x) => x, None => return false };
    let mut tmp = [0u8; 4096];
    frame_read(old.slot, 0, &mut tmp);
    frame_write(nslot, 0, &tmp);
    if !e::vspace_map_rights(p.vspace(), nslot, page, rights) {
        free_frame(nslot, 0); return false;
    }
    p.pages_mut().insert(page, Page { slot: nslot, objid: 0, cow: false, fb: false, shm: false, fcache: false, patched: old.patched });
    true
}

/// Materialise a lazy page from its VMA (if any). Returns the Frame slot.
pub fn populate_page<P: AsCtx>(p: &mut P, page: u64) -> Option<usize> {
    let vma = vma_for(p, page)?;
    // If the page is covered by a 2 MiB huge page, split it so a 4 KiB Frame
    // slot exists (gread/gwrite already split before calling; handle_fault
    // returns early for huge pages).
    let hb = page & !(0x20_0000u64 - 1);
    if p.huge().contains_key(&hb) { let _ = split_huge_page(p, hb); }
    let full_page = match vma.backing {
        Backing::File { idx, vaddr, off, filesz } => {
            if page >= vaddr && page + 0x1000 <= vaddr + filesz {
                // Also require that the file actually holds all bytes of this page;
                // a truncated image leaves a tail that must be zero.
                let fpos = off + (page - vaddr);
                match idx {
                    Some(i) => fpos + 0x1000 <= fs_size_of(i),
                    None => fpos + 0x1000 <= fs_fallback_size(),
                }
            } else { false }
        }
        Backing::Anon | Backing::Fb | Backing::Shm { .. } | Backing::Drm { .. } => false,
    };
    if full_page {
        if let Some(cslot) = fcache_for_vma(&vma, page) {
            if e::vspace_map_rights(p.vspace(), cslot, page, vma.rights & !P_WRITE) {
                let patched = fcache_is_patched(cslot);
                p.pages_mut().insert(page, Page { slot: cslot, objid: 0, cow: true, fb: false, shm: false, fcache: true, patched });
                return Some(cslot);
            }
        }
    }
    if let Backing::Drm { handle } = vma.backing {
        // DRM dumb-buffer page: map the dumb buffer's own Frame (owned by
        // DrmState, shared by every mapping of the same buffer).
        let pg = (page - vma.start) / 0x1000;
        if let Some(slot) = crate::drm_virt::dumb_page_slot(handle, pg) {
            if e::vspace_map_rights(p.vspace(), slot, page, vma.rights) {
                // shm=true: release_page must NOT pool/free a shared Frame.
                p.pages_mut().insert(page, Page { slot, objid: 0, cow: false, fb: false, shm: true, fcache: false, patched: false });
                return Some(slot);
            }
        }
        return None;
    }
    let slot = if full_page { map_fresh_page_uninit(p, page, vma.rights)? }
               else { map_fresh_page(p, page, vma.rights)? };
    match vma.backing {
        Backing::Anon | Backing::Fb | Backing::Shm { .. } | Backing::Drm { .. } => {}
        Backing::File { idx, vaddr, off, filesz } => {
            let poff = page + 0x1000;
            let lo = core::cmp::max(page, vaddr);
            let hi = core::cmp::min(poff, vaddr + filesz);
            if hi > lo {
                let fpos = (off + (lo - vaddr)) as usize;
                let want = (hi - lo) as usize;
                fs_copy_to_frame(idx, fpos, want, slot, (lo - page) as usize);
            }
        }
    }
    let (pidx, pfpos) = match vma.backing {
        Backing::File { idx, vaddr, off, .. } => (idx, off as i64 + page as i64 - vaddr as i64),
        _ => (None, 0i64),
    };
    let patched = if vma.rights & P_EXEC != 0 { patch_private_exec_page(slot, pidx, pfpos) } else { false };
    if let Some(pg) = p.pages_mut().get_mut(&page) { pg.patched = patched; }
    Some(slot)
}

/// Rewrite `syscall` -> `ud2` in a private executable Frame (mapped into the
/// server through the frame cache). Returns true when the page was patched.
pub fn patch_private_exec_page(slot: usize, idx: Option<usize>, fpos: i64) -> bool {
    let mut buf = [0u8; 4096];
    frame_read(slot, 0, &mut buf);
    if fs_patch_exec_page(&mut buf, idx, fpos) {
        frame_write(slot, 0, &buf);
        true
    } else { false }
}

/// True if the FCACHE Frame `slot` was patched (contains rewritten syscalls).
pub fn fcache_is_patched(slot: usize) -> bool {
    for &(s, p) in fcache_map().values() {
        if s == slot { return p; }
    }
    false
}

/// Load an ELF image into a new VSpace. Handles ET_EXEC and ET_DYN (PIE).
/// Returns (vspace_slot, entry, auxv entries for AT_PHDR/AT_ENTRY/AT_BASE/AT_PHENT/AT_PHNUM).
pub struct Loaded { pub vspace: usize, pub entry: u64, pub phdr: u64, pub phent: u64, pub phnum: u64, pub base: u64, pub brk_end: u64 }

pub fn load_elf(image: &[u8], load_bias: Option<u64>) -> Option<Loaded> {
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
pub fn load_elf_into<P: AsCtx>(p: &mut P, image: &[u8], elf_idx: Option<usize>, load_bias: Option<u64>) -> Option<Loaded> {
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
            backing: Backing::File { idx: elf_idx, vaddr: p_vaddr, off: p_offset, filesz: p_filesz },
        });
    }
    if phdr == 0 { phdr = bias.wrapping_add(e_phoff); }
    Some(Loaded {
        vspace: p.vspace(),
        entry: e_entry.wrapping_add(bias),
        phdr,
        phent: e_phent, phnum: e_phnum, base: bias,
        brk_end: (brk_end + 0x1000) & !0xfff,
    })
}

/// Insert a VMA, clipping/splitting any existing VMAs that overlap it.
pub fn push_vma<P: AsCtx>(p: &mut P, v: Vma) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas().iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= v.start || os >= v.end { out.push(*old); continue; }
        if os < v.start { out.push(clip_vma(old, os, v.start)); }
        if oe > v.end { out.push(clip_vma(old, v.end, oe)); }
    }
    out.push(v);
    // Keep the list sorted by start for vma_for's binary search.
    out.sort_by_key(|v| v.start);
    *p.vmas_mut() = out;
}

/// Remove VMAs overlapping [start, end), trimming partial ones.
pub fn remove_vmas<P: AsCtx>(p: &mut P, start: u64, end: u64) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas().iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= start || os >= end { out.push(*old); continue; }
        if os < start { out.push(clip_vma(old, os, start)); }
        if oe > end { out.push(clip_vma(old, end, oe)); }
    }
    out.sort_by_key(|v| v.start);
    *p.vmas_mut() = out;
}

/// Set protection on an existing VMA range (split at boundaries).
pub fn set_vma_prot<P: AsCtx>(p: &mut P, start: u64, end: u64, rights: u8) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas().iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= start || os >= end { out.push(*old); continue; }
        if os < start { out.push(clip_vma(old, os, start)); }
        let ls = core::cmp::max(os, start);
        let le = core::cmp::min(oe, end);
        out.push(Vma { rights, ..clip_vma(old, ls, le) });
        if oe > end { out.push(clip_vma(old, end, oe)); }
    }
    out.sort_by_key(|v| v.start);
    *p.vmas_mut() = out;
}

/// Drop a materialised page: unmap from VSpace, release its Frame reference.
pub fn remove_page<P: AsCtx>(p: &mut P, page: u64) {
    let hb = page & !(0x20_0000u64 - 1);
    if p.huge().contains_key(&hb) { let _ = split_huge_page(p, hb); }
    if let Some(pg) = p.pages_mut().remove(&page) {
        let _ = e::vspace_unmap_va(p.vspace(), page);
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
pub fn clear_proc_mem<P: AsCtx>(p: &mut P) { clear_proc_mem_opt(p, false); }
pub fn clear_proc_mem_opt<P: AsCtx>(p: &mut P, skip_unmap: bool) {
    let hbases: Vec<u64> = p.huge().keys().copied().collect();
    for hb in hbases {
        if let Some(hp) = p.huge_mut().remove(&hb) {
            if !skip_unmap { let _ = e::vspace_unmap_va(p.vspace(), hb); }
            if hp.shared { continue; }
            let rf = frame_refs();
            let last = match rf.get(&hp.objid) { Some(&c) => c <= 1, None => true };
            if last { rf.remove(&hp.objid); free_frame_maybe_huge(hp.slot, hp.objid); }
            else { *rf.get_mut(&hp.objid).unwrap() -= 1; }
        }
    }
    let pages: Vec<u64> = p.pages().keys().copied().collect();
    // Batch-unmap contiguous runs of 4 KiB pages (one shootdown per run instead
    // of one per page).
    let mut run_start: u64 = 0;
    let mut run_len: u64 = 0;
    let flush = |p: &mut P, start: u64, len: u64| {
        if len == 0 { return; }
        let mut va = start;
        let mut left = len;
        while left > 0 {
            let chunk = core::cmp::min(left, 4096);
            let _ = e::vspace_unmap_range(p.vspace(), va, chunk);
            va += chunk * 0x1000;
            left -= chunk;
        }
    };
    for page in pages {
        let hb = page & !(0x20_0000u64 - 1);
        if p.huge().contains_key(&hb) { let _ = split_huge_page(p, hb); }
        if let Some(pg) = p.pages_mut().remove(&page) {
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
    p.vmas_mut().clear();
}

/// Release a dead process's VSpace (page tables / mapping tables).
pub fn destroy_proc_space<P: AsCtx>(p: &mut P) {
    clear_proc_mem_opt(p, true);
    if p.vspace() != 0 {
        // seL4 CNode_Delete: holding the VSpace cap is the authority to destroy it.
        let _ = e::cap_delete(p.vspace());
        *p.vspace_mut() = 0;
    }
}

/// Register the lazy stack region [top-pages*0x1000, top); return base.
pub fn map_stack<P: AsCtx>(p: &mut P, top: u64, pages: u64) -> Option<u64> {
    let base = top - pages * 0x1000;
    push_vma(p, Vma { start: base, end: top, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon });
    Some(base)
}

/// Cross-process cache of read-only file-backed pages (shared libraries and
/// ELF text/rodata). Key: (vfs node index, page-aligned file offset). The
/// Frame is owned by the cache and mapped read-only into every process that
/// loads the page, so the 7 Xfce processes sharing libgtk/libc/libx11 pay one
/// decode+copy instead of seven. Only complete, page-aligned file pages from
/// read-only VMAs are cached (writable private data segments are not).
static mut FCACHE: Option<BTreeMap<(usize, u64), (usize, bool)>> = None;
pub fn fcache_map() -> &'static mut BTreeMap<(usize, u64), (usize, bool)> {
    unsafe { if FCACHE.is_none() { FCACHE = Some(BTreeMap::new()); } FCACHE.as_mut().unwrap() }
}
pub const FCACHE_MAX_PAGES: usize = 24 * 1024; // ~96 MiB of unique file pages
/// Get (or materialise) a shared read-only file page. `exec` selects whether
/// the page is mapped into an executable VMA: only executable pages have
/// `syscall` instructions rewritten to `ud2`, and the cached Frame is shared
/// by every process so the rewrite happens once when the page enters the cache.
pub fn fcache_get(idx: usize, fpos: usize, exec: bool) -> Option<usize> {
    if fpos & 0xfff != 0 { return None; }
    let key = (idx, fpos as u64);
    if let Some(&(slot, _patched)) = fcache_map().get(&key) { return Some(slot); }
    if fcache_map().len() >= FCACHE_MAX_PAGES { return None; }
    if (fpos as u64) + 4096 > fs_size_of(idx) { return None; }
    let (slot, _) = alloc_frame_uninit()?;
    fs_copy_to_frame(Some(idx), fpos, 4096, slot, 0);
    let mut patched = false;
    if exec {
        let mut buf = [0u8; 4096];
        frame_read(slot, 0, &mut buf);
        if fs_patch_exec_page(&mut buf, Some(idx), fpos as i64) {
            frame_write(slot, 0, &buf);
            patched = true;
        }
    }
    fcache_map().insert(key, (slot, patched));
    Some(slot)
}

/// For a dynamically linked ELF (PT_INTERP), resolve the interpreter path.
pub fn elf_interp(d: &[u8]) -> Vec<u8> {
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
