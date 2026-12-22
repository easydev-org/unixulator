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
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use easyrt as e;

/// Reference-counted mutable state shared between the threads of a process
/// (CLONE_VM/CLONE_FILES): every thread of a thread group points at the same
/// `Shared` instance, so mmap/fault/fd-table updates by one thread are
/// immediately visible to all of them. The Linux ABI server is single-threaded
/// and never holds two overlapping mutable borrows, so interior mutability
/// through UnsafeCell is safe here.
struct Shared<T>(Rc<UnsafeCell<T>>);
impl<T> Shared<T> {
    fn new(v: T) -> Self { Shared(Rc::new(UnsafeCell::new(v))) }
    fn clone_shallow(&self) -> Self { Shared(self.0.clone()) }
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
const HEAP_SIZE: usize = 2 << 20;
const HEAP_ARENA_PAGES: u64 = 4096; // 16 MiB growth arena#[repr(align(16))]
struct HeapMem([u8; HEAP_SIZE]);
static mut HEAP: HeapMem = HeapMem([0; HEAP_SIZE]);

#[repr(C)]
struct FreeBlk { size: usize, next: *mut FreeBlk }
#[repr(C)]
struct AllocHdr { block: *mut u8, size: usize }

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
unsafe fn heap_grow() -> bool {
    if HEAP_ARENAS.is_none() { HEAP_ARENAS = Some(Vec::new()); }
    if HEAP_ARENAS.as_ref().unwrap().len() >= 64 { return false; }
    let rgn = match e::region_create_scatter(HEAP_ARENA_PAGES) { Some(r) => r, None => return false };
    let va = match e::region_map(rgn) { Some(v) => v, None => return false };
    HEAP_ARENAS.as_mut().unwrap().push(rgn);
    heap_add_arena(va as *mut u8, (HEAP_ARENA_PAGES as usize) * 4096);
    true
}

struct HeapAlloc;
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
            if !heap_grow() { break; }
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

// Lightweight performance counters (enabled by LSRV_STATS env from the zone):
// every 1024 syscalls (and once per 10 s) print the event counts so a slow
// guest component can be diagnosed from the serial log.
static mut STAT_ON: bool = false;
static mut ST_SYSCALL: u64 = 0;
static mut ST_FAULT: u64 = 0;
static mut ST_YIELD: u64 = 0;
static mut ST_SLEEP: u64 = 0;
static mut ST_FS_STAT: u64 = 0;
static mut ST_FS_READ: u64 = 0;
static mut ST_FS_READDIR: u64 = 0;
static mut ST_FS_READLINK: u64 = 0;
static mut ST_FS_READ_BYTES: u64 = 0;
static mut ST_LOWER_CACHE_HIT: u64 = 0;
static mut ST_LOWER_CACHE_MISS: u64 = 0;
static mut ST_SPIN: u64 = 0;
static mut ST_STEP: u64 = 0;
static mut ST_LAST_MS: u64 = 0;
static mut ST_T0_NS: u64 = 0;
static mut ST_WAIT_NS: u64 = 0;
static mut ST_HANDLE_NS: u64 = 0;
static mut ST_FAULT_NS: u64 = 0;
static mut ST_SYSCALL_NS: u64 = 0;
static mut ST_FS_NS: u64 = 0;
static mut ST_MAP_NS: u64 = 0;
static mut ST_REPLY_NS: u64 = 0;
static mut ST_TF_NS: u64 = 0;
static mut ST_MSG_NS: u64 = 0;
static mut ST_WAKE_NS: u64 = 0;
static mut ST_SCAN_NS: u64 = 0;
static mut ST_NR_NS: [u64; 512] = [0; 512];
static mut ST_WK_PIPE_NS: u64 = 0;
static mut ST_WK_EPOLL_NS: u64 = 0;
static mut ST_WK_SLEEP_NS: u64 = 0;
static mut ST_NR: [u64; 512] = [0; 512];
static mut ST_EP_FD: [u64; 64] = [0; 64];
static mut ST_EP_FD_DEV: [u64; 256] = [0; 256];
static mut ST_LAST_NR: Option<BTreeMap<u64, u64>> = None;
static mut ST_LAST_NRS: Option<BTreeMap<u64, Vec<u64>>> = None;
static mut ST_TRACE_PID: u64 = 0;
static mut ST_TRACE: Option<Vec<(u64, u64, u64, u64, u64, u64)>> = None;
static mut G_RING: Option<Vec<(u64, u64, u64, u64, u64, u64)>> = None; // (t, pid, nr, a0, a1, a2)
fn g_ring_push(t: u64, pid: u64, nr: u64, a0: u64, a1: u64, a2: u64) {
    unsafe {
        if G_RING.is_none() { G_RING = Some(Vec::new()); }
        let r = G_RING.as_mut().unwrap();
        r.push((t, pid, nr, a0, a1, a2));
        if r.len() > 300 { r.remove(0); }
    }
}
fn g_ring_dump() {
    if !stats_enabled() { return; }
    unsafe {
        if let Some(r) = G_RING.as_ref() {
            console(b"[lsrv] gring\n");
            for &(t, pid, nr, a0, a1, a2) in r.iter() {
                console(b"  t="); putn(t); console(b" pid="); putn(pid); console(b" nr="); putn(nr);
                console(b" a0="); hex(a0); console(b" a1="); hex(a1); console(b" a2="); hex(a2); console(b"\n");
            }
        }
    }
}
fn stats_trace(pid: u64, nr: u64, a: [u64; 6]) {
    unsafe {
        if ST_TRACE_PID == 0 || pid != ST_TRACE_PID { return; }
        if ST_TRACE.is_none() { ST_TRACE = Some(Vec::new()); }
        let t = ST_TRACE.as_mut().unwrap();
        t.push((nr, a[0], a[1], a[2], a[3], a[4]));
        if t.len() > 60 { t.remove(0); }
    }
}
static mut ST_PROCS_NEXT: u64 = 0;
static mut ST_GRING_DONE: bool = false;
fn dump_procs(procs: &[Proc]) {
    unsafe {
        let now = mono_ms();
        if now < ST_PROCS_NEXT { return; }
        ST_PROCS_NEXT = now + 5000;
        console(b"[lsrv] procs");
        for p in procs.iter() {
            if p.exited { continue; }
            console(b"\n  pid="); putn(p.pid);
            console(b" tid="); putn(p.tid as u64);
            console(b" prog="); console(&p.argv0);
            console(b" last="); putn(ST_LAST_NR.as_ref().and_then(|m| m.get(&p.pid).copied()).unwrap_or(999));
            console(b" ring=");
            if let Some(r) = ST_LAST_NRS.as_ref().and_then(|m| m.get(&p.pid)) { for &x in r { console(b" "); putn(x); } }
            if p.pending_epoll.is_some() { console(b" epoll"); }
            if let Some((fds_ptr, nfds, to, dl, _)) = p.pending_poll {
                console(b" poll to="); putn(to as u64);
                console(b" fds=");
                let mut out = alloc::vec![0u8; nfds * 8];
                for k in 0..nfds { let o = k*8; let mut b=[0u8;8]; let a=fds_ptr+(k as u64)*8; let pg=a&!0xfff; if let Some(pgx)=p.pages.get(&pg) { frame_read(pgx.slot,(a&0xfff) as usize,&mut b); out[o..o+8].copy_from_slice(&b); } }
                for k in 0..nfds {
                    let o = k * 8;
                    let fd = i32::from_le_bytes([out[o],out[o+1],out[o+2],out[o+3]]);
                    let ev = u16::from_le_bytes([out[o+4],out[o+5]]);
                    let di = p.fds.get(&fd).map(|f| f.is_dev).unwrap_or(255);
                    let fi = p.fds.get(&fd).map(|f| f.file).unwrap_or(0);
                    console(b" "); putn(fd as u32 as u64); console(b":e"); putn(ev as u64);
                    console(b":d"); putn(di as u64); console(b":f"); putn(fi as u64);
                    if di == 11 { console(b":cnt"); putn(eventfds().get(fi).and_then(|x| x.as_ref()).map(|e| e.count).unwrap_or(0)); }
                    if di == 7 {
                        if let Some(Some(u)) = unix_socks().get(fi) {
                            console(b":rx"); putn(u.rx.len() as u64); console(b":pend"); putn(u.pending.len() as u64);
                        }
                    }
                }
                let _ = dl;
            }
            if p.pending_sleep.is_some() { console(b" sleep"); }
            if let Some((fd, _, _, w)) = p.pending_pipe { console(b" pipe fd="); putn(fd as u64); console(b" w="); putn(w as u64); }
            if let Some((ua, ev, _)) = p.futex_wait {
                let mut mv: u32 = 0;
                if let Some(pg) = p.pages.get(&(ua & !0xfff)) {
                    let mut b = [0u8; 4];
                    frame_read(pg.slot, (ua & 0xfff) as usize, &mut b);
                    mv = u32::from_le_bytes(b);
                }
                let wregs = tf_load(p);
                console(b" futex u="); hex(ua); console(b" v="); putn(ev as u64);
                console(b" mem="); putn(mv as u64);
                console(b" rip="); hex(wregs[R_RIP]); console(b" rdi="); hex(wregs[R_RDI]);
                console(b" rsi="); hex(wregs[R_RSI]); console(b" rdx="); hex(wregs[R_RDX]);
                console(b" rsp="); hex(wregs[R_RSP]);
                // dump stack words (rsp..rsp+32) and surrounding memory at uaddr
                let mut sw = [0u64; 4];
                for k in 0..4 {
                    let mut b = [0u8; 8];
                    let pg = (wregs[R_RSP] + (k as u64)*8) & !0xfff;
                    if let Some(pgx) = p.pages.get(&pg) {
                        frame_read(pgx.slot, ((wregs[R_RSP] + (k as u64)*8) & 0xfff) as usize, &mut b);
                        sw[k] = u64::from_le_bytes(b);
                    }
                }
                // Identify the backing file of RIP and of the futex word.
                if let Some(vma) = vma_for(p, wregs[R_RIP] & !0xfff) {
                    if let Backing::Rootfs { idx, vaddr, off, .. } = vma.backing {
                        if let Some(i) = idx {
                            let v = vfs();
                            if i < v.nodes.len() {
                                console(b" ripfile="); console(&v.nodes[i].path);
                                console(b" ripoff="); hex(wregs[R_RIP] - vaddr + off);
                            }
                        }
                        let _ = (vaddr, off);
                    }
                }
                if let Some(vma) = vma_for(p, ua & !0xfff) {
                    if let Backing::Rootfs { idx, vaddr, off, .. } = vma.backing {
                        if let Some(i) = idx {
                            let v = vfs();
                            if i < v.nodes.len() { console(b" ufile="); console(&v.nodes[i].path); }
                        }
                        console(b" ufoff="); hex(off + (ua - vaddr));
                    }
                    console(b" uva="); hex(ua - vma.start);
                }
                // Identify the return address on the stack (caller of the futex syscall).
                let ret = sw[0];
                if ret != 0 {
                    if let Some(vma) = vma_for(p, ret & !0xfff) {
                        if let Backing::Rootfs { idx, vaddr, off, .. } = vma.backing {
                            if let Some(i) = idx {
                                let v = vfs();
                                if i < v.nodes.len() { console(b" retfile="); console(&v.nodes[i].path); }
                            }
                            console(b" retoff="); hex(off + (ret - vaddr));
                        }
                    }
                }
                console(b" stk="); hex(sw[0]); console(b","); hex(sw[1]); console(b","); hex(sw[2]); console(b","); hex(sw[3]);
                let mut uw = [0u32; 8];
                for k in 0..8 {
                    let a = ua.wrapping_add((k as u64 - 1) * 4);
                    let pg = a & !0xfff;
                    if let Some(pgx) = p.pages.get(&pg) {
                        let mut b = [0u8; 4];
                        frame_read(pgx.slot, (a & 0xfff) as usize, &mut b);
                        uw[k] = u32::from_le_bytes(b);
                    }
                }
                console(b" u8=");
                for k in 0..8 { putn(uw[k] as u64); console(b","); }
            }
            if p.clear_child_tid != 0 { console(b" clr="); hex(p.clear_child_tid); }
            console(b" first="); putn(p.first_sys_ms); console(b" lastt="); putn(p.last_sys_ms);
            {
                let wr = tf_load(p);
                let rip = wr[R_RIP];
                console(b" rip="); hex(rip);
                if let Some(vma) = vma_for(p, rip & !0xfff) {
                    if let Backing::Rootfs { idx, vaddr, off, .. } = vma.backing {
                        if let Some(i) = idx {
                            let v = vfs();
                            if i < v.nodes.len() { console(b" rf="); console(&v.nodes[i].path); }
                        }
                        console(b" ro="); hex(off + (rip - vaddr));
                    }
                }
            }
            if p.is_thread { console(b" IS_THREAD"); }
            console(b" grp="); putn(p.group_id);
            console(b" tid="); putn(p.tid as u64);
            if p.wait_for.is_some() { console(b" wait4"); }
            if p.threads.len() > 0 { console(b" threads="); putn(p.threads.len() as u64); }
            if p.pending_epoll.is_some() {
                if let Some((epfd, _, _, to, dl, _)) = p.pending_epoll {
                    console(b" epfd="); putn(epfd as u32 as u64);
                    console(b" to="); putn(to as u32 as u64);
                    let epid = p.fds.get(&epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
                    if let Some(id) = epid {
                        if let Some(Some(e)) = epolls().get(id) {
                            console(b" watch=");
                            for &(fd, ev, _) in e.fds.iter() {
                                let di = p.fds.get(&fd).map(|f| f.is_dev).unwrap_or(255);
                                console(b" "); putn(fd as u64); console(b":d"); putn(di as u64); console(b":e"); putn(ev as u64);
                            }
                        }
                    }
                    let _ = dl;
                }
            }
        }
        console(b"\n");
        if !ST_GRING_DONE && now > 30000 { ST_GRING_DONE = true; g_ring_dump(); }
        if ST_TRACE_PID != 0 {
            if let Some(t) = ST_TRACE.as_ref() {
                console(b"[lsrv] trace pid="); putn(ST_TRACE_PID); console(b"\n");
                for &(nr, x0, x1, x2, x3, x4) in t.iter() {
                    console(b"  nr="); putn(nr); console(b" a0="); hex(x0); console(b" a1="); hex(x1);
                    console(b" a2="); hex(x2); console(b" a3="); hex(x3); console(b" a4="); hex(x4); console(b"\n");
                }
            }
        }
    }
}
static mut ST_PID: Option<BTreeMap<u64, u64>> = None;
fn stats_enabled() -> bool { unsafe { STAT_ON } }
fn stats_nr(nr: u64) { unsafe { if (nr as usize) < 512 { ST_NR[nr as usize] += 1; } } }
fn stats_pid(pid: u64) {
    unsafe {
        if ST_PID.is_none() { ST_PID = Some(BTreeMap::new()); }
        *ST_PID.as_mut().unwrap().entry(pid).or_insert(0) += 1;
    }
}
fn stats_dump(tag: &[u8]) {
    if !stats_enabled() { return; }
    unsafe {
        let now = mono_ms();
        if ST_STEP < 4096 && now < ST_LAST_MS + 5000 { return; }
        ST_STEP = 0; ST_LAST_MS = now;
        console(b"[lsrv] stats "); console(tag);
        console(b" sys="); putn(ST_SYSCALL);
        console(b" fault="); putn(ST_FAULT);
        console(b" spin="); putn(ST_SPIN);
        console(b" yield="); putn(ST_YIELD);
        console(b" sleep="); putn(ST_SLEEP);
        console(b" fs_stat="); putn(ST_FS_STAT);
        console(b" fs_read="); putn(ST_FS_READ);
        console(b" fs_readdir="); putn(ST_FS_READDIR);
        console(b" fs_readlink="); putn(ST_FS_READLINK);
        console(b" bytes="); putn(ST_FS_READ_BYTES);
        console(b" hit="); putn(ST_LOWER_CACHE_HIT);
        console(b" miss="); putn(ST_LOWER_CACHE_MISS);
        console(b"\n[lsrv] stats_t ms wait="); putn(ST_WAIT_NS/1_000_000);
        console(b" handle="); putn(ST_HANDLE_NS/1_000_000);
        console(b" fault="); putn(ST_FAULT_NS/1_000_000);
        console(b" syscall="); putn(ST_SYSCALL_NS/1_000_000);
        console(b" fs="); putn(ST_FS_NS/1_000_000);
        console(b" map="); putn(ST_MAP_NS/1_000_000);
        console(b" reply="); putn(ST_REPLY_NS/1_000_000);
        console(b" tf="); putn(ST_TF_NS/1_000_000);
        console(b" msg="); putn(ST_MSG_NS/1_000_000);
        console(b" wake="); putn(ST_WAKE_NS/1_000_000);
        console(b" scan="); putn(ST_SCAN_NS/1_000_000);
        console(b" wp="); putn(ST_WK_PIPE_NS/1_000_000);
        console(b" we="); putn(ST_WK_EPOLL_NS/1_000_000);
        console(b" ws="); putn(ST_WK_SLEEP_NS/1_000_000);
        console(b" wall="); putn((mono_ns().saturating_sub(ST_T0_NS))/1_000_000);
        console(b"\n");
        // top syscall numbers since last dump
        let mut top: Vec<(u64, u64)> = ST_NR.iter().enumerate().filter(|(_, &v)| v > 0).map(|(i, &v)| (v, i as u64)).collect();
        top.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        console(b"[lsrv] stats_nr");
        for &(v, nr) in top.iter().take(10) { console(b" "); putn(nr); console(b"="); putn(v); }
        console(b"\n");
        let mut nrt: Vec<(u64, u64)> = ST_NR_NS.iter().enumerate().filter(|(_, &v)| v > 0).map(|(i, &v)| (v, i as u64)).collect();
        nrt.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        console(b"[lsrv] stats_nr_ms");
        for &(v, nr) in nrt.iter().take(12) { console(b" "); putn(nr); console(b"="); putn(v/1_000_000); }
        console(b"\n");
        for x in ST_NR_NS.iter_mut() { *x = 0; }
        // per-pid syscall counts since last dump
        if let Some(m) = ST_PID.as_mut() {
            let mut pv: Vec<(u64, u64)> = m.iter().map(|(&pid, &v)| (v, pid)).collect();
            pv.sort_unstable_by(|a, b| b.0.cmp(&a.0));
            console(b"[lsrv] stats_pid");
            for &(v, pid) in pv.iter().take(8) { console(b" "); putn(pid); console(b"="); putn(v); }
            console(b"\n");
            m.clear();
        }
        for x in ST_NR.iter_mut() { *x = 0; }
        console(b"[lsrv] stats_epfd");
        for i in 0..64 { if ST_EP_FD[i] > 0 { console(b" "); putn(i as u64); console(b"="); putn(ST_EP_FD[i]); } }
        console(b"\n[lsrv] stats_epdev");
        for i in 0..256 { if ST_EP_FD_DEV[i] > 0 { console(b" "); putn(i as u64); console(b"="); putn(ST_EP_FD_DEV[i]); } }
        console(b"\n");
        for x in ST_EP_FD.iter_mut() { *x = 0; }
        for x in ST_EP_FD_DEV.iter_mut() { *x = 0; }
    }
}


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
static mut VDSO_IMAGE: Option<Vec<u8>> = None;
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
        push_vma(p, Vma { start: EASYINFO_VA, end: EASYINFO_VA + 0x1000, rights: P_READ | P_USER, backing: Backing::Anon });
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
        p.pages.insert(VDSO_BASE + i as u64 * 0x1000, Page { slot: slots[i], objid: 0, cow: false, fb: false, shm: false, fcache: false });
    }
    // Register a VMA so fork()/mprotect()/munmap() know the vDSO's rights
    // (without it fork would derive read-only rights from a missing VMA and
    // the child's first vDSO call would #PF -> SIGSEGV).
    push_vma(p, Vma { start: VDSO_BASE, end: VDSO_BASE + VDSO_PAGES * 0x1000, rights: rwx, backing: Backing::Anon });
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

static mut STDIN: Option<Vec<u8>> = None;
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
    mono_ms()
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

/// The kernel's FRAME_MAP 4 KiB window has a finite number of slots (16K).
/// linuxserver keeps FRAME_MAP mappings cached per Frame slot for fast
/// server-side access (frame_read/frame_write), but a guest with many large
/// shared libraries can have more live guest pages than the window holds. Keep
/// the cache bounded and evict the oldest mappings (FIFO) so a new FRAME_MAP
/// always succeeds; an evicted Frame is simply re-mapped on next access.
const FMAP_MAX: usize = 8192;
static mut FMAP_RING: Option<Vec<usize>> = None;
static mut FMAP_RING_HEAD: usize = 0;
static mut FMAP_COUNT: usize = 0;

fn fmap_evict_oldest() -> bool {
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
fn fmap_remember(slot: usize) {
    unsafe {
        if FMAP_RING.is_none() { FMAP_RING = Some(Vec::with_capacity(FMAP_MAX)); }
        if slot < F_SLOT_CAP {
            FMAP_RING.as_mut().unwrap().push(slot);
            FMAP_COUNT += 1;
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
fn map_shared_tracked(slot: usize) -> Option<usize> {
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

include!("vfs.rs");
include!("logd.rs");
include!("binder.rs");
include!("prop.rs");
include!("ashmem.rs");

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
    is_dev: u8, // 1 null, 2 zero, 3 urandom, 4/5 pipe ends, 6 = /dev/fb0, 7 = unix socket,
                // 11 = eventfd, 12 = timerfd, 13 = signalfd, 14 = shm (memfd or /dev/shm)
    flags: u32, // O_NONBLOCK / O_CLOEXEC (fcntl F_GETFL/F_SETFL/F_GETFD/F_SETFD)
}

/// Where a lazy VMA's contents come from when a page is first touched.
#[derive(Clone, Copy)]
enum Backing {
    /// zero-filled anonymous page
    Anon,
    /// virtual /dev/fb0: pages are pre-mapped SharedPages (Page.fb = true)
    Fb,
    /// shared memory object (memfd / /dev/shm): pages live in SHM_FILES and are
    /// mapped into every process that maps the same object (MAP_SHARED).
    Shm { id: usize },
    /// bytes from VFS node `idx` at file offset `off + (va - vaddr)`,
    /// for the first `filesz` bytes of the region [vaddr, vaddr+filesz);
    /// `None` = INIT_GUEST_ELF (the compile-time single-guest fast path)
    Rootfs { idx: Option<usize>, vaddr: u64, off: u64, filesz: u64 },
}

/// Clip a VMA to [new_start, new_end) (which must be inside the old range),
/// adjusting file-backed offsets so a split piece still maps the right bytes.
fn clip_vma(v: &Vma, new_start: u64, new_end: u64) -> Vma {
    let delta = new_start - v.start;
    let mut out = Vma { start: new_start, end: new_end, rights: v.rights, backing: v.backing };
    if delta != 0 {
        if let Backing::Rootfs { idx, vaddr, off, filesz } = out.backing {
            let fsz = filesz.saturating_sub(delta);
            out.backing = Backing::Rootfs { idx, vaddr: vaddr + delta, off: off + delta, filesz: fsz };
        }
    }
    out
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
    /// true for a page directly mapped from the zone framebuffer SharedPages
    /// (owned by the zone fb, not pooled/freed by linuxserver)
    fb: bool,
    /// true for a page mapped from a shared-memory object (memfd / /dev/shm).
    /// The Frame is owned by the ShmFile page table and shared by every
    /// mapping of that object: it must NOT be released into the frame pool
    /// when one mapping is unmapped (doing so would recycle a live shared
    /// Frame into an unrelated process's heap -> cross-process memory
    /// corruption). Fork keeps these mappings shared (not COW).
    shm: bool,
    /// true for a read-only file-backed page from the shared page cache
    /// (FCACHE). The Frame is owned by the cache and mapped read-only into
    /// every process loading the same file page; never pooled/freed here.
    fcache: bool,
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
    pages: Shared<BTreeMap<u64, Page>>,
    /// 2 MiB huge pages: 2 MiB-aligned VA -> HugePage (anonymous mmap/brk only;
    /// split back into 4 KiB Pages on partial munmap/mprotect or fork)
    huge: Shared<BTreeMap<u64, HugePage>>,
    /// lazy memory regions
    vmas: Shared<Vec<Vma>>,
    brk_base: u64,
    brk_cur: u64,
    mmap_next: u64,
    fs_base: u64,
    /// x86_64 per-thread GS base. easyos keeps the hardware GS base pinned to
    /// the kernel per-CPU area (no swapgs), so ARCH_SET_GS is recorded here and
    /// %gs:-relative accesses are emulated on fault (see gs_emulate()).
    gs_base: u64,
    fds: Shared<BTreeMap<i32, Fd>>,
    exited: bool,
    exit_code: i32,
    parent_pid: u64,
    /// pending exec/fork state
    argv0: Vec<u8>,
    /// full argv for /proc/self/cmdline
    cmdline: Vec<Vec<u8>>,
    /// blocked in wait4: (want_pid, status_ptr)
    wait_for: Option<(i64, u64)>,
    /// saved one-shot Reply capability (TCB_SaveCaller) for a task parked on
    /// its wait4 fault message until a child exits
    wait_reply: Option<usize>,
    /// guest VA where the vDSO image is mapped (0 = none)
    vdso_base: u64,
    /// current working directory (absolute, normalized)
    cwd: Vec<u8>,
    /// blocked syscall on a pipe: (fd, guest buf/ptr, len) + saved Reply cap
    pending_pipe: Option<(i32, u64, usize, bool)>, // (fd, ptr, len, is_write)
    pending_pipe_nr: u64,                          // syscall nr for re-dispatch (recvmsg/sendmsg)
    pending_pipe_args: [u64; 6],
    pending_pipe_reply: Option<usize>,
    /// parked in epoll_wait: (epfd, events_ptr, maxevents, timeout_ms, deadline_ms, saved Reply cap)
    pending_epoll: Option<(i32, u64, usize, i32, u64, usize)>,
    /// task parked in poll/ppoll: (fds_ptr, nfds, timeout_ms, deadline_ms, saved Reply cap)
    pending_poll: Option<(u64, usize, i64, u64, usize)>,
    /// parked in nanosleep/clock_nanosleep: (deadline_ms, saved Reply cap)
    pending_sleep: Option<(u64, usize)>,
    /// parked in a blocking binder ioctl(BINDER_WRITE_READ): (fd, req, arg, saved Reply cap)
    pending_binder: Option<(i32, u64, u64, usize)>,
    /// blocked in futex(FUTEX_WAIT): (uaddr, expected, saved Reply cap)
    futex_wait: Option<(u64, u32, usize)>,
    /// saved user context while a signal handler runs: (rip, rsp, rflags, rdi..)
    sig_saved: Option<[u64; 10]>,
    /// pending signal numbers to deliver (delivered at syscall return)
    sig_pending: Vec<u32>,
    /// handler addresses per signal (0 = default, 1 = ignore)
    sig_handler: BTreeMap<u32, u64>,
    /// old signal mask (we do not block signals: mask ignored)
    sig_restorer: u64,
    /// thread group: threads sharing a VSpace with the leader (CLONE_VM)
    threads: Vec<usize>, // tids of other threads in the same process
    is_thread: bool,
    /// for threads: the leader's pid (shared address space owner); 0 otherwise
    group_id: u64,
    /// ITIMER_REAL (setitimer): next expiry and interval in clock_millis() ms
    itimer_next: u64,
    itimer_interval: u64,
    /// CLONE_CHILD_CLEARTID / set_tid_address: guest address holding this
    /// task's TID, zeroed + futex-woken when the task exits (glibc pthread_join).
    clear_child_tid: u64,
    /// Diagnostics: first time this task executed a syscall (mono_ms, 0=never).
    first_sys_ms: u64,
    last_sys_ms: u64,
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
    if pg.fb || pg.shm || pg.fcache { return; } // owned by the zone fb / shm / file cache, not pooled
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
/// Upper bound on the recycled-frame pool. Every live Frame cap occupies a
/// CapTable slot in the kernel; letting the pool grow unbounded kept tens of
/// thousands of caps alive and forced CapTable::grow_ovf to allocate a multi-MB
/// contiguous block (see easy-os-kernel issue #26). Beyond the cap, release
/// the Frame object and its cap slot.
const FRAME_POOL_MAX: usize = 8192;
fn free_frame(slot: usize, objid: u64) {
    // Drop any server FRAME_MAP association so a later cap_delete is clean.
    if frame_pool().len() >= FRAME_POOL_MAX {
        fmap_forget(slot);
        let _ = e::cap_delete(slot);
        return;
    }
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
    // Low (< 4 GiB) addresses sit on top of the kernel identity map; map 4 KiB
    // pages there so prepare_low_va can split the identity leaf per page.
    if page < 0x80_0000_0000 { return false; }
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
        p.pages.insert(hb + k * 0x1000, Page { slot: hp.slot, objid: hp.objid, cow: false, fb: false, shm: false, fcache: false });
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
        let mut cached = [false; 64];
        let mut n = 0usize;
        let mut q = page;
        while q < end && n < 64 && !p.pages.contains_key(&q) {
            if let Some(cslot) = fcache_for_vma(&vma, q) {
                vas[n] = q; slots[n] = cslot; cached[n] = true;
                n += 1; q += 0x1000;
                continue;
            }
            let full_page = match vma.backing {
                Backing::Rootfs { idx, vaddr, off, filesz } => {
                    if q >= vaddr && q + 0x1000 <= vaddr + filesz {
                        let fpos = off + (q - vaddr);
                        match idx {
                            Some(i) => fpos + 0x1000 <= vfs().size_of(i),
                            None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                        }
                    } else { false }
                }
                Backing::Anon | Backing::Fb | Backing::Shm { .. } => false,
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
        if vas[0] < 0x80_0000_0000 { for k in 0..n { prepare_low_va(p, vas[k]); } }
        // Cached pages must be mapped read-only (they are shared across
        // processes); writable private pages use the VMA rights.
        let all_cached = cached[..n].iter().all(|&c| c);
        let any_cached = cached[..n].iter().any(|&c| c);
        if !any_cached {
            if e::vspace_map_range(p.vspace, &slots[..n], vas[0], vma.rights) == n as u64 {
                ok = n;
            } else {
                for k in 0..n {
                    if e::vspace_map_rights(p.vspace, slots[k], vas[k], vma.rights) { ok = k + 1; } else { break; }
                }
            }
        } else if all_cached {
            // All shared cache pages: one range map with read-only rights.
            if e::vspace_map_range(p.vspace, &slots[..n], vas[0], vma.rights & !P_WRITE) == n as u64 {
                ok = n;
            } else {
                for k in 0..n {
                    if e::vspace_map_rights(p.vspace, slots[k], vas[k], vma.rights & !P_WRITE) { ok = k + 1; } else { break; }
                }
            }
        } else {
            let mut all_ok = true;
            for k in 0..n {
                let r = if cached[k] { vma.rights & !P_WRITE } else { vma.rights };
                if !e::vspace_map_rights(p.vspace, slots[k], vas[k], r) { all_ok = false; break; }
            }
            if all_ok { ok = n; }
        }
        for k in 0..ok {
            let qv = vas[k];
            if cached[k] {
                p.pages.insert(qv, Page { slot: slots[k], objid: 0, cow: true, fb: false, shm: false, fcache: true });
                continue;
            }
            if let Backing::Rootfs { idx, vaddr, off, filesz } = vma.backing {
                let poff = qv + 0x1000;
                let lo = core::cmp::max(qv, vaddr);
                let hi = core::cmp::min(poff, vaddr + filesz);
                if hi > lo {
                    let fpos = (off + (lo - vaddr)) as usize;
                    let want = (hi - lo) as usize;
                    copy_node_chunk_to_frame(idx, fpos, want, slots[k], (lo - qv) as usize);
                }
            }
            p.pages.insert(qv, Page { slot: slots[k], objid: 0, cow: false, fb: false, shm: false, fcache: false });
        }
        for k in ok..n { if !cached[k] { free_frame(slots[k], 0); } }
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
        if let Some(pg) = p.pages.get(&page).copied() {
            if pg.fcache {
                let r = vma_for(p, page).map(|v| v.rights | P_WRITE | P_USER).unwrap_or(P_READ | P_WRITE | P_USER);
                if !fcache_break(p, page, r, pg) { break; }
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

// ---- virtual /dev/fb0 (zone framebuffer passthrough, ring 3 only) ----
// The launcher grants linuxserver one or more SharedPage capabilities holding
// the zone framebuffer pixels (named `fb0-buf` = page 0, `fb0-buf.1` = page 1,
// ...). Each SharedPage is mapped into the guest process's VSpace with
// TCB_MAP_INTO at mmap(/dev/fb0) time: zero-copy (the guest writes the very
// pages that zonecomp/displaysrv read). The geometry comes from the startup
// env FB0_W/FB0_H (default 64x48).
struct FbDev {
    w: u32,
    h: u32,
    pages: Vec<usize>, // SharedPage cap slots (owned by the launcher, not freed here)
    map: BTreeMap<usize, usize>, // page index -> server VA (cached PAGE_MAP of the SharedPage)
    present: Vec<u8>, // last bytes written via write()/pwrite() (shadow for readback)
}
static mut FB_DEV: Option<FbDev> = None;
fn fb_dev() -> Option<&'static mut FbDev> { unsafe { FB_DEV.as_mut() } }
/// Server VA of a framebuffer shared page, mapped once and cached. Avoids a
/// PAGE_MAP invoke on every /dev/fb0 read/write and avoids re-triggering the
/// FRAME_MAP/PAGE_MAP VA-window collision on each access.
fn fb_page_va(page: usize) -> Option<usize> {
    let f = fb_dev()?;
    if let Some(&va) = f.map.get(&page) { return Some(va); }
    let slot = *f.pages.get(page)?;
    let va = map_shared_tracked(slot)?;
    f.map.insert(page, va);
    Some(va)
}
/// ioctl handler for the virtual evdev devices (keyboard dev=0, mouse dev=1).
fn evdev_ioctl(dev: u8, req: u64, arg: u64, p: &mut Proc) -> i64 {
    let ty = (req >> 8) & 0xff;
    let nr = (req & 0xff) as u32;
    let len = ((req >> 16) & 0x3fff) as usize;
    if ty != b'E' as u64 { return -25; }
    let mouse = dev == 1;
    const VERSION: u32 = 0x010001;
    let put = |p: &mut Proc, data: &[u8]| -> i64 {
        if arg != 0 { gwrite(p, arg, data); }
        data.len() as i64
    };
    match nr {
        0x01 => { let v = VERSION.to_le_bytes(); put(p, &v) }
        0x02 => { // EVIOCGID
            let mut b = [0u8; 8];
            b[0..2].copy_from_slice(&3u16.to_le_bytes()); // BUS_USB
            b[2..4].copy_from_slice(&0x1234u16.to_le_bytes());
            b[4..6].copy_from_slice(&(if mouse { 0x5679u16 } else { 0x5678u16 }).to_le_bytes());
            b[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
            put(p, &b)
        }
        0x03 => { // EVIOCGREP
            let mut b = [0u8; 8];
            b[0..4].copy_from_slice(&250u32.to_le_bytes());
            b[4..8].copy_from_slice(&33u32.to_le_bytes());
            put(p, &b)
        }
        0x04 => { // EVIOCGKEYCODE => {scancode, keycode} = 0 (unset)
            let b = [0u8; 8]; put(p, &b)
        }
        0x06 => { // EVIOCGNAME(len)
            let s: &[u8] = if mouse { b"easyos mouse\0" } else { b"easyos keyboard\0" };
            let n = core::cmp::min(len, s.len());
            put(p, &s[..n])
        }
        0x07 => { // EVIOCGPHYS(len)
            let s: &[u8] = if mouse { b"usb-easyos-1/input1\0" } else { b"usb-easyos-1/input0\0" };
            let n = core::cmp::min(len, s.len());
            put(p, &s[..n])
        }
        0x08 => { // EVIOCGUNIQ(len)
            let s = [0u8];
            let n = core::cmp::min(len, 1);
            put(p, &s[..n])
        }
        0x09 => put(p, &alloc::vec![0u8; len]), // EVIOCGPROP
        0x18 | 0x19 | 0x1a | 0x1b | 0x0a => put(p, &alloc::vec![0u8; len]), // key/led/snd/sw/mtslots
        0x90 | 0x91 | 0xa0 => 0, // EVIOCGRAB / REVOKE / SCLOCKID
        x if x >= 0x20 && x <= 0x3f => { // EVIOCGBIT(ev, len)
            let ev = x - 0x20;
            let mut b = alloc::vec![0u8; len];
            let set = |b: &mut Vec<u8>, bit: usize| { if bit / 8 < b.len() { b[bit / 8] |= 1u8 << (bit % 8); } };
            match ev {
                0 => { // EV_SYN | EV_KEY | (EV_REL mouse) | EV_LED|EV_REP kbd
                    set(&mut b, 0); set(&mut b, 1);
                    if mouse { set(&mut b, 2); } else { set(&mut b, 17); set(&mut b, 20); }
                }
                1 => { // EV_KEY
                    if mouse { set(&mut b, 0x110); set(&mut b, 0x111); set(&mut b, 0x112); }
                    else { for k in 1..248usize { set(&mut b, k); } }
                }
                2 if mouse => { set(&mut b, 0); set(&mut b, 1); set(&mut b, 8); }
                _ => {}
            }
            put(p, &b)
        }
        _ => -25, // ENOTTY (ABS axes etc: not supported; Xorg treats as absent)
    }
}

fn fb_init(env: &[Vec<u8>]) {
    let mut w = 64u32; let mut h = 48u32;
    for e in env {
        if let Some(r) = e.strip_prefix(b"FB0_W=") { w = parse_u32(r).unwrap_or(w); }
        if let Some(r) = e.strip_prefix(b"FB0_H=") { h = parse_u32(r).unwrap_or(h); }
    }
    let need = ((w as usize * h as usize * 4) + 4095) / 4096;
    let mut pages: Vec<usize> = Vec::new();
    // `fb0-buf` (page 0) then `fb0-buf.1`.. in order, up to the geometry need
    // (a 1024x768 zone framebuffer is 768 pages).
    if let Some(s) = e::cap_slot_named(e::CAP_SHAREDPAGE, b"fb0-buf") { pages.push(s); }
    for i in 1..(need.max(1).min(1024) as u32) {
        let mut nm = [0u8; 32];
        let pre = b"fb0-buf.";
        let mut nl = 0usize;
        for &c in pre { nm[nl] = c; nl += 1; }
        let mut d = [0u8; 4]; let mut n = 0usize; let mut v = i;
        while v > 0 { d[n] = b'0' + (v % 10) as u8; n += 1; v /= 10; }
        for k in (0..n).rev() { nm[nl] = d[k]; nl += 1; }
        if let Some(s) = e::cap_slot_named(e::CAP_SHAREDPAGE, &nm[..nl]) { pages.push(s); } else { break; }
    }
    if pages.len() < need {
        // No zone framebuffer was granted: synthesize an in-memory shadow so
        // /dev/fb0 still works as a headless framebuffer (tests/legacy guests).
        let mut v = Vec::new();
        for _ in pages.len()..need {
            match e::create_shared_page(e::CAP_READ | e::CAP_WRITE | e::CAP_GRANT) { Some(s) => v.push(s), None => break }
        }
        pages.extend(v);
    }
    unsafe { FB_DEV = Some(FbDev { w, h, pages, map: BTreeMap::new(), present: Vec::new() }); }
}
// ---- virtual evdev input devices (keyboard event0, mouse event1) ----
// The launcher injects external keyboard/mouse events (input_event records)
// into a shared page named `input-page`; linuxserver exposes them to the guest
// as /dev/input/event0 (keyboard) and /dev/input/event1 (mouse) so a real Xorg
// evdev driver reads them (no XTEST synthesis required).
//
// input-page layout:
//   0   u32 magic 0x494E5054 ("INPT")
//   4   u32 ring capacity (records)
//   8   u32 kbd head,   12 u32 kbd tail
//   16  u32 mouse head, 20 u32 mouse tail
//   128..   kbd records   (24 bytes each, capacity records)
//   128+cap*24..  mouse records
// record = input_event { u64 sec, u64 usec, u16 type, u16 code, i32 value }
struct InputPage { va: usize, cap: usize, kbd_off: usize, mouse_off: usize }
static mut INPUT_PAGE: Option<InputPage> = None;
const INPUT_MAGIC: u32 = 0x494E_5054;
const INPUT_HDR: usize = 128;
const INPUT_REC: usize = 24;
fn input_init() {
    if let Some(slot) = e::cap_slot_named(e::CAP_SHAREDPAGE, b"input-page") {
        if let Some(va) = map_shared_tracked(slot) {
            let rd = |o: usize| unsafe { core::ptr::read_volatile((va + o) as *const u32) };
            if rd(0) != INPUT_MAGIC { return; }
            let cap = rd(4) as usize;
            if cap == 0 || INPUT_HDR + cap * INPUT_REC * 2 > 4096 { return; }
            unsafe {
                INPUT_PAGE = Some(InputPage { va, cap, kbd_off: INPUT_HDR, mouse_off: INPUT_HDR + cap * INPUT_REC });
            }
        }
    }
}
fn input_head_tail(dev: u8) -> Option<(u32, u32)> {
    let ip = match unsafe { INPUT_PAGE.as_ref() } { Some(x) => x, None => return None };
    let (ho, to) = if dev == 0 { (8usize, 12usize) } else { (16usize, 20usize) };
    unsafe {
        let h = core::ptr::read_volatile((ip.va + ho) as *const u32);
        let t = core::ptr::read_volatile((ip.va + to) as *const u32);
        Some((h, t))
    }
}
/// Read up to `max_recs` input_event records for `dev` (0 kbd, 1 mouse) from
/// the shared ring into `out`. Returns number of records copied.
fn input_read_recs(dev: u8, max_recs: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let ip = match unsafe { INPUT_PAGE.as_ref() } { Some(x) => x, None => return out };
    let (h, t) = match input_head_tail(dev) { Some(x) => x, None => return out };
    let avail = h.wrapping_sub(t) as usize;
    let n = core::cmp::min(avail, max_recs);
    let base = if dev == 0 { ip.kbd_off } else { ip.mouse_off };
    for k in 0..n {
        let idx = (t as usize + k) % ip.cap;
        let off = base + idx * INPUT_REC;
        let src = unsafe { core::slice::from_raw_parts((ip.va + off) as *const u8, INPUT_REC) };
        out.extend_from_slice(src);
    }
    if n > 0 {
        let to = if dev == 0 { 12usize } else { 20usize };
        unsafe { core::ptr::write_volatile((ip.va + to) as *mut u32, t.wrapping_add(n as u32)); }
    }
    out
}
fn parse_u32(b: &[u8]) -> Option<u32> {
    let mut v = 0u32; let mut any = false;
    for &c in b { if c.is_ascii_digit() { v = v.saturating_mul(10).saturating_add((c - b'0') as u32); any = true; } }
    if any { Some(v) } else { None }
}
/// Build fb_var_screeninfo (160 bytes) for the current geometry.
fn fb_fill_var(out: &mut [u8; 160]) {
    let (w, h) = match fb_dev() { Some(f) => (f.w, f.h), None => (64, 48) };
    for b in out.iter_mut() { *b = 0; }
    out[0..4].copy_from_slice(&w.to_le_bytes());
    out[4..8].copy_from_slice(&h.to_le_bytes());
    out[8..12].copy_from_slice(&w.to_le_bytes());
    out[12..16].copy_from_slice(&h.to_le_bytes());
    out[24..28].copy_from_slice(&32u32.to_le_bytes()); // bits_per_pixel
    // red/green/blue bitfields: offset,length (XRGB8888 little-endian = B,G,R,X)
    out[32..36].copy_from_slice(&16u32.to_le_bytes()); out[36..40].copy_from_slice(&8u32.to_le_bytes());
    out[44..48].copy_from_slice(&8u32.to_le_bytes());  out[48..52].copy_from_slice(&8u32.to_le_bytes());
    out[56..60].copy_from_slice(&0u32.to_le_bytes());  out[60..64].copy_from_slice(&8u32.to_le_bytes());
    out[68..72].copy_from_slice(&24u32.to_le_bytes()); out[72..76].copy_from_slice(&8u32.to_le_bytes());
    let _ = h;
}
/// Build fb_fix_screeninfo (80 bytes).
fn fb_fill_fix(out: &mut [u8; 80]) {
    let (w, h) = match fb_dev() { Some(f) => (f.w, f.h), None => (64, 48) };
    for b in out.iter_mut() { *b = 0; }
    let id = b"easyos-fb0";
    out[..id.len()].copy_from_slice(id);
    out[24..28].copy_from_slice(&(w * h * 4).to_le_bytes()); // smem_len
    out[28..32].copy_from_slice(&0u32.to_le_bytes()); // FB_TYPE_PACKED_PIXELS
    out[36..40].copy_from_slice(&2u32.to_le_bytes()); // FB_VISUAL_TRUECOLOR
    out[48..52].copy_from_slice(&(w * 4).to_le_bytes()); // line_length
}
/// Map the fb SharedPages into the process VSpace at `va` (all pages).
fn fb_map_proc(p: &mut Proc, va: u64, len: usize, rights: u8) -> bool {
    let f = match fb_dev() { Some(f) => f, None => return false };
    let n = core::cmp::min(len / 0x1000, f.pages.len());
    if n == 0 { return false; }
    // TCB_MAP_INTO maps one SharedPage into the caller's child (the process's
    // current task tid). The pages are mapped at consecutive guest VAs.
    if p.tid == 0 { return false; }
    for i in 0..n {
        let slot = f.pages[i];
        let gva = va + (i as u64) * 0x1000;
        if e::map_into(p.tid, slot, gva).is_none() {
            // Roll back the pages mapped so far (the VMA is not installed yet).
            let _ = e::vspace_unmap_range(p.vspace, va, i as u64);
            return false;
        }
        // map_into maps with the SharedPage cap's rights (READ|WRITE), which is
        // what we want for a writable fb mapping.
        let _ = rights;
        p.pages.insert(gva, Page { slot, objid: 0, cow: false, fb: true, shm: false, fcache: false });
    }
    true
}
/// Prepare a low (< 4 GiB) user VA above RAM for mapping: the kernel's
/// identity map covers it with 2 MiB supervisor leaves. Split the covering
/// leaf into 4 KiB PTEs (with the same supervisor permissions) so the
/// guest VSpace can install user Frames there. Harmless/no-op if the leaf
/// was already split or there is no huge leaf.
fn prepare_low_va(p: &Proc, va: u64) {
    if va >= 0x80_0000_0000 { return; }
    let hb = va & !(0x20_0000u64 - 1);
    if p.huge.contains_key(&hb) { return; }
    let _ = e::vspace_split(p.vspace, hb);
}

/// Allocate a Frame and map it into the process VSpace at `va`.
fn map_fresh_page(p: &mut Proc, va: u64, rights: u8) -> Option<usize> {
    prepare_low_va(p, va);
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
    p.pages.insert(va & !0xfff, Page { slot, objid, cow: false, fb: false, shm: false, fcache: false });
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

/// Returns Some(cache slot) when this rootfs page is a full, page-aligned,
/// read-only file page that can be served from the shared file cache.
fn fcache_for_vma(vma: &Vma, page: u64) -> Option<usize> {
    // Private writable segments can use the shared read-only cache page too:
    // it is mapped read-only with cow=true, so the first guest write breaks
    // COW into a private Frame (handle_fault). This avoids re-reading and
    // copying file pages that are never written.
    match vma.backing {
        Backing::Rootfs { idx: Some(i), vaddr, off, filesz } => {
            if page >= vaddr && page + 0x1000 <= vaddr + filesz && vfs().is_lazy(i) {
                let fpos = (off + (page - vaddr)) as usize;
                if fpos & 0xfff == 0 { return fcache_get(i, fpos); }
            }
            None
        }
        _ => None,
    }
}

/// Break a shared file-cache page into a private writable Frame (copy once).
fn fcache_break(p: &mut Proc, page: u64, rights: u8, old: Page) -> bool {
    let (nslot, _) = match alloc_frame_uninit() { Some(x) => x, None => return false };
    let mut tmp = [0u8; 4096];
    frame_read(old.slot, 0, &mut tmp);
    frame_write(nslot, 0, &tmp);
    if !e::vspace_map_rights(p.vspace, nslot, page, rights) {
        free_frame(nslot, 0); return false;
    }
    p.pages.insert(page, Page { slot: nslot, objid: 0, cow: false, fb: false, shm: false, fcache: false });
    true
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
                // Also require that the file actually holds all bytes of this page;
                // a truncated image leaves a tail that must be zero.
                let fpos = off + (page - vaddr);
                match idx {
                    Some(i) => fpos + 0x1000 <= vfs().size_of(i),
                    None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                }
            } else { false }
        }
        Backing::Anon | Backing::Fb | Backing::Shm { .. } => false,
    };
    if full_page {
        if let Some(cslot) = fcache_for_vma(&vma, page) {
            if e::vspace_map_rights(p.vspace, cslot, page, vma.rights & !P_WRITE) {
                p.pages.insert(page, Page { slot: cslot, objid: 0, cow: true, fb: false, shm: false, fcache: true });
                return Some(cslot);
            }
        }
    }
    let slot = if full_page { map_fresh_page_uninit(p, page, vma.rights)? }
               else { map_fresh_page(p, page, vma.rights)? };
    match vma.backing {
        Backing::Anon | Backing::Fb | Backing::Shm { .. } => {}
        Backing::Rootfs { idx, vaddr, off, filesz } => {
            let poff = page + 0x1000;
            let lo = core::cmp::max(page, vaddr);
            let hi = core::cmp::min(poff, vaddr + filesz);
            if hi > lo {
                let fpos = (off + (lo - vaddr)) as usize;
                let want = (hi - lo) as usize;
                copy_node_chunk_to_frame(idx, fpos, want, slot, (lo - page) as usize);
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
///
/// Layout follows the Linux kernel's `create_elf_tables` (highest address
/// first in memory):
///   [strings: argv[0] NUL argv[1] NUL ... env[0] NUL ...]
///   [AT_RANDOM 16 bytes][AT_PLATFORM "x86_64\0"]
///   [auxv pairs][AT_NULL]
///   [envp pointers][NULL]
///   [argv pointers][NULL]
///   [argc]  <- rsp
/// String addresses MUST increase with the index: Android's app_process
/// computes the argv block size as `argv[argc-1] + strlen + 1 - argv[0]` and
/// passes it to memset; a reversed layout makes that a huge size_t (kernel
/// issue #26 was triggered by the resulting multi-page zero fill).
fn build_initial_stack(p: &mut Proc, stack_top: u64, argv: &[Vec<u8>], envp: &[Vec<u8>], auxv: &[(u64, u64)]) -> u64 {
    // --- string block, laid out at the top of the stack in ascending order ---
    let mut str_ptrs: Vec<u64> = Vec::new();
    let mut env_ptrs: Vec<u64> = Vec::new();
    // Lay out: argv strings, envp strings, AT_RANDOM, AT_PLATFORM.
    let mut strings: Vec<u8> = Vec::new();
    for a in argv {
        str_ptrs.push(0); // placeholder, fixed below
        strings.extend_from_slice(a);
        strings.push(0);
    }
    for e in envp {
        env_ptrs.push(0);
        strings.extend_from_slice(e);
        strings.push(0);
    }
    // AT_RANDOM: 16 random bytes, aligned to 16.
    while strings.len() % 16 != 0 { strings.push(0); }
    let rand_off = strings.len();
    let mut seed: u64 = 0x9e3779b97f4a7c15 ^ stack_top ^ mono_ms();
    for _ in 0..16 { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; strings.push(seed as u8); }
    // AT_PLATFORM "x86_64\0", 8-aligned.
    while strings.len() % 8 != 0 { strings.push(0); }
    let plat_off = strings.len();
    strings.extend_from_slice(b"x86_64\0");

    let mut sp = (stack_top - 16) & !0xfu64;
    sp -= strings.len() as u64;
    sp &= !0xfu64;
    let str_base = sp;
    gwrite(p, str_base, &strings);
    // Recompute the pointers now that str_base is known.
    let mut cur = str_base;
    for (i, a) in argv.iter().enumerate() {
        str_ptrs[i] = cur;
        cur += a.len() as u64 + 1;
    }
    for (i, e) in envp.iter().enumerate() {
        env_ptrs[i] = cur;
        cur += e.len() as u64 + 1;
    }
    let rand_va = str_base + rand_off as u64;
    let plat_va = str_base + plat_off as u64;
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

    // Below the string block: auxv, envp ptrs, argv ptrs, argc (all descending).
    sp &= !0x7u64;
    sp -= 8;
    let mut i = entries.len();
    while i > 0 {
        i -= 1;
        let (k, v) = entries[i];
        sp -= 8; gwrite(p, sp, &v.to_le_bytes());
        sp -= 8; gwrite(p, sp, &k.to_le_bytes());
    }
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
    // SysV: rsp at entry is 16-byte aligned (argc slot).
    if sp % 16 != 0 { sp -= 8; }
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
        if os < v.start { out.push(clip_vma(old, os, v.start)); }
        if oe > v.end { out.push(clip_vma(old, v.end, oe)); }
    }
    out.push(v);
    // Keep the list sorted by start for vma_for's binary search.
    out.sort_by_key(|v| v.start);
    *p.vmas = out;
}

/// Remove VMAs overlapping [start, end), trimming partial ones.
fn remove_vmas(p: &mut Proc, start: u64, end: u64) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas.iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= start || os >= end { out.push(*old); continue; }
        if os < start { out.push(clip_vma(old, os, start)); }
        if oe > end { out.push(clip_vma(old, end, oe)); }
    }
    out.sort_by_key(|v| v.start);
    *p.vmas = out;
}

/// Set protection on an existing VMA range (split at boundaries).
fn set_vma_prot(p: &mut Proc, start: u64, end: u64, rights: u8) {
    let mut out: Vec<Vma> = Vec::new();
    for old in p.vmas.iter() {
        let (os, oe) = (old.start, old.end);
        if oe <= start || os >= end { out.push(*old); continue; }
        if os < start { out.push(clip_vma(old, os, start)); }
        let ls = core::cmp::max(os, start);
        let le = core::cmp::min(oe, end);
        out.push(Vma { rights, ..clip_vma(old, ls, le) });
        if oe > end { out.push(clip_vma(old, end, oe)); }
    }
    out.sort_by_key(|v| v.start);
    *p.vmas = out;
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

/// Look up an existing regular file (following symlinks) and return its VFS node
/// index (loading lower content into the overlay on first use).
fn vfs_lookup_file(path: &[u8]) -> Option<usize> {
    let v = vfs();
    let (rp, kind, sz, _) = v.resolve(path, true).ok()?;
    if kind != KIND_FILE { return None; }
    if let Some(&i) = v.idx.get(&rp) { return Some(i); }
    v.node_for_lower(&rp, kind, sz).ok()
}

/// Locate the guest ELF for execve: returns the VFS node index, or None to use
/// INIT_GUEST_ELF (the compile-time single-guest fast path).
fn find_executable(path: &[u8]) -> Option<Option<usize>> {
    if let Some(i) = vfs_lookup_file(path) {
        if vfs().size_of(i) > 0 { return Some(Some(i)); }
    }
    if path == INIT_PROG && !INIT_GUEST_ELF.is_empty() { return Some(None); }
    None
}
/// Borrow an ELF image from a VFS node (or INIT_GUEST_ELF) WITHOUT cloning it:
/// the server's bump allocator never frees, and cloning libc (~2 MiB) on every
/// execve leaked megabytes and cost ~3-4 M cycles per exec.
fn executable_slice(which: Option<usize>) -> &'static [u8] {
    match which {
        Some(i) => {
            let v = vfs();
            if v.is_lazy(i) { let _ = v.materialise(i); }
            node_data(i)
        }
        None => INIT_GUEST_ELF,
    }
}

/// Read `want` bytes at file offset `fpos` from VFS node `idx` (lazy-safe) and
/// write them to frame `slot` starting at frame offset `dst_off`. Keeps the
/// ELF page paths from loading a whole lazily-backed rootfs file into the heap.
fn copy_node_chunk_to_frame(idx: Option<usize>, fpos: usize, want: usize, slot: usize, dst_off: usize) {
    match idx {
        Some(i) => {
            let v = vfs();
            let mut done = 0usize;
            while done < want {
                let n = core::cmp::min(want - done, 65536);
                match v.read_at(i, fpos + done, n) {
                    Ok(chunk) if !chunk.is_empty() => {
                        frame_write(slot, dst_off + done, &chunk);
                        done += chunk.len();
                        if chunk.len() < n { break; }
                    }
                    _ => break,
                }
            }
        }
        None => {
            if fpos < INIT_GUEST_ELF.len() {
                let cnt = core::cmp::min(want, INIT_GUEST_ELF.len() - fpos);
                frame_write(slot, dst_off, &INIT_GUEST_ELF[fpos..fpos + cnt]);
            }
        }
    }
}

/// Cross-process cache of read-only file-backed pages (shared libraries and
/// ELF text/rodata). Key: (vfs node index, page-aligned file offset). The
/// Frame is owned by the cache and mapped read-only into every process that
/// loads the page, so the 7 Xfce processes sharing libgtk/libc/libx11 pay one
/// decode+copy instead of seven. Only complete, page-aligned file pages from
/// read-only VMAs are cached (writable private data segments are not).
static mut FCACHE: Option<BTreeMap<(usize, u64), usize>> = None;
fn fcache_map() -> &'static mut BTreeMap<(usize, u64), usize> {
    unsafe { if FCACHE.is_none() { FCACHE = Some(BTreeMap::new()); } FCACHE.as_mut().unwrap() }
}
const FCACHE_MAX_PAGES: usize = 48 * 1024; // ~192 MiB of unique file pages
fn fcache_get(idx: usize, fpos: usize) -> Option<usize> {
    if fpos & 0xfff != 0 { return None; }
    let key = (idx, fpos as u64);
    if let Some(&slot) = fcache_map().get(&key) { return Some(slot); }
    if fcache_map().len() >= FCACHE_MAX_PAGES { return None; }
    if (fpos as u64) + 4096 > vfs().size_of(idx) { return None; }
    let (slot, _) = alloc_frame_uninit()?;
    copy_node_chunk_to_frame(Some(idx), fpos, 4096, slot, 0);
    fcache_map().insert(key, slot);
    Some(slot)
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
static mut STARTUP_ENV: Option<Vec<Vec<u8>>> = None;

static mut NO_FASTLIB: bool = false;

fn default_env(elf: &[u8]) -> Vec<Vec<u8>> {
    let mut env: Vec<Vec<u8>> = Vec::new();
    // Container/zone environment delivered through the startup page. Skip keys
    // already set below so the conservative defaults remain authoritative.
    unsafe {
        if let Some(ev) = STARTUP_ENV.as_ref() {
            for e in ev.iter() {
                env.push(e.clone());
            }
        }
    }
    // The fast path lib reads the EASYINFO page that map_info_page maps; on
    // base-linux that page is not mapped (the guest monitor has its own info
    // path), so only preload it on easyos.
    #[cfg(not(target_os = "linux"))]
    if !FASTLIB_ELF.is_empty() && !unsafe { NO_FASTLIB } {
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
    let which = match find_executable(path) {
        Some(w) => w,
        None => { console(b"[lsrv] find_exec FAIL "); console(path); console(b"\n"); return None; }
    };
    let mut elf: &[u8] = executable_slice(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    let mut used_ldso = false;
    let mut ld_idx: Option<usize> = None;
    let interp = elf_interp(elf);
    if !interp.is_empty() {
        // Resolve the interpreter against the rootfs (Debian layout aliases).
        let mut ipath = interp.clone();
        let mut idx = vfs_lookup_file(&ipath);
        if idx.is_none() {
            for cand in [b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice(),
                         b"/lib/ld-linux-x86-64.so.2".as_slice(),
                         b"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice()] {
                if let Some(i) = vfs_lookup_file(cand) { idx = Some(i); ipath = cand.to_vec(); break; }
            }
        }
        if let Some(i) = idx {
            let mut av: Vec<Vec<u8>> = Vec::new();
            av.push(ipath.clone());
            let is_android_linker = ipath.rsplit(|&c| c == b'/').next()
                .map(|b| b.starts_with(b"linker")).unwrap_or(false);
            if !is_android_linker {
                av.push(b"--library-path".to_vec());
                av.push(b"/lib/x86_64-linux-gnu".to_vec());
            }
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
        pid, tid: 0, vspace, pages: Shared::new(BTreeMap::new()), huge: Shared::new(BTreeMap::new()), vmas: Shared::new(Vec::new()),
        brk_base: 0, brk_cur: 0, mmap_next: 0x7000_0000_0000, fs_base: 0, gs_base: 0,
        fds: Shared::new(BTreeMap::new()), exited: false, exit_code: 0, parent_pid: 0,
        argv0: if argv.is_empty() { path.to_vec() } else { argv[0].clone() },
        cmdline: if argv.is_empty() { alloc::vec![path.to_vec()] } else { argv.to_vec() },
        wait_for: None, wait_reply: None, vdso_base: 0, cwd: b"/".to_vec(),
        pending_pipe: None, pending_pipe_reply: None, pending_pipe_nr: 0, pending_pipe_args: [0; 6],
        pending_epoll: None, pending_poll: None,
        pending_sleep: None,
        pending_binder: None,
        futex_wait: None, sig_saved: None,
        sig_pending: Vec::new(), sig_handler: BTreeMap::new(), sig_restorer: 0,
        threads: Vec::new(), is_thread: false, group_id: 0,
        itimer_next: 0, itimer_interval: 0, clear_child_tid: 0, first_sys_ms: 0, last_sys_ms: 0,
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


// ---- epoll (Phase 4): minimal level-triggered epoll over fds ----
// epoll_wait reports fds that are "ready": pipes with data/EOF/room, console
// fds always writable, /dev/null readable+writable. Events are recomputed on
// every wait (level-triggered).
// ---- eventfd / timerfd / signalfd (Wayland compositors: wlroots uses all
// three as its event-loop wakeups) ----
struct EventFd { count: u64, semaphore: bool }
static mut EVENTFDS: Option<Vec<Option<EventFd>>> = None;
fn eventfds() -> &'static mut Vec<Option<EventFd>> {
    unsafe { if EVENTFDS.is_none() { EVENTFDS = Some(Vec::new()); } EVENTFDS.as_mut().unwrap() }
}
struct TimerFd { next_ns: u64, interval_ns: u64, armed: bool }
static mut TIMERFDS: Option<Vec<Option<TimerFd>>> = None;
fn timerfds() -> &'static mut Vec<Option<TimerFd>> {
    unsafe { if TIMERFDS.is_none() { TIMERFDS = Some(Vec::new()); } TIMERFDS.as_mut().unwrap() }
}
struct SignalFd { mask: u64 }
static mut SIGNALFDS: Option<Vec<Option<SignalFd>>> = None;
fn signalfds() -> &'static mut Vec<Option<SignalFd>> {
    unsafe { if SIGNALFDS.is_none() { SIGNALFDS = Some(Vec::new()); } SIGNALFDS.as_mut().unwrap() }
}
/// Is this fd ready for epoll/poll right now (readiness of eventfd/timerfd/signalfd)?
fn fd_ready_extra(p: &Proc, f: &Fd) -> u32 {
    if f.is_dev == 11 {
        if let Some(Some(ef)) = eventfds().get(f.file) { if ef.count > 0 { return EPOLLIN; } }
    } else if f.is_dev == 12 {
        if let Some(Some(tf)) = timerfds().get(f.file) {
            if tf.armed && mono_ns() >= tf.next_ns { return EPOLLIN; }
        }
    } else if f.is_dev == 13 {
        if let Some(Some(sf)) = signalfds().get(f.file) {
            if !p.sig_pending.is_empty() && p.sig_pending.iter().any(|&s| (sf.mask >> (s & 63)) & 1 != 0) { return EPOLLIN; }
        }
    }
    let _ = p;
    0
}
// ---- shared memory objects (memfd_create / /dev/shm) ----
struct ShmFile {
    size: usize,
    pages: BTreeMap<u64, usize>, // page index -> Frame cap slot (owned by this object)
    path: Option<Vec<u8>>,       // Some for /dev/shm/<name> (unlink removes it)
    refs: u32,                   // open fds + mappings
    ashmem: bool,                // opened via /dev/ashmem (char device, size via ioctl)
    name: Vec<u8>,               // ASHMEM_SET_NAME / memfd name
    prot_mask: u32,              // ASHMEM_SET_PROT_MASK
    seals: u32,                  // memfd F_ADD_SEALS
}
static mut SHM_FILES: Option<Vec<Option<ShmFile>>> = None;
fn shm_files() -> &'static mut Vec<Option<ShmFile>> {
    unsafe { if SHM_FILES.is_none() { SHM_FILES = Some(Vec::new()); } SHM_FILES.as_mut().unwrap() }
}
fn shm_create(size: usize, path: Option<Vec<u8>>) -> Option<usize> {
    shm_create_ex(size, path, false)
}
fn shm_create_ex(size: usize, path: Option<Vec<u8>>, ashmem: bool) -> Option<usize> {
    let sf = shm_files();
    let id = sf.len();
    sf.push(Some(ShmFile { size, pages: BTreeMap::new(), path, refs: 1,
        ashmem, name: Vec::new(), prot_mask: 3, seals: 0 }));
    Some(id)
}
fn shm_find_path(path: &[u8]) -> Option<usize> {
    for (i, f) in shm_files().iter().enumerate() {
        if let Some(s) = f { if s.path.as_deref() == Some(path) { return Some(i); } }
    }
    None
}
/// Get (allocating if needed) the shared Frame slot backing page `idx` of shm
/// object `id`. The frame is owned by the shm object (never freed by proc exit).
fn shm_page_slot(id: usize, idx: u64) -> Option<usize> {
    let sf = shm_files();
    if id >= sf.len() { return None; }
    let f = sf[id].as_mut()?;
    if let Some(&slot) = f.pages.get(&idx) { return Some(slot); }
    let (slot, _objid) = alloc_frame_zeroed()?;
    f.pages.insert(idx, slot);
    Some(slot)
}

static mut SHM_OPEN_LAST: usize = usize::MAX;
struct Epoll { fds: Vec<(i32, u32, u64)> } // (fd, events, data)
static mut EPOLLS: Option<Vec<Option<Epoll>>> = None;
fn epolls() -> &'static mut Vec<Option<Epoll>> {
    unsafe { if EPOLLS.is_none() { EPOLLS = Some(Vec::new()); } EPOLLS.as_mut().unwrap() }
}
const EPOLLIN: u32 = 1;
const EPOLLOUT: u32 = 4;
const EPOLLERR: u32 = 8;
const EPOLLHUP: u32 = 0x10;
fn fd_ready(p: &Proc, fd: i32, want: u32) -> u32 {
    if fd < 0 { return 0; }
    let mut rev = 0u32;
    if let Some(f) = p.fds.get(&fd).copied() {
        if let Some((id, is_read)) = fd_pipe_end(&f) {
            let ps = pipes();
            if id < ps.len() {
                if is_read {
                    if !ps[id].buf.is_empty() || ps[id].writers == 0 { rev |= EPOLLIN | EPOLLHUP; }
                } else {
                    if ps[id].readers == 0 { rev |= EPOLLERR; }
                    if ps[id].buf.len() < PIPE_CAP { rev |= EPOLLOUT; }
                }
            }
        } else if f.is_dev == 7 {
            let us = unix_socks();
            if let Some(Some(u)) = us.get(f.file) { rev = sock_ready(u, true, want); }
        } else if f.is_dev == 9 || f.is_dev == 10 {
            let dev = if f.is_dev == 9 { 0u8 } else { 1u8 };
            if let Some((h, t)) = input_head_tail(dev) { if h != t { rev = EPOLLIN; } }
        } else if f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13 {
            rev = fd_ready_extra(p, &f);
        } else if f.is_dev == 14 { rev = EPOLLIN | EPOLLOUT; }
        else if f.is_dev == 15 { rev = binder_fd_ready(p); }
        else if f.is_dev == 1 { rev = EPOLLIN | EPOLLOUT; }
        else if f.is_dev == 2 || f.is_dev == 3 { rev = EPOLLIN; }
        else if f.is_dev == 0 { rev = 0; } // regular VFS file: epoll never watches it
        else { rev = EPOLLIN | EPOLLOUT; }
    } else if fd <= 2 { rev = EPOLLOUT; if fd == 0 { rev |= EPOLLIN; } }
    rev & (want | EPOLLERR | EPOLLHUP)
}

// ---- pipes (Phase 4) ----
// Pipe rings live in the server; readers/writers block via saved Reply caps and
// are re-tried whenever bytes arrive or an end closes.
struct Pipe {
    buf: Vec<u8>,
    readers: u32,
    writers: u32,
}
static mut PIPES: Option<Vec<Pipe>> = None;
fn pipes() -> &'static mut Vec<Pipe> {
    unsafe { if PIPES.is_none() { PIPES = Some(Vec::new()); } PIPES.as_mut().unwrap() }
}
const PIPE_CAP: usize = 65536;

fn pipe_make(p: &mut Proc) -> (i32, i32) {
    let id = pipes().len();
    pipes().push(Pipe { buf: Vec::new(), readers: 1, writers: 1 });
    let mut rfd = 3i32; while p.fds.contains_key(&rfd) { rfd += 1; }
    let mut wfd = rfd + 1; while p.fds.contains_key(&wfd) { wfd += 1; }
    p.fds.insert(rfd, Fd { file: id, pos: 0, is_dir: false, is_dev: 4, flags: 0 });
    p.fds.insert(wfd, Fd { file: id, pos: 0, is_dir: false, is_dev: 5, flags: 0 });
    (rfd, wfd)
}
fn fd_pipe_end(f: &Fd) -> Option<(usize, bool)> {
    if f.is_dev == 4 { Some((f.file, true)) } else if f.is_dev == 5 { Some((f.file, false)) } else { None }
}
/// Pipe read: returns >0, 0 (EOF: no writers left, buffer empty), or i64::MIN
/// meaning "would block" (caller parks the task).
fn pipe_read(id: usize, ptr: u64, len: usize, p: &mut Proc) -> i64 {
    let ps = pipes();
    if id >= ps.len() { return -9; }
    let n = {
        let pi = &mut ps[id];
        if pi.buf.is_empty() {
            if pi.writers == 0 { return 0; }
            return i64::MIN;
        }
        let n = core::cmp::min(len, pi.buf.len());
        let out = pi.buf[..n].to_vec();
        pi.buf.drain(..n);
        out
    };
    gwrite(p, ptr, &n) as i64
}
/// Pipe write: returns bytes written (>0), or i64::MIN meaning "would block"
/// (pipe full, or no readers left -> -EPIPE handled by caller before calling).
fn pipe_write(id: usize, ptr: u64, len: usize, p: &mut Proc) -> i64 {
    let ps = pipes();
    if id >= ps.len() { return -9; }
    if ps[id].readers == 0 { return -32; } // EPIPE
    let room = PIPE_CAP.saturating_sub(ps[id].buf.len());
    if room == 0 { return i64::MIN; }
    let n = core::cmp::min(len, room);
    let mut tmp = alloc::vec![0u8; n];
    let got = gread(p, ptr, &mut tmp);
    if got == 0 { return 0; }
    ps[id].buf.extend_from_slice(&tmp[..got]);
    got as i64
}
// ---- AF_UNIX stream sockets (X11 display socket, Wayland socket, ...) ----
// A small in-server socket table: listening sockets bound to a path in the
// VFS namespace (sockets live in the synthesised /tmp/.X11-unix etc. via the
// `paths` map, independent of VFS nodes), connected socket pairs with
// bidirectional byte rings, and pending connection queues. No kernel changes.
const SOCK_CAP: usize = 65536;
struct UnixSock {
    kind: u8, // 0 = listener, 1 = connected endpoint
    refs: u32, // open fd references (dup/fork); object destroyed at 0
    listening: bool, // listener has completed listen()
    path: Vec<u8>,              // bound path (listener) / for getsockname
    peer: usize,                // connected peer sock id (u64::MAX = none)
    rx: Vec<u8>,                // bytes received (readable by this endpoint)
    tx: Vec<u8>,                // bytes sent to the peer (peer's rx)
    closed_peer: bool,          // peer closed -> read returns EOF when rx empty
    backlog: Vec<usize>,        // listener: pending accepted sock ids
    listener: usize,            // endpoint: listener sock id (u64::MAX none)
    bound_path: Vec<u8>,        // endpoint: getsockname path
    pending: Vec<usize>,        // listener: pending peer sock ids
    rx_fds: Vec<Fd>,            // SCM_RIGHTS fds pending delivery to this endpoint
    synth: u8,                  // 0 = real socket; 1/2/3 = synthetic logd/logdr/logdw
}
static mut UNIX_SOCKS: Option<Vec<Option<UnixSock>>> = None;
fn unix_socks() -> &'static mut Vec<Option<UnixSock>> {
    unsafe { if UNIX_SOCKS.is_none() { UNIX_SOCKS = Some(Vec::new()); } UNIX_SOCKS.as_mut().unwrap() }
}
fn unix_new(kind: u8) -> usize {
    let us = unix_socks();
    us.push(Some(UnixSock { kind, refs: 1, listening: false, path: Vec::new(), peer: usize::MAX, rx: Vec::new(), tx: Vec::new(), closed_peer: false, backlog: Vec::new(), listener: usize::MAX, bound_path: Vec::new(), pending: Vec::new(), rx_fds: Vec::new(), synth: 0 }));
    us.len() - 1
}
/// Extract the socket address key from a sockaddr_un: pathname sockets are
/// NUL-terminated; abstract sockets (sun_path[0] == 0) keep the leading NUL and
/// the remaining bytes. Both sides use the identical key.
fn sockaddr_path(sb: &[u8]) -> Vec<u8> {
    if sb.len() <= 2 { return Vec::new(); }
    let mut p = &sb[2..];
    if p.first() != Some(&0) {
        if let Some(z) = p.iter().position(|&c| c == 0) { p = &p[..z]; }
    }
    let mut end = p.len();
    while end > 0 && p[end - 1] == 0 { end -= 1; }
    p[..end].to_vec()
}
fn unix_find_listener(path: &[u8]) -> Option<usize> {
    for (i, s) in unix_socks().iter().enumerate() {
        if let Some(u) = s { if u.kind == 0 && u.listening && u.path == path { return Some(i); } }
    }
    None
}
/// Add a connected fd to `p` with lowest free fd >= 3.
fn add_sock_fd(p: &mut Proc, sid: usize, flags: u32) -> i32 {
    let mut fd = 3i32; while p.fds.contains_key(&fd) { fd += 1; }
    p.fds.insert(fd, Fd { file: sid, pos: 0, is_dir: false, is_dev: 7, flags });
    fd
}
fn unix_sock_fd(p: &Proc, fd: i32) -> Option<(usize, Fd)> {
    let f = p.fds.get(&fd).copied()?;
    if f.is_dev == 7 { Some((f.file, f)) } else { None }
}
fn sock_close(sid: usize) {
    mark_io_dirty();
    let us = unix_socks();
    if sid >= us.len() { return; }
    if let Some(Some(u)) = us.get_mut(sid) {
        if u.refs > 1 { u.refs -= 1; return; }
    }
    let u = match us[sid].take() { Some(x) => x, None => return };
    if u.kind == 1 {
        // wake the peer (EOF on read, EPIPE on write)
        if u.peer != usize::MAX {
            if let Some(Some(peer)) = us.get_mut(u.peer) { peer.closed_peer = true; }
        }
    } else {
        // listener closed: close pending unaccepted connections
        for pid in u.pending.iter() {
            if let Some(Some(ps)) = us.get_mut(*pid) { ps.closed_peer = true; ps.listener = usize::MAX; }
        }
    }
}
fn sock_ready(u: &UnixSock, is_listen_or_conn: bool, want: u32) -> u32 {
    let mut rev = 0u32;
    if u.kind == 0 {
        if !u.pending.is_empty() { rev |= 1; } // EPOLLIN
    } else {
        if !u.rx.is_empty() { rev |= 1; }
        if u.closed_peer { rev |= 1 | 0x10; }
        if u.tx.len() < SOCK_CAP { rev |= 4; }
    }
    let _ = is_listen_or_conn;
    rev & (want | 8 | 0x10)
}

/// Release a pipe end held by an fd (refcount) on close / process exit.
fn close_fd(p: &mut Proc, fd: i32) -> bool {
    let f = match p.fds.remove(&fd) { Some(f) => f, None => return false };
    close_fd_entry(&f);
    true
}
fn close_fd_entry(f: &Fd) {
    if f.is_dev == 15 {
        binder_close(f.file);
        return;
    }
    if f.is_dev == 7 || fd_pipe_end(f).is_some() { mark_io_dirty(); }    if f.is_dev == 14 {
        if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) {
            if sf.refs > 1 { sf.refs -= 1; }
        }
        return;
    }
    if f.is_dev == 7 {
        // A dup'd socket fd shares the socket object: only close the object
        // when no other fd in any process refers to it. (Checked by caller.)
        sock_close(f.file);
        return;
    }
    if let Some((id, is_read)) = fd_pipe_end(f) {
        let ps = pipes();
        if id < ps.len() {
            if is_read { if ps[id].readers > 0 { ps[id].readers -= 1; } }
            else { if ps[id].writers > 0 { ps[id].writers -= 1; } }
        }
    }
}
fn inc_pipe_end(f: &Fd) {
    if f.is_dev == 15 {
        binder_add_ref(f.file);
        return;
    }
    if f.is_dev == 14 {
        if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) { sf.refs += 1; }
        return;
    }
    if f.is_dev == 7 {
        if let Some(Some(u)) = unix_socks().get_mut(f.file) { u.refs += 1; }
        return;
    }
    if let Some((id, is_read)) = fd_pipe_end(f) {
        let ps = pipes();
        if id < ps.len() {
            if is_read { ps[id].readers += 1; } else { ps[id].writers += 1; }
        }
    }
}
fn close_all_fds(p: &mut Proc) {
    let fds: Vec<Fd> = p.fds.values().copied().collect();
    for f in fds { close_fd_entry(&f); }
    p.fds.clear();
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
        if let Some((id, is_read)) = fd_pipe_end(&fdinfo) {
            if !is_read { return -9; }
            let r = pipe_read(id, ptr, len, p);
            if r == i64::MIN && fdinfo.flags & 0x800 != 0 { return -11; }
            if r > 0 { mark_io_dirty(); }
            return r;
        }
        if fdinfo.is_dev == 2 {
            let tmp = alloc::vec![0u8; len.min(4096)];
            return gwrite(p, ptr, &tmp) as i64;
        }
        if fdinfo.is_dev == 3 {
            let mut tmp = alloc::vec![0u8; len.min(4096)];
            let mut x = mono_ms() ^ 0x9e3779b97f4a7c15;
            for b in tmp.iter_mut() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; *b = x as u8; }
            return gwrite(p, ptr, &tmp) as i64;
        }
        if fdinfo.is_dev == 1 { return 0; }
        if fdinfo.is_dev == 17 { // /sys/fs/selinux/access: allow everything (permissive)
            // libselinux sscanf()s 5-6 hex numbers: allowed decided auditallow
            // auditdeny seqno [flags]. A query is only answered after a write.
            if fdinfo.pos == 0 { return 0; }
            let verdict = b"ffffffff ffffffff 0 0 1 0\n";
            let n = core::cmp::min(len, verdict.len());
            return gwrite(p, ptr, &verdict[..n]) as i64;
        }
        if fdinfo.is_dev == 11 { // eventfd read: 8 bytes, consume (or decrement if semaphore)
            if fdinfo.file >= eventfds().len() { return -9; }
            let ef = match eventfds()[fdinfo.file].as_mut() { Some(e) => e, None => return -9 };
            if ef.count == 0 {
                if fdinfo.flags & 0x800 != 0 { return -11; }
                return i64::MIN; // park until written
            }
            let v: u64 = if ef.semaphore { ef.count = ef.count.saturating_sub(1); 1 } else { let c = ef.count; ef.count = 0; c };
            return gwrite(p, ptr, &v.to_le_bytes()) as i64;
        }
        if fdinfo.is_dev == 12 { // timerfd read: 8 bytes of expirations
            if fdinfo.file >= timerfds().len() { return -9; }
            let tf = match timerfds()[fdinfo.file].as_mut() { Some(t) => t, None => return -9 };
            if !tf.armed || mono_ns() < tf.next_ns {
                if fdinfo.flags & 0x800 != 0 { return -11; }
                return i64::MIN;
            }
            let now = mono_ns();
            let mut exp: u64 = 1;
            if tf.interval_ns > 0 {
                exp = 1 + (now - tf.next_ns) / tf.interval_ns;
                tf.next_ns += exp * tf.interval_ns;
            } else {
                tf.armed = false;
            }
            return gwrite(p, ptr, &exp.to_le_bytes()) as i64;
        }
        if fdinfo.is_dev == 13 { // signalfd read: struct signalfd_siginfo (128 bytes)
            if fdinfo.file >= signalfds().len() { return -9; }
            let mask = match signalfds()[fdinfo.file].as_ref() { Some(s) => s.mask, None => return -9 };
            let pos = p.sig_pending.iter().position(|&s| (mask >> (s & 63)) & 1 != 0);
            let sig = match pos {
                Some(i) => p.sig_pending.remove(i),
                None => {
                    if fdinfo.flags & 0x800 != 0 { return -11; }
                    return i64::MIN;
                }
            };
            let mut b = [0u8; 128];
            b[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
            return gwrite(p, ptr, &b) as i64;
        }
        if fdinfo.is_dev == 14 { // shm read at fd offset
            let id = fdinfo.file;
            let (size, pages) = match shm_files().get(id).and_then(|x| x.as_ref()) {
                Some(f) => (f.size, f.pages.clone()), None => return -9,
            };
            let pos = fdinfo.pos;
            if pos >= size { return 0; }
            let want = core::cmp::min(len.min(65536), size - pos);
            let mut tmp = alloc::vec![0u8; want];
            let mut done = 0usize;
            while done < want {
                let off = pos + done;
                let pg = (off / 4096) as u64;
                let poff = off % 4096;
                let n = core::cmp::min(want - done, 4096 - poff);
                if let Some(&slot) = pages.get(&pg) {
                    frame_read(slot, poff, &mut tmp[done..done + n]);
                }
                done += n;
            }
            let w = gwrite(p, ptr, &tmp) as usize;
            if let Some(f) = p.fds.get_mut(&fd) { f.pos += w; }
            return w as i64;
        }
        if fdinfo.is_dev == 7 {
            // AF_UNIX connected endpoint: read buffered rx bytes (blocking if
            // empty and peer alive -> i64::MIN parks the caller).
            let us = unix_socks();
            let sid = fdinfo.file;
            let synth = match us.get(sid) { Some(Some(u)) => u.synth, _ => 0 };
            let (has_data, peer_closed, rx_len) = match us.get(sid) {
                Some(Some(u)) => (!u.rx.is_empty(), u.closed_peer, u.rx.len()),
                _ => (false, true, 0),
            };
            if !has_data {
                if peer_closed || synth == SYNTH_LOGR { return 0; }
                if synth == SYNTH_LOGD || synth == SYNTH_LOGDW || synth == SYNTH_KMSGD { return 0; }
                if fdinfo.flags & 0x800 != 0 { return -11; }
                return i64::MIN;
            }
            let n = core::cmp::min(len, rx_len);
            let mut tmp = alloc::vec![0u8; n];
            if let Some(Some(u)) = us.get_mut(sid) { tmp.copy_from_slice(&u.rx[..n]); u.rx.drain(..n); }
            mark_io_dirty();
            return gwrite(p, ptr, &tmp) as i64;
        }
        if fdinfo.is_dev == 9 || fdinfo.is_dev == 10 {
            let dev = if fdinfo.is_dev == 9 { 0u8 } else { 1u8 };
            let max_recs = len / INPUT_REC;
            let data = input_read_recs(dev, max_recs);
            if data.is_empty() {
                if fdinfo.flags & 0x800 != 0 { return -11; }
                return i64::MIN; // park until the launcher injects events
            }
            return gwrite(p, ptr, &data) as i64;
        }
        if fdinfo.is_dev == 6 {
            // /dev/fb0 readback: copy from the SharedPages via the server's map.
            let f = match fb_dev() { Some(f) => f, None => return -9 };
            let total = f.w as usize * f.h as usize * 4;
            let pos = fdinfo.pos;
            if pos >= total { return 0; }
            let want = core::cmp::min(len.min(65536), total - pos);
            let mut done = 0usize;
            while done < want {
                let off = pos + done;
                let page = off / 0x1000; let poff = off % 0x1000;
                if page >= f.pages.len() { break; }
                let n = core::cmp::min(want - done, 0x1000 - poff);
                if let Some(va) = fb_page_va(page) {
                    let src = unsafe { core::slice::from_raw_parts((va + poff) as *const u8, n) };
                    let g = gwrite(p, ptr + done as u64, src);
                    done += g;
                    if g < n { break; }
                } else { break; }
            }
            if let Some(fd2) = p.fds.get_mut(&fd) { fd2.pos += done; }
            return done as i64;
        }
        if fdinfo.is_dir { return -21; } // EISDIR
        let v = vfs();
        if fdinfo.file >= v.nodes.len() { return -9; }
        let size = v.size_of(fdinfo.file);
        if fdinfo.pos as u64 >= size { return 0; }
        let n = core::cmp::min(len as u64, size - fdinfo.pos as u64) as usize;
        // Copy in chunks through the VFS node's bytes (lazy lower files read
        // straight from the fs session; no whole-file clone).
        let mut done = 0usize;
        while done < n {
            let want = core::cmp::min(n - done, 65536);
            let start = fdinfo.pos + done;
            let chunk = match vfs().read_at(fdinfo.file, start, want) { Ok(c) => c, Err(_) => break };
            if chunk.is_empty() { break; }
            let got = gwrite(p, ptr + done as u64, &chunk);
            done += got;
            if got < chunk.len() { break; }
        }
        if let Some(f) = p.fds.get_mut(&fd) { f.pos += done; }
        return done as i64;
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
        if let Some((id, is_read)) = fd_pipe_end(&fdinfo) {
            if is_read { return -9; }
            let r = pipe_write(id, ptr, len, p);
            if r == i64::MIN && fdinfo.flags & 0x800 != 0 { return -11; }
            if r > 0 { mark_io_dirty(); }
            return r;
        }
        if fdinfo.is_dev == 9 || fdinfo.is_dev == 10 { return -22; } // evdev is read-only here
        if fdinfo.is_dev == 17 { // /sys/fs/selinux/access: permissive query
            let n = core::cmp::min(len, 512);
            let mut tmp = alloc::vec![0u8; n];
            let got = gread(p, ptr, &mut tmp);
            if got > 0 {
                // remember the query in the proc's fd pos (unused otherwise)
                if let Some(f) = p.fds.get_mut(&fd) { f.pos = 1; }
            }
            return got as i64;
        }
        if fdinfo.is_dev == 16 { // /dev/kmsg: echo kernel log lines to the server console
            let n = core::cmp::min(len, 1024);
            let mut tmp = alloc::vec![0u8; n];
            let got = gread(p, ptr, &mut tmp);
            if got > 0 { console(b"[kmsg] "); console(&tmp[..got]); }
            return got as i64;
        }
        if fdinfo.is_dev == 1 { return len as i64; } // /dev/null: no copy at all
        if fdinfo.is_dev == 11 { // eventfd write: add the 8-byte value
            if len < 8 || fdinfo.file >= eventfds().len() { return -22; }
            let mut b = [0u8; 8];
            if gread(p, ptr, &mut b) < 8 { return -14; }
            let v = u64::from_le_bytes(b);
            if v == u64::MAX { return -22; }
            if let Some(ef) = eventfds()[fdinfo.file].as_mut() { ef.count = ef.count.saturating_add(v); }
            mark_io_dirty();
            return 8;
        }
        if fdinfo.is_dev == 12 || fdinfo.is_dev == 13 { return -22; } // timerfd/signalfd are read-only
        if fdinfo.is_dev == 14 { // shm write at fd offset
            let id = fdinfo.file;
            let size = match shm_files().get(id).and_then(|x| x.as_ref()) { Some(f) => f.size, None => return -9 };
            let pos = fdinfo.pos;
            if pos >= size { return 0; }
            let want = core::cmp::min(len.min(65536), size - pos);
            let mut tmp = alloc::vec![0u8; want];
            let got = gread(p, ptr, &mut tmp);
            let mut done = 0usize;
            while done < got {
                let off = pos + done;
                let pg = (off / 4096) as u64;
                let poff = off % 4096;
                let n = core::cmp::min(got - done, 4096 - poff);
                if let Some(slot) = shm_page_slot(id, pg) {
                    frame_write(slot, poff, &tmp[done..done + n]);
                }
                done += n;
            }
            if let Some(f) = p.fds.get_mut(&fd) { f.pos += done; }
            return done as i64;
        }
        if fdinfo.is_dev == 7 {
            let sid = fdinfo.file;
            let us = unix_socks();
            let synth = match us.get(sid) { Some(Some(u)) => u.synth, _ => 0 };
            if synth != 0 {
                let n = core::cmp::min(len, 4096);
                let mut tmp = alloc::vec![0u8; n];
                let got = gread(p, ptr, &mut tmp);
                if got == 0 { return 0; }
                if synth == SYNTH_LOGD {
                    // logd control protocol: parse the request and queue a reply
                    // on this endpoint's rx buffer (our own side).
                    let req = &tmp[..got];
                    let reply = logd_control_reply(req);
                    if let Some(Some(u)) = us.get_mut(sid) { u.rx.clear(); u.rx.extend_from_slice(&reply); }
                } else if synth == SYNTH_LOGDW {
                    // Echo log entries to the server console so guest LOG(INFO)
                    // messages are visible during bring-up.
                } else if synth == SYNTH_KMSGD {
                    // liblog writes kernel log entries to /dev/socket/kmsgd as a
                    // uint32 length followed by the bytes.
                    let n = if got >= 4 {
                        let l = u32::from_le_bytes([tmp[0], tmp[1], tmp[2], tmp[3]]) as usize;
                        core::cmp::min(l, got - 4)
                    } else { got };
                    let off = if got >= 4 { 4 } else { 0 };
                    console(b"[kmsg] "); console(&tmp[off..off + n]); console(b"\n");
                } else {
                    // logdr: accept and discard.
                }
                return got as i64;
            }
            let (peer, alive) = match us.get(sid) { Some(Some(u)) => (u.peer, true), _ => (usize::MAX, false) };
            if !alive || peer == usize::MAX { return -32; } // EPIPE
            let peer_ok = matches!(us.get(peer), Some(Some(_)));
            if !peer_ok { return -32; }
            let room = match us.get(peer) { Some(Some(pu)) => SOCK_CAP.saturating_sub(pu.rx.len()), _ => 0 };
            if room == 0 { if fdinfo.flags & 0x800 != 0 { return -11; } return i64::MIN; }
            let n = core::cmp::min(len, room);
            let mut tmp = alloc::vec![0u8; n];
            let got = gread(p, ptr, &mut tmp);
            if got == 0 { return 0; }
            if let Some(Some(pu)) = us.get_mut(peer) { pu.rx.extend_from_slice(&tmp[..got]); }
            mark_io_dirty();
            return got as i64;
        }
        if fdinfo.is_dev == 6 {
            // /dev/fb0 write at the fd's offset: copy guest bytes into the
            // SharedPages (the zone framebuffer) through the server's mapping.
            let f = match fb_dev() { Some(f) => f, None => return -9 };
            let total = f.w as usize * f.h as usize * 4;
            let pos = fdinfo.pos;
            if pos >= total { return 0; }
            let want = core::cmp::min(len.min(65536), total - pos);
            let mut tmp = alloc::vec![0u8; want];
            let got = gread(p, ptr, &mut tmp);
            let mut done = 0usize;
            while done < got {
                let off = pos + done;
                let page = off / 0x1000; let poff = off % 0x1000;
                if page >= f.pages.len() { break; }
                let n = core::cmp::min(got - done, 0x1000 - poff);
                if let Some(va) = fb_page_va(page) {
                    let dst = unsafe { core::slice::from_raw_parts_mut((va + poff) as *mut u8, n) };
                    dst.copy_from_slice(&tmp[done..done + n]);
                    done += n;
                } else { break; }
            }
            if let Some(fd2) = p.fds.get_mut(&fd) { fd2.pos += done; }
            return done as i64;
        }
        if len > 65536 { return 0; }
        let mut tmp = alloc::vec![0u8; len];
        let got = gread(p, ptr, &mut tmp);
        if got == 0 { return 0; }
        let v = vfs();
        let i = match v.upper_materialised(fdinfo.file) { Ok(i) => i, Err(_) => return -5 };
        let d = &mut v.nodes[i].data;
        let end = fdinfo.pos + got;
        if end > d.len() { d.resize(end, 0); }
        d[fdinfo.pos..end].copy_from_slice(&tmp[..got]);
        if let Some(f) = p.fds.get_mut(&fd) { f.pos = end; }
        return got as i64;
    }
    -9
}

/// Resolve a path argument relative to `dirfd` (AT_FDCWD = -100) and the
/// process cwd. Returns the absolute normalized path (symlinks resolved later).
fn resolve_at(p: &Proc, dirfd: i64, raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() { return None; }
    // Preserve a trailing slash: POSIX requires the final component to be a
    // directory (ENOTDIR otherwise), which Xorg's module loader relies on.
    let slash = raw.len() > 1 && raw[raw.len() - 1] == b'/';
    let mut out = if raw[0] == b'/' { norm_path(b"/", raw) }
    else if dirfd == -100 { norm_path(&p.cwd, raw) }
    else {
        let f = p.fds.get(&(dirfd as i32))?;
        let v = vfs();
        if f.file >= v.nodes.len() || v.kind_of(f.file) != KIND_DIR { return None; }
        let base = v.nodes[f.file].path.clone();
        norm_path(&base, raw)
    };
    if slash && out != b"/" { out.push(b'/'); }
    Some(out)
}

/// x86_64 register number -> TrapFrame word index.
fn x86reg_word(r: usize) -> usize {
    match r { 0=>R_RAX,1=>R_RCX,2=>R_RDX,3=>R_RBX,4=>R_RSP,5=>R_RBP,6=>R_RSI,7=>R_RDI,
              8=>R_R8,9=>R_R9,10=>R_R10,11=>R_R11,12=>R_R12,13=>R_R13,14=>R_R14,15=>R_R15,_=>R_RAX }
}

fn gs_set_flags(w: &mut [u64; 52], res: u64, size: usize, cf: bool, of: bool) {
    let bits = size * 8;
    let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let r = res & mask;
    let sign = (r >> (bits - 1)) & 1;
    let mut f = w[R_RFLAGS] & !(0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x800);
    if cf { f |= 0x1; }
    if r == 0 { f |= 0x40; }
    if sign != 0 { f |= 0x80; }
    if (r as u8).count_ones() % 2 == 0 { f |= 0x4; }
    if of { f |= 0x800; }
    w[R_RFLAGS] = f;
}

fn gs_read_sz(p: &mut Proc, va: u64, sz: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    if gread(p, va, &mut b[..sz]) < sz { return None; }
    Some(match sz { 1 => b[0] as u64, 2 => u16::from_le_bytes([b[0], b[1]]) as u64,
                    4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
                    _ => u64::from_le_bytes(b) })
}
fn gs_write_sz(p: &mut Proc, va: u64, sz: usize, v: u64) -> bool {
    let b = v.to_le_bytes();
    gwrite(p, va, &b[..sz]) == sz
}

/// Emulate one GS-segment-overridden instruction whose memory access faulted
/// on the kernel per-CPU page.  easyos pins the hardware GS base to its per-CPU
/// area (no swapgs, and TCB tls_base only drives FS_BASE), so ART's
/// `arch_prctl(ARCH_SET_GS, this)` and `%gs:`-relative thread-self accesses
/// must be serviced here.  On success the trap frame is advanced/edited.
fn gs_emulate(p: &mut Proc, w: &mut [u64; 52]) -> bool {
    let rip = w[R_RIP];
    let mut code = [0u8; 16];
    if gread(p, rip, &mut code) < 8 { return false; }
    let mut i = 0usize;
    let mut gs = false; let mut addr32 = false; let mut opsz16 = false;
    let mut rex = 0u8;
    while i < code.len() {
        match code[i] {
            0x65 => { gs = true; i += 1; }
            0x67 => { addr32 = true; i += 1; }
            0x66 => { opsz16 = true; i += 1; }
            0xf0 | 0xf2 | 0xf3 => { i += 1; }
            0x40..=0x4f => { rex = code[i]; i += 1; }
            _ => break,
        }
    }
    if !gs || p.gs_base == 0 || i >= code.len() { return false; }
    let rex_w = rex & 8 != 0;
    let rex_r = ((rex & 4) >> 2) as usize;
    let rex_x = ((rex & 2) >> 1) as usize;
    let rex_b = (rex & 1) as usize;
    let op = code[i]; i += 1;
    // Opcode categories: (kind, operand size encoded in opcode)
    // kind: 0=load, 1=store, 2=cmp/test imm, 3=cmp/test reg, 4=mov imm, 5=call, 6=push
    let mut kind: u8;
    let mut sz: usize = if rex_w { 8 } else if opsz16 { 2 } else { 4 };
    let mut imm_sz: usize = 0;
    let mut is_test = false;
    match op {
        0x8b => { kind = 0; }
        0x8a => { kind = 0; sz = 1; }
        0x89 => { kind = 1; }
        0x88 => { kind = 1; sz = 1; }
        0x0f => {
            if i >= code.len() { return false; } let o2 = code[i]; i += 1;
            match o2 {
                0xb7 => { kind = 0; sz = 2; }
                0xb6 => { kind = 0; sz = 1; }
                _ => return false,
            }
        }
        0x83 => { kind = 2; imm_sz = 1; if !rex_w && !opsz16 { sz = 4; } }
        0x81 => { kind = 2; imm_sz = 4; }
        0xf7 => { kind = 2; imm_sz = 4; is_test = true; }
        0x85 => { kind = 3; is_test = true; }
        0x39 | 0x3b => { kind = 3; }
        0xc7 => { kind = 4; imm_sz = 4; }
        0xc6 => { kind = 4; imm_sz = 1; sz = 1; }
        0xff => { kind = 5; }
        _ => { return false; }
    }
    if i >= code.len() { return false; }
    let modrm = code[i]; i += 1;
    let md = modrm >> 6;
    let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
    let rm = ((modrm & 7) as usize) | (rex_b << 3);
    // Effective address (segment base added later)
    let mut ea: u64;
    if md == 3 {
        return false; // register-only form: cannot have faulted on a GS memory access
    } else if rm & 7 == 4 {
        if i >= code.len() { return false; }
        let sib = code[i]; i += 1;
        let scale = (sib >> 6) & 3;
        let index = (((sib >> 3) & 7) as usize) | (rex_x << 3);
        let base = ((sib & 7) as usize) | (rex_b << 3);
        if md == 0 && base & 7 == 5 {
            if i + 4 > code.len() { return false; }
            ea = i32::from_le_bytes([code[i], code[i+1], code[i+2], code[i+3]]) as i64 as u64;
            i += 4;
        } else {
            let mut b = w[x86reg_word(base)];
            if addr32 { b &= 0xffff_ffff; }
            let mut idxv = if index & 7 == 4 { 0 } else { w[x86reg_word(index)] };
            if addr32 { idxv &= 0xffff_ffff; }
            ea = b.wrapping_add(idxv << scale);
            if md == 1 { if i >= code.len() { return false; } ea = ea.wrapping_add(code[i] as i8 as i64 as u64); i += 1; }
            else if md == 2 { if i + 4 > code.len() { return false; } ea = ea.wrapping_add(i32::from_le_bytes([code[i], code[i+1], code[i+2], code[i+3]]) as i64 as u64); i += 4; }
        }
        if addr32 { ea &= 0xffff_ffff; }
    } else if md == 0 && rm & 7 == 5 {
        if i + 4 > code.len() { return false; }
        let disp = i32::from_le_bytes([code[i], code[i+1], code[i+2], code[i+3]]) as i64 as u64;
        i += 4;
        ea = rip.wrapping_add(i as u64).wrapping_add(disp);
    } else {
        let mut b = w[x86reg_word(rm)];
        if addr32 { b &= 0xffff_ffff; }
        ea = b;
        if md == 1 { if i >= code.len() { return false; } ea = ea.wrapping_add(code[i] as i8 as i64 as u64); i += 1; }
        else if md == 2 { if i + 4 > code.len() { return false; } ea = ea.wrapping_add(i32::from_le_bytes([code[i], code[i+1], code[i+2], code[i+3]]) as i64 as u64); i += 4; }
        if addr32 { ea &= 0xffff_ffff; }
    }
    let va = p.gs_base.wrapping_add(ea);
    match kind {
        0 => { // load memory -> reg
            let v = match gs_read_sz(p, va, sz) { Some(v) => v, None => return false };
            let rw = x86reg_word(reg);
            if sz == 4 { w[rw] = (w[rw] & 0xffff_ffff_0000_0000) | (v & 0xffff_ffff); }
            else if sz == 2 { w[rw] = (w[rw] & !0xffff) | (v & 0xffff); }
            else if sz == 1 { w[rw] = (w[rw] & !0xff) | (v & 0xff); }
            else { w[rw] = v; }
        }
        1 => { // store reg -> memory (low sz bytes)
            let v = w[x86reg_word(reg)];
            if !gs_write_sz(p, va, sz, v) { return false; }
        }
        2 => { // cmp/test memory with imm (or reg)
            let imm: u64 = if imm_sz == 0 {
                w[x86reg_word(reg)]
            } else {
                if i + imm_sz > code.len() { return false; }
                let v: i64 = match imm_sz {
                    1 => code[i] as i8 as i64,
                    4 => i32::from_le_bytes([code[i], code[i+1], code[i+2], code[i+3]]) as i64,
                    _ => 0 };
                i += imm_sz;
                v as u64
            };
            let lhs = match gs_read_sz(p, va, sz) { Some(v) => v, None => return false };
            let lhs_m = if sz == 8 { lhs } else { lhs & ((1u64 << (sz * 8)) - 1) };
            let rhs_m = if sz == 8 { imm } else { imm & ((1u64 << (sz * 8)) - 1) };
            if is_test {
                gs_set_flags(w, lhs_m & rhs_m, sz, false, false);
            } else {
                let r = lhs_m.wrapping_sub(rhs_m);
                let cf = lhs_m < rhs_m;
                let signbit = 1u64 << (sz * 8 - 1);
                let of = (((lhs_m ^ rhs_m) & (lhs_m ^ r)) & signbit) != 0;
                gs_set_flags(w, r, sz, cf, of);
            }
        }
        3 => { // cmp/test memory with reg (opcode 0x39/0x3b/0x85)
            let rhs = w[x86reg_word(reg)];
            let lhs = match gs_read_sz(p, va, sz) { Some(v) => v, None => return false };
            let mask = if sz == 8 { u64::MAX } else { (1u64 << (sz * 8)) - 1 };
            let (lhs_m, rhs_m) = (lhs & mask, rhs & mask);
            if is_test {
                gs_set_flags(w, lhs_m & rhs_m, sz, false, false);
            } else {
                let r = lhs_m.wrapping_sub(rhs_m);
                let cf = lhs_m < rhs_m;
                let signbit = 1u64 << (sz * 8 - 1);
                let of = (((lhs_m ^ rhs_m) & (lhs_m ^ r)) & signbit) != 0;
                gs_set_flags(w, r, sz, cf, of);
            }
        }
        4 => { // mov imm -> memory
            if i + imm_sz > code.len() { return false; }
            let v: i64 = match imm_sz {
                1 => code[i] as i8 as i64,
                4 => i32::from_le_bytes([code[i], code[i+1], code[i+2], code[i+3]]) as i64,
                _ => 0 };
            i += imm_sz;
            if !gs_write_sz(p, va, sz, v as u64) { return false; }
        }
        5 => { // 0xff /2 call, /6 push, /0 inc etc
            let sub = (modrm >> 3) & 7;
            if sub == 2 { // call *mem
                let target = match gs_read_sz(p, va, 8) { Some(v) => v, None => return false };
                w[R_RSP] = w[R_RSP].wrapping_sub(8);
                let ret = rip + i as u64;
                if gwrite(p, w[R_RSP], &ret.to_le_bytes()) < 8 { return false; }
                w[R_RIP] = target;
                return true;
            } else if sub == 6 { // push mem
                let v = match gs_read_sz(p, va, if rex_w { 8 } else { 8 }) { Some(v) => v, None => return false };
                w[R_RSP] = w[R_RSP].wrapping_sub(8);
                if gwrite(p, w[R_RSP], &v.to_le_bytes()) < 8 { return false; }
            } else { return false; }
        }
        _ => return false,
    }
    w[R_RIP] = rip + i as u64;
    true
}

fn do_syscall(procs: &mut Vec<Proc>, pi: usize, nr: u64, a: [u64; 6], w: &mut [u64; 52]) -> Option<i64> {
    let p = &mut procs[pi];
    set_proc_ctx(p.pid, p.parent_pid, p.tid as u64, &p.cwd, &p.argv0);
    set_proc_cmdline(&p.cmdline);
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
        2 | 257 | 437 => { // open / openat / openat2
            let (dirfd, ptr, flags) = if nr == 2 { (0xffff_ffffi64, a[0], a[1] as i32) }
                else if nr == 257 { (a[0] as i32 as i64, a[1], a[2] as i32) }
                else { (a[0] as i32 as i64, a[1], a[2] as i32) };
            let raw = gread_cstr(p, ptr, 256);
            let path = resolve_at(p, dirfd, &raw);
            let path = match path { Some(x) => x, None => { ret = -2; return Some(ret); } };
            // /proc/self/maps: synthesized from the process VMAs (bionic's
            // pthread_getattr_np scans it for the stack range, and ART's
            // unwinder/profiler read it).
            if path == b"/proc/self/maps" || (path.starts_with(b"/proc/") && path.ends_with(b"/maps")) {
                let mut m: Vec<u8> = Vec::new();
                let hx = |v: u64, out: &mut Vec<u8>| {
                    let h = b"0123456789abcdef";
                    let mut started = false;
                    for i in (0..16).rev() {
                        let d = ((v >> (i * 4)) & 0xf) as u8;
                        if d != 0 || started || i == 0 { started = true; out.push(h[d as usize]); }
                    }
                };
                for v in p.vmas.iter() {
                    hx(v.start, &mut m); m.push(b'-'); hx(v.end, &mut m);
                    m.push(b' ');
                    // perms: rwxp from the VMA rights
                    m.push(if v.rights & P_READ != 0 { b'r' } else { b'-' });
                    m.push(if v.rights & P_WRITE != 0 { b'w' } else { b'-' });
                    m.push(if v.rights & P_EXEC != 0 { b'x' } else { b'-' });
                    m.push(b'p');
                    m.extend_from_slice(b" 00000000 00:00 0 ");
                    match v.backing {
                        Backing::Rootfs { idx: Some(i), .. } => {
                            let vf = vfs();
                            if i < vf.nodes.len() { m.extend_from_slice(&vf.nodes[i].path.clone()); }
                        }
                        Backing::Anon => {
                            // bionic's pthread_getattr_np looks for the stack
                            // mapping: it scans /proc/self/maps for the line
                            // containing sp and requires the [stack] name.
                            if v.end == 0x80_2000_0000u64 { m.extend_from_slice(b"[stack]"); }
                            else { m.extend_from_slice(b"[anon]"); }
                        }
                        Backing::Fb => { m.extend_from_slice(b"[anon]"); }
                        Backing::Shm { .. } => { m.extend_from_slice(b"[shm]"); }
                        Backing::Rootfs { idx: None, .. } => { m.extend_from_slice(b"[guest]"); }
                    }
                    m.push(b'\n');
                }
                let node = vfs().create_upper(&path, KIND_FILE, m, 0o100444);
                let mut fd = 3i32;
                while p.fds.contains_key(&fd) { fd += 1; }
                p.fds.insert(fd, Fd { file: node, pos: 0, is_dir: false, is_dev: 0, flags: (flags as u32) & 0x80800 });
                ret = fd as i64;
                return Some(ret);
            }
            match fs_open(&path, flags) {
                Ok(file) => {
                    let is_dir = vfs().kind_of(file) == KIND_DIR;
                    let mut is_dev = if path == b"/dev/null" { 1 } else if path == b"/dev/zero" { 2 } else if path == b"/dev/urandom" { 3 } else if path == b"/dev/fb0" { 6 } else if path == b"/dev/input/event0" { 9 } else if path == b"/dev/input/event1" { 10 } else { 0 };
                    let mut binder_id = usize::MAX;
                    if path == b"/sys/fs/selinux/access" { is_dev = 17; }
                    if path == b"/dev/kmsg" { is_dev = 16; }
                    if path == b"/dev/binder" {
                        let tgid = if p.is_thread { p.group_id } else { p.pid };
                        binder_id = binder_open(tgid);
                        is_dev = 15;
                    }
                    let mut ashmem_id = usize::MAX;
                    if path == b"/dev/ashmem" || path.starts_with(b"/dev/ashmem") {
                        // libcutils builds /dev/ashmem<boot_id> and falls back to
                        // /dev/ashmem; both open a fresh ashmem region.
                        ashmem_id = match ashmem_create() { Some(i) => i, None => usize::MAX };
                        if ashmem_id != usize::MAX { is_dev = 14; }
                    }
                    let mut shm_id = 0usize;
                    if path.starts_with(b"/dev/shm/") {
                        let rp = norm_path(b"/", &path);
                        shm_id = match shm_find_path(&rp) {
                            Some(id) => {
                                if flags & 0x200 != 0 {
                                    if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.size = 0; }
                                }
                                if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.refs += 1; }
                                id
                            }
                            None => unsafe { SHM_OPEN_LAST },
                        };
                        if shm_id != usize::MAX { is_dev = 14; } else { shm_id = 0; }
                    }
                    // allocate lowest free fd >= 3
                    let mut fd = 3i32;
                    while p.fds.contains_key(&fd) { fd += 1; }
                    let file_field = if ashmem_id != usize::MAX { ashmem_id } else if is_dev == 14 { shm_id } else if is_dev == 15 { binder_id } else { file };
                    p.fds.insert(fd, Fd { file: file_field, pos: 0, is_dir, is_dev, flags: (flags as u32) & 0x80800 });
                    ret = fd as i64;
                }
                Err(e) => ret = e,
            }
        }
        3 => { // close
            let fd = a[0] as i32;
            if fd <= 2 { ret = 0; }
            else if close_fd(p, fd) { ret = 0; } else { ret = -9; }
        }
        8 => { // lseek(fd, off, whence)
            let fd = a[0] as i32; let off = a[1] as i64; let whence = a[2] as i32;
            if let Some(f) = p.fds.get_mut(&fd) {
                let sz = if f.is_dev == 6 { fb_dev().map(|d| d.w as i64 * d.h as i64 * 4).unwrap_or(0) }
                    else if f.is_dev == 14 { shm_files().get(f.file).and_then(|x| x.as_ref()).map(|s| s.size as i64).unwrap_or(0) }
                    else { vfs().size_of(f.file) as i64 };
                let np = match whence { 0 => off, 1 => f.pos as i64 + off, 2 => sz + off, _ => -22 };
                if np < 0 { ret = -22; } else { f.pos = np as usize; ret = np; }
            } else { ret = -9; }
        }
        17 => { // pread64(fd, buf, len, off)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize; let off = a[3] as usize;
            if let Some(f) = p.fds.get(&fd).copied() {
                if f.is_dev == 6 {
                    if let Some(fd2) = p.fds.get_mut(&fd) { fd2.pos = off; }
                    ret = proc_read(p, fd, ptr, len);
                    return Some(ret);
                }
                let v = vfs();
                if f.file >= v.nodes.len() { ret = -9; }
                else if off as u64 >= v.size_of(f.file) { ret = 0; }
                else {
                    let n = core::cmp::min(len as u64, v.size_of(f.file) - off as u64) as usize;
                    let written = match vfs().read_at(f.file, off as usize, n) {
                        Ok(tmp) => gwrite(p, ptr, &tmp) as i64,
                        Err(_) => 0,
                    };
                    ret = written;
                }
            } else { ret = -9; }
        }
        18 => { // pwrite64
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize; let off = a[3] as usize;
            if let Some(f) = p.fds.get(&fd).copied() {
                if f.is_dev == 6 {
                    if let Some(fd2) = p.fds.get_mut(&fd) { fd2.pos = off; }
                    ret = proc_write(p, fd, ptr, len);
                    return Some(ret);
                }
                let mut tmp = alloc::vec![0u8; len];
                let got = gread(p, ptr, &mut tmp);
                let v = vfs();
                let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                let d = &mut v.nodes[i].data;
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
                else if let Some(f) = p.fds.get(&fd).copied() {
                    if let Some((id, _)) = fd_pipe_end(&f) {
                        let avail = pipes().get(id).map(|pi| pi.buf.len()).unwrap_or(0);
                        stat_mode(&mut st, 0o010600, avail as u64, 900 + id as u64); Ok(())
                    } else if f.is_dev == 14 {
                        let ok = shm_fstat(&f, &mut st); if ok { Ok(()) } else { Err(-9) }
                    } else if f.is_dev == 7 || f.is_dev == 8 || (f.is_dev >= 11 && f.is_dev <= 13) {
                        stat_mode(&mut st, 0o140777, 0, 700 + fd as u64); Ok(())
                    } else { fs_fstat(f.file, &mut st) }
                } else { Err(-9) }
            } else if nr == 262 {
                let raw = gread_cstr(p, a[1], 256);
                let flags = a[3] as i32;
                // fstat(fd) is expressed as newfstatat(fd, "", buf, AT_EMPTY_PATH).
                if raw.is_empty() && flags & 0x1000 != 0 {
                    let fd = a[0] as i32;
                    let r = if fd <= 2 { stat_mode(&mut st, 0o010600, 0, 100 + fd as u64); Ok(()) }
                        else if let Some(f) = p.fds.get(&fd).copied() {
                    if let Some((id, _)) = fd_pipe_end(&f) {
                        let avail = pipes().get(id).map(|pi| pi.buf.len()).unwrap_or(0);
                        stat_mode(&mut st, 0o010600, avail as u64, 900 + id as u64); Ok(())
                    } else if f.is_dev == 14 {
                        let ok = shm_fstat(&f, &mut st); if ok { Ok(()) } else { Err(-9) }
                    } else { fs_fstat(f.file, &mut st) }
                } else { Err(-9) };
                    if r.is_ok() { gwrite(p, a[2], &st); }
                    r
                } else {
                    let path = match resolve_at(p, a[0] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
                    let follow = flags & 0x100 == 0; // AT_SYMLINK_NOFOLLOW=0x100
                    let r = if follow { fs_stat(&path, &mut st) } else { fs_lstat(&path, &mut st) };
                    match r { Ok(()) => { gwrite(p, a[2], &st); Ok(()) } Err(e) => Err(e) }
                }
            } else {
                let path = gread_cstr(p, a[0], 256);
                let r = if nr == 6 { fs_lstat(&path, &mut st) } else { fs_stat(&path, &mut st) };
                match r { Ok(()) => { gwrite(p, a[1], &st); Ok(()) } Err(e) => Err(e) }
            };
            ret = match r { Ok(()) => { if nr == 5 { gwrite(p, a[1], &st); } 0 } Err(e) => e };
        }
        332 => { // statx(dirfd, path, flags, mask, statxbuf)
            let raw = gread_cstr(p, a[1], 256);
            let mut st = [0u8; 144];
            let flags = a[2] as i32;
            let stat_res: Result<(), i64> = if raw.is_empty() && flags & 0x1000 != 0 {
                let fd = a[0] as i32;
                if fd <= 2 { stat_mode(&mut st, 0o010600, 0, 100 + fd as u64); Ok(()) }
                else if let Some(f) = p.fds.get(&fd).copied() {
                    if let Some((id, _)) = fd_pipe_end(&f) {
                        let avail = pipes().get(id).map(|pi| pi.buf.len()).unwrap_or(0);
                        stat_mode(&mut st, 0o010600, avail as u64, 900 + id as u64); Ok(())
                    } else if f.is_dev == 14 {
                        let ok = shm_fstat(&f, &mut st); if ok { Ok(()) } else { Err(-9) }
                    } else { fs_fstat(f.file, &mut st) }
                } else { Err(-9) }
            } else {
                let path = match resolve_at(p, a[0] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
                let follow = flags & 0x100 == 0;
                if follow { fs_stat(&path, &mut st) } else { fs_lstat(&path, &mut st) }
            };
            match stat_res {
                Ok(()) => {
                    // statx layout (x86_64, 256 bytes): mask@0, blksize@4, attr@8,
                    // nlink@16, uid@20, gid@24, mode@28, ino@32, size@40, ...
                    let mut b = [0u8; 256];
                    let mode = u32::from_le_bytes([st[24], st[25], st[26], st[27]]);
                    let ino = u64::from_le_bytes([st[8],st[9],st[10],st[11],st[12],st[13],st[14],st[15]]);
                    let sz = u64::from_le_bytes([st[48],st[49],st[50],st[51],st[52],st[53],st[54],st[55]]);
                    b[0..4].copy_from_slice(&0x7ffu32.to_le_bytes()); // STATX_BASIC_STATS
                    b[4..8].copy_from_slice(&4096u32.to_le_bytes());
                    b[16..20].copy_from_slice(&1u32.to_le_bytes()); // nlink
                    b[28..32].copy_from_slice(&mode.to_le_bytes());
                    b[32..40].copy_from_slice(&ino.to_le_bytes());
                    b[40..48].copy_from_slice(&sz.to_le_bytes());
                    // statx timestamps: stx_atime@64, stx_btime@80, stx_ctime@96,
                    // stx_mtime@112 (struct statx_timestamp = s64 sec, u32 nsec, s32 pad).
                    let mt = u64::from_le_bytes([st[88],st[89],st[90],st[91],st[92],st[93],st[94],st[95]]);
                    let at = u64::from_le_bytes([st[72],st[73],st[74],st[75],st[76],st[77],st[78],st[79]]);
                    let ct = u64::from_le_bytes([st[104],st[105],st[106],st[107],st[108],st[109],st[110],st[111]]);
                    b[64..72].copy_from_slice(&at.to_le_bytes());
                    b[96..104].copy_from_slice(&ct.to_le_bytes());
                    b[112..120].copy_from_slice(&mt.to_le_bytes());
                    gwrite(p, a[4], &b);
                    ret = 0;
                }
                Err(e) => ret = e,
            }
        }
        89 | 267 => { // readlink / readlinkat(path, buf, bufsiz)
            let (dirfd, ptr, outptr, len) = if nr == 267 { (a[0] as i32 as i64, a[1], a[2], a[3] as usize) } else { (0xffff_ffffi64, a[0], a[1], a[2] as usize) };
            let raw = gread_cstr(p, ptr, 256);
            // readlinkat(fd, "", ...) refers to the opened file itself.
            if raw.is_empty() && nr == 267 && dirfd >= 3 {
                if let Some(f) = p.fds.get(&(dirfd as i32)).copied() {
                    let v = vfs();
                    if f.file < v.nodes.len() {
                        let val = v.nodes[f.file].path.clone();
                        let n = core::cmp::min(val.len(), len);
                        if n > 0 { gwrite(p, outptr, &val[..n]); }
                        ret = n as i64;
                    } else { ret = -2; }
                } else { ret = -9; }
                return Some(ret);
            }
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            if path == b"/proc/self/exe" {
                let val = p.argv0.clone();
                let n = core::cmp::min(val.len(), len);
                if n > 0 { gwrite(p, outptr, &val[..n]); }
                ret = n as i64;
            } else {
                match vfs().readlink_raw(&path) {
                    Ok(val) => {
                        let n = core::cmp::min(val.len(), len);
                        if n > 0 { gwrite(p, outptr, &val[..n]); }
                        ret = n as i64;
                    }
                    Err(e) => ret = e,
                }
            }
        }
        9 => { // mmap(addr, len, prot, flags, fd, off)
            let addr = a[0]; let len = (a[1] + 0xfff) & !0xfff;
            let prot = a[2]; let flags = a[3]; let fd = a[4] as i32; let off = a[5];
            let fixed = flags & 0x10 != 0;
            let fixed_noreplace = flags & 0x100000 != 0;
            let anon = (flags & 0x20 != 0) || fd < 0 || (fd as u32) == 0xffff_ffff;
            // Does [s, e) overlap any existing VMA or materialised page?
            let overlaps = |p: &Proc, s: u64, e: u64| -> bool {
                if p.vmas.iter().any(|v| v.start < e && v.end > s) { return true; }
                p.pages.range(s..e).next().is_some() ||
                    p.huge.iter().any(|(&hb, _)| hb < e && hb + 0x20_0000 > s)
            };
            if fixed_noreplace && addr != 0 && overlaps(p, addr & !0xfff, (addr & !0xfff) + len) {
                ret = -17; // EEXIST
                return Some(ret);
            }
            // easyos user space normally starts at USER_BASE (0x80_0000_0000),
            // but the kernel identity map only covers [0, ram_top rounded up to
            // GiB) — with <= 2 GiB guests the window [0x8000_0000, 0x1_0000_0000)
            // is free for user mappings.  ART's low-4GB heap allocator
            // (MapInternalArtLow4GBAllocator) requires its mappings below 4 GiB
            // and passes a hint in that window; honour it.
            const USER_VA_FLOOR: u64 = 0x80_0000_0000;
            // easyos identity-maps [0, ram_top rounded to GiB).  ART's low-4GB
            // allocator needs addresses below 4 GiB; with <= 1.5 GiB guests the
            // whole [0x6000_0000, 0x1_0000_0000) window is above RAM (its 2 MiB
            // identity leaves can be split and replaced by user mappings).  A
            // low hint from ART (e.g. boot image base 0x70320000) is honoured
            // as-is; other low hints are bumped into this window.
            const LOW_VA_FLOOR: u64 = 0x6000_0000;
            const LOW_VA_END: u64 = 0x1_0000_0000;   // 4 GiB (compressed-ref window)
            let hint_valid = addr != 0 && addr & 0xfff == 0
                && (addr >= USER_VA_FLOOR || addr >= LOW_VA_FLOOR);
            if (fixed || fixed_noreplace) && addr != 0 && !hint_valid {
                ret = -22; // EINVAL: cannot MAP_FIXED into kernel space
                return Some(ret);
            }
            let base = if (fixed || fixed_noreplace) && addr != 0 { addr & !0xfff } else {
                // Non-fixed: honour a free page-aligned hint (only in user space
                // or the low-4GB window), else allocate from mmap_next, skipping
                // over any existing mapping.  A low hint below LOW_VA_FLOOR means
                // the caller (ART's MapInternalArtLow4GBAllocator) needs a mapping
                // below 4 GiB: satisfy it from the free [2 GiB, 4 GiB) window.
                if hint_valid && !overlaps(p, addr, addr + len) {
                    addr
                } else if addr != 0 && addr < USER_VA_FLOOR {
                    let mut b = core::cmp::max(LOW_VA_FLOOR, (addr + 0xfff) & !0xfff);
                    while b + len <= LOW_VA_END && overlaps(p, b, b + len) {
                        b = (b + len + 0x1000) & !0xfff;
                    }
                    if b + len <= LOW_VA_END { b } else { p.mmap_next }
                } else {
                    let mut b = p.mmap_next;
                    while overlaps(p, b, b + len) { b = (b + len + 0x1000) & !0xfff; }
                    b
                }
            };
            // MAP_FIXED mappings must also advance the bump pointer so later
            // non-fixed mmaps never overlap them.
            let end = base + len + 0x1000;
            if end > p.mmap_next && base >= LOW_VA_END { p.mmap_next = end; }
            // A fixed mapping replaces whatever was there: drop stale
            // materialised pages in the range (push_vma clips the VMAs).
            if fixed || fixed_noreplace {
                unmap_range_pages(p, base, len);
            }
            let mut rights = P_READ | P_USER;
            if prot & 2 != 0 { rights |= P_WRITE; }
            if prot & 4 != 0 { rights |= P_EXEC; }
            let fb_fd = !anon && p.fds.get(&fd).map(|f| f.is_dev == 6).unwrap_or(false);
            let binder_fd = if anon { None } else { p.fds.get(&fd).filter(|f| f.is_dev == 15).map(|f| f.file) };
            let shm_id = if anon { None } else { p.fds.get(&fd).filter(|f| f.is_dev == 14).map(|f| f.file) };
            if let Some(bid) = binder_fd {
                // /dev/binder: one mmap per binder proc, registered in BProc.
                let len = (len as usize).max(4096);
                if let Some(bp) = bprocs().get_mut(&bid) {
                    bp.mmap_base = base;
                    bp.mmap_size = len as u64;
                    bp.next_off = 0;
                }
                push_vma(p, Vma { start: base, end: base + len as u64, rights, backing: Backing::Anon });
                ret = base as i64;
                return Some(ret);
            }
            if let Some(id) = shm_id {
                // Shared memory object (memfd / /dev/shm): map the object's own
                // Frames so writes are visible to every process mapping it.
                let size = match shm_files().get(id).and_then(|x| x.as_ref()) { Some(f) => f.size, None => { ret = -9; return Some(ret); } };
                let map_len = core::cmp::min(len as usize, size.saturating_sub(off as usize));
                let map_len = (map_len + 0xfff) & !0xfff;
                if map_len == 0 { ret = -22; }
                else {
                    let base_off = off / 4096;
                    let mut va = base;
                    let npages = map_len / 4096;
                    let mut k = 0usize;
                    while k < npages {
                        let pg = base_off + k as u64;
                        let slot = match shm_page_slot(id, pg) { Some(s) => s, None => break };
                        prepare_low_va(p, va);
                        if !e::vspace_map_rights(p.vspace, slot, va, rights) { break; }
                        p.pages.insert(va, Page { slot, objid: 0, cow: false, fb: false, shm: true, fcache: false });
                        if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.refs += 1; }
                        va += 4096; k += 1;
                    }
                    if k == 0 { ret = -12; }
                    else {
                        push_vma(p, Vma { start: base, end: base + (k * 4096) as u64, rights, backing: Backing::Shm { id } });
                        ret = base as i64;
                    }
                }
            } else if anon {
                // Lazy: register the VMA; pages are materialised on first touch.
                push_vma(p, Vma { start: base, end: base + len, rights, backing: Backing::Anon });
                ret = base as i64;
            } else if fb_fd {
                // /dev/fb0: map the zone framebuffer SharedPages into the guest
                // (zero-copy: guest writes the zone's framebuffer pages directly).
                let fb_len = match fb_dev() { Some(f) => f.w as usize * f.h as usize * 4, None => 0 };
                if fb_len == 0 || len == 0 { ret = -22; }
                else {
                    let map_len = core::cmp::min(len as usize, (fb_len + 0xfff) & !0xfff);
                    if !fb_map_proc(p, base, map_len, rights) { ret = -12; }
                    else {
                        push_vma(p, Vma { start: base, end: base + map_len as u64, rights, backing: Backing::Fb });
                        ret = base as i64;
                    }
                }
            } else {
                let file = match p.fds.get(&fd).copied() { Some(f) => f.file, None => { ret = -9; return Some(ret); } };
                let filesz = vfs().size_of(file).saturating_sub(off).min(len);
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
            // Only materialised pages need a PTE update. Walking the range page
            // by page is O(len/4K) — and Android's linker mprotects multi-GB
            // reserved shadow ranges, which made that a multi-minute hang. Walk
            // the page map's range instead.
            let pages: Vec<u64> = p.pages.range(addr..addr + len).map(|(&va, _)| va).collect();
            for va in pages {
                if let Some(pg) = p.pages.get(&va).copied() {
                    if pg.fcache {
                        if rights & P_WRITE != 0 {
                            // Break the shared cache page into a private copy.
                            if !fcache_break(p, va, rights, pg) { ret = -12; break; }
                        } else {
                            let _ = e::vspace_protect(p.vspace, va, rights);
                        }
                    } else {
                        let _ = e::vspace_protect(p.vspace, va, rights);
                        if let Some(pg) = p.pages.get_mut(&va) { if rights & P_WRITE != 0 { pg.cow = false; } }
                    }
                }            }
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
            // only walk pages that actually exist in this range; unmap in
            // batches (one VSPACE_UNMAP_RANGE per 64 pages) instead of one
            // TLB-shooting unmap per page -- ART munmaps multi-MB reservations
            // during runtime init, and per-page unmaps took ~600ms each.
            let victims: Vec<u64> = p.pages.keys().copied()
                .filter(|&va| va >= addr && va < addr + len).collect();
            if !victims.is_empty() {
                // Batch contiguous runs into VSPACE_UNMAP_RANGE (one TLB
                // shootdown per run instead of one per page: munmap of a
                // large mapping was a top syscall cost during GTK startup).
                let mut i = 0usize;
                while i < victims.len() {
                    let mut j = i + 1;
                    while j < victims.len() && j - i < 4096
                        && victims[j] == victims[i] + ((j - i) as u64) * 0x1000 { j += 1; }
                    if j - i > 1 {
                        let _ = e::vspace_unmap_range(p.vspace, victims[i], (j - i) as u64);
                    } else {
                        let _ = e::vspace_unmap_va(p.vspace, victims[i]);
                    }
                    i = j;
                }
                for va in victims {
                    if let Some(pg) = p.pages.remove(&va) {
                        release_page(&pg);
                    }
                }            }
            ret = 0;
        }
        25 => { // mremap(old, oldsz, newsz, flags, newaddr)
            let old = a[0] & !0xfff; let oldsz = (a[1] + 0xfff) & !0xfff;
            let newsz = (a[2] + 0xfff) & !0xfff; let flags = a[3]; let newaddr = a[4];
            let mremap_fixed = flags & 2 != 0; // MREMAP_FIXED
            let mremap_maymove = flags & 1 != 0; // MREMAP_MAYMOVE
            if newsz == 0 || oldsz == 0 { ret = -22; return Some(ret); }
            if newsz <= oldsz && !mremap_fixed {
                if oldsz > newsz {
                    remove_vmas(p, old + newsz, old + oldsz);
                    let victims: Vec<u64> = p.pages.keys().copied()
                        .filter(|&va| va >= old + newsz && va < old + oldsz).collect();
                    for va in victims { remove_page(p, va); }
                }
                ret = old as i64;
                return Some(ret);
            }
            let overlaps = |p: &Proc, s: u64, e: u64| -> bool {
                p.vmas.iter().any(|v| v.start < e && v.end > s) ||
                p.pages.range(s..e).next().is_some() ||
                p.huge.iter().any(|(&hb, _)| hb < e && hb + 0x20_0000 > s)
            };
            // Growing: try to extend in place first (the delta range must be
            // free); otherwise MREMAP_MAYMOVE / MREMAP_FIXED relocates the whole
            // mapping to a region that fits the full new size.
            let mut dst = old;
            let mut in_place = false;
            if !mremap_fixed && newsz > oldsz && !overlaps(p, old + oldsz, old + newsz) {
                in_place = true;
            } else if !mremap_fixed && newsz <= oldsz {
                in_place = true;
            } else if mremap_fixed && newaddr != 0 {
                dst = newaddr & !0xfff;
            } else if mremap_maymove {
                // Find a free range of newsz bytes.
                let mut b = old + oldsz;
                while overlaps(p, b, b + newsz) { b = (b + newsz + 0x1000) & !0xfff; }
                dst = b;
            } else {
                ret = -12; // ENOMEM (cannot grow in place, no MAYMOVE)
                return Some(ret);
            }
            if in_place {
                if let Some(v) = p.vmas.iter_mut().find(|v| v.start <= old && v.end >= old + oldsz) {
                    v.end = old + newsz;
                } else {
                    push_vma(p, Vma { start: old, end: old + newsz, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon });
                }
                if newsz < oldsz {
                    remove_vmas(p, old + newsz, old + oldsz);
                    let victims: Vec<u64> = p.pages.keys().copied()
                        .filter(|&va| va >= old + newsz && va < old + oldsz).collect();
                    for va in victims { remove_page(p, va); }
                }
                ret = old as i64;
                return Some(ret);
            }
            // Relocate: MREMAP_FIXED unmaps the destination range first.
            if mremap_fixed {
                let victims: Vec<u64> = p.pages.keys().copied()
                    .filter(|&va| va >= dst && va < dst + newsz).collect();
                for va in victims { remove_page(p, va); }
                let hbases: Vec<u64> = p.huge.keys().copied()
                    .filter(|&hb| hb < dst + newsz && hb + 0x20_0000 > dst).collect();
                for hb in hbases {
                    if hb >= dst && hb + 0x20_0000 <= dst + newsz {
                        if let Some(hp) = p.huge.remove(&hb) {
                            let _ = e::vspace_unmap_va(p.vspace, hb);
                            let rf = frame_refs();
                            let last = match rf.get(&hp.objid) { Some(&c) => c <= 1, None => true };
                            if last { rf.remove(&hp.objid); free_frame_maybe_huge(hp.slot, hp.objid); }
                            else { *rf.get_mut(&hp.objid).unwrap() -= 1; }
                        }
                    } else { let _ = split_huge_page(p, hb); }
                }
                remove_vmas(p, dst, dst + newsz);
            }
            let old_vmas: Vec<Vma> = p.vmas.iter().filter(|v| v.end > old && v.start < old + oldsz).cloned().collect();
            remove_vmas(p, old, old + oldsz);
            // Move materialised pages (split huge pages first so contents survive).
            let mut hbs: Vec<u64> = p.huge.keys().copied()
                .filter(|&hb| hb < old + oldsz && hb + 0x20_0000 > old).collect();
            hbs.sort();
            for hb in hbs { let _ = split_huge_page(p, hb); }
            let victims: Vec<(u64, Page)> = p.pages.iter()
                .filter(|(&va, _)| va >= old && va < old + oldsz)
                .map(|(&va, &pg)| (va, pg)).collect();
            for (va, pg) in &victims { let _ = e::vspace_unmap_va(p.vspace, *va); }
            for (va, pg) in &victims { p.pages.remove(va); }
            for v in old_vmas {
                let s2 = dst + (v.start.saturating_sub(old));
                let e2 = s2 + (v.end - v.start);
                push_vma(p, Vma { start: s2, end: e2, rights: v.rights, backing: v.backing });
            }
            // Extend the moved last VMA over any grown tail pages.
            if newsz > oldsz {
                if let Some(v) = p.vmas.iter_mut().find(|v| v.start <= dst + oldsz - 0x1000 && v.end >= dst + oldsz) {
                    v.end = dst + newsz;
                } else {
                    push_vma(p, Vma { start: dst + oldsz, end: dst + newsz, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon });
                }
            }
            for (va, pg) in victims {
                let nva = dst + (va - old);
                let mut rights = P_READ | P_USER;
                if let Some(v) = p.vmas.iter().find(|v| v.start <= nva && v.end > nva) { rights = v.rights; }
                if e::vspace_map_rights(p.vspace, pg.slot, nva, rights) {
                    p.pages.insert(nva, pg);
                } else {
                    release_page(&pg);
                }
            }
            ret = dst as i64;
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
        137 => { // statfs(path, buf)
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffffi64, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            if fs_stat(&path, &mut [0u8; 144]).is_err() { ret = -2; return Some(ret); }
            let mut st = [0u8; 120];
            let magic: u64 = if path == b"/sys/fs/selinux" { 0xf97cff8c } else { 0x01021994 };
            st[0..8].copy_from_slice(&magic.to_le_bytes());
            st[8..16].copy_from_slice(&4096u64.to_le_bytes());
            st[16..24].copy_from_slice(&262144u64.to_le_bytes());
            st[24..32].copy_from_slice(&131072u64.to_le_bytes());
            st[32..40].copy_from_slice(&131072u64.to_le_bytes());
            st[40..48].copy_from_slice(&65536u64.to_le_bytes());
            st[48..56].copy_from_slice(&32768u64.to_le_bytes());
            st[64..72].copy_from_slice(&255u64.to_le_bytes());
            st[72..80].copy_from_slice(&4096u64.to_le_bytes());
            gwrite(p, a[1], &st);
            ret = 0;
        }
        21 | 269 | 439 => { // access / faccessat / faccessat2
            let (dirfd, ptr) = if nr == 21 { (0xffff_ffffi64, a[0]) } else { (a[0] as i32 as i64, a[1]) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let mut st = [0u8; 144];
            ret = match fs_stat(&path, &mut st) { Ok(()) => 0, Err(e) => e };
        }
        22 | 293 => { // pipe / pipe2(fds[2], flags)
            let ptr = a[0];
            if ptr == 0 { ret = -22; }
            else {
                let (rfd, wfd) = pipe_make(p);
                if a[1] as u32 & 0x800 != 0 {
                    if let Some(f) = p.fds.get_mut(&rfd) { f.flags |= 0x800; }
                    if let Some(f) = p.fds.get_mut(&wfd) { f.flags |= 0x800; }
                }
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&rfd.to_le_bytes());
                b[4..8].copy_from_slice(&wfd.to_le_bytes());
                gwrite(p, ptr, &b);
                ret = 0;
            }
        }
        291 => { // epoll_create1(flags) -> an fd (is_dev 8) referring to an Epoll
            let es = epolls();
            let id = es.len();
            es.push(Some(Epoll { fds: Vec::new() }));
            let mut fd = 3i32;
            while p.fds.contains_key(&fd) { fd += 1; }
            p.fds.insert(fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 8, flags: 0 });
            ret = fd as i64;
        }
        233 => { // epoll_ctl(epfd, op, fd, event)
            let epfd = a[0] as i32; let op = a[1] as i32; let fd = a[2] as i32; let evp = a[3];
            let es = epolls();
            let epid = p.fds.get(&epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
            if epid.is_none() || epid.unwrap() >= es.len() || es[epid.unwrap()].is_none() { ret = -9; }
            else {
                let epid = epid.unwrap();
                let mut ev = 0u32; let mut data = 0u64;
                if evp != 0 {
                    let mut b = [0u8; 12]; gread(p, evp, &mut b);
                    ev = u32::from_le_bytes([b[0],b[1],b[2],b[3]]);
                    data = u64::from_le_bytes([b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11]]);
                }
                let tbl = es[epid].as_mut().unwrap();
                if op == 1 { // ADD
                    // Linux epoll only accepts files that support poll: regular
                    // files and directories are rejected with EPERM. GLib/GTK
                    // probes epoll_ctl on /proc/self/mountinfo and relies on
                    // that failure; accepting it makes the fd "always ready",
                    // and the guest spins in epoll_wait re-dispatching it
                    // forever (starves every other task).
                    let regular = p.fds.get(&fd).map(|f| f.is_dev == 0 || f.is_dir || matches!(f.is_dev, 4 | 5 | 8)).unwrap_or(false);
                    if regular { ret = -1; }
                    else if tbl.fds.iter().any(|&(f, _, _)| f == fd) { ret = -17; }
                    else { tbl.fds.push((fd, ev, data)); ret = 0; }
                } else if op == 2 { // DEL
                    let before = tbl.fds.len();
                    tbl.fds.retain(|&(f, _, _)| f != fd);
                    ret = if tbl.fds.len() == before { -2 } else { 0 };
                } else if op == 3 { // MOD
                    for e in tbl.fds.iter_mut() { if e.0 == fd { e.1 = ev; e.2 = data; } }
                    ret = 0;
                } else { ret = -22; }
            }
        }
        232 | 281 => { // epoll_wait / epoll_pwait(epfd, events, maxevents, timeout)
            let epfd = a[0] as i32; let evp = a[1]; let maxev = a[2] as usize; let timeout = a[3] as i32;
            let es = epolls();
            let epid = p.fds.get(&epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
            if epid.is_none() || epid.unwrap() >= es.len() || es[epid.unwrap()].is_none() { ret = -9; }
            else if maxev == 0 { ret = -22; }
            else {
                let snapshot: Vec<(i32, u32, u64)> = es[epid.unwrap()].as_ref().unwrap().fds.clone();
                let mut ready = 0i64;
                let mut out: Vec<u8> = Vec::new();
                for &(fd, ev, data) in snapshot.iter() {
                    if ready as usize >= maxev { break; }
                    let rev = fd_ready(p, fd, ev);
                    if rev != 0 {
                        unsafe {
                            if fd >= 0 && (fd as usize) < 64 { ST_EP_FD[fd as usize] += 1; }
                            if let Some(f) = p.fds.get(&fd) { if (f.is_dev as usize) < 256 { ST_EP_FD_DEV[f.is_dev as usize] += 1; } }
                        }
                        out.extend_from_slice(&(rev).to_le_bytes());
                        out.extend_from_slice(&data.to_le_bytes());
                        ready += 1;
                    }
                }
                if ready > 0 {
                    if evp != 0 { gwrite(p, evp, &out); }
                    ret = ready;
                } else if timeout == 0 {
                    ret = 0;
                } else if !p.sig_pending.is_empty() {
                    ret = -4; // EINTR
                } else if p.itimer_next != 0 && mono_ms() >= p.itimer_next {
                    p.sig_pending.push(14); // SIGALRM
                    if p.itimer_interval != 0 { p.itimer_next = mono_ms() + p.itimer_interval; }
                    else { p.itimer_next = 0; }
                    ret = -4;
                } else {
                    ret = i64::MIN; // park: the outer loop saves the Reply cap
                }
            }
        }
        35 | 230 => { // nanosleep / clock_nanosleep(req, rem)
            // Never block the ABI server: a guest sleep is parked (Reply cap
            // saved) and resumed by wake_timers once its deadline passes, so
            // other guest tasks (e.g. Xorg while its client sleeps) keep
            // getting service.
            let ms = if nr == 35 { a[0] } else { a[2] };
            let mut b = [0u8; 16];
            if gread(p, ms, &mut b) == 16 {
                let sec = i64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                let nsec = i64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]);
                let total_ms = (sec.max(0) as u64) * 1000 + (nsec.max(0) as u64) / 1_000_000;
                if total_ms == 0 { ret = 0; } else { ret = i64::MIN; }
            } else { ret = 0; }
        }
        24 => { ret = 0; } // sched_yield
        28 => { ret = 0; } // madvise
        32 => { // dup
            let old = a[0] as i32;
            if let Some(f) = p.fds.get(&old).copied() {
                let mut fd = 3i32; while p.fds.contains_key(&fd) { fd += 1; }
                inc_pipe_end(&f);
                p.fds.insert(fd, f); ret = fd as i64;
            } else { ret = -9; }
        }
        33 => { // dup2 / dup3
            let old = a[0] as i32; let new = a[1] as i32;
            if new < 0 { ret = -9; }
            else if old == new { ret = if old <= 2 || p.fds.contains_key(&old) { new as i64 } else { -9 }; }
            else if let Some(f) = p.fds.get(&old).copied() {
                if let Some(oldf) = p.fds.remove(&new) { close_fd_entry(&oldf); }
                inc_pipe_end(&f);
                p.fds.insert(new, f); ret = new as i64;
            } else if old <= 2 {
                // Restore a console fd over a previously redirected target (e.g.
                // the shell saving stdout in `echo x > file` and putting it back):
                // console fds are "absent" from the fd map, so drop the entry.
                p.fds.remove(&new);
                ret = new as i64;
            } else { ret = -9; }
        }
        39 => { ret = if p.is_thread { p.group_id as i64 } else { p.pid as i64 }; } // getpid (tgid for threads)
        102 => { ret = 0; } // getuid
        104 => { ret = 0; } // getgid
        107 => { ret = 0; } // geteuid
        108 => { ret = 0; } // getegid
        105 | 106 | 116 | 117 => { ret = 0; } // setuid/setgid/setgroups/getgroups
        110 => { ret = p.parent_pid as i64; } // getppid
        186 => { ret = p.pid as i64; } // gettid (consistent with clone's return / clear_child_tid)
        218 => { p.clear_child_tid = a[0]; ret = p.pid as i64; } // set_tid_address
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
            if ptr == 0 || size == 0 { ret = -22; }
            else if p.cwd.len() + 1 > size { ret = -34; }
            else { let mut b = p.cwd.clone(); b.push(0); gwrite(p, ptr, &b); ret = b.len() as i64; }
        }
        80 => { // chdir
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&path, true) {
                Ok((rp, KIND_DIR, _, _)) => { p.cwd = rp; ret = 0; }
                Ok(_) => ret = -20,
                Err(e) => ret = e,
            }
        }
        81 => { // fchdir
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(&fd).copied() {
                let v = vfs();
                if f.file < v.nodes.len() && v.kind_of(f.file) == KIND_DIR {
                    p.cwd = v.nodes[f.file].path.clone(); ret = 0;
                } else { ret = -20; }
            } else { ret = -9; }
        }
        83 | 258 => { // mkdir / mkdirat
            let (dirfd, ptr) = if nr == 258 { (a[0] as i32 as i64, a[1]) } else { (0xffff_ffffi64, a[0]) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.lstat(&path) {
                Ok(_) => ret = -17,
                Err(_) => {
                    if v.is_lower_dir(&path_parent(&path)) || matches!(v.resolve(&path_parent(&path), true), Ok((_, KIND_DIR, _, _))) {
                        let mode = 0o040000 | ((a[1] as u32) & 0o7777);
                        v.create_upper(&path, KIND_DIR, Vec::new(), mode);
                        ret = 0;
                    } else { ret = -2; }
                }
            }
        }
        84 => { // rmdir
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&path, false) {
                Ok((rp, KIND_DIR, _, _)) => {
                    if rp == b"/" { ret = -16; }
                    else if v.readdir(&rp).map(|e| !e.is_empty()).unwrap_or(true) { ret = -39; }
                    else { v.remove_tree(&rp); ret = 0; }
                }
                Ok(_) => ret = -20,
                Err(e) => ret = e,
            }
        }
        87 | 263 => { // unlink / unlinkat
            let (dirfd, ptr, flags) = if nr == 263 { (a[0] as i32 as i64, a[1], a[2] as i32) } else { (0xffff_ffffi64, a[0], 0) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            let r = v.resolve(&path, false);
            match r {
                Ok((rp, kind, _, _)) => {
                    if rp.starts_with(b"/dev/shm/") {
                        if let Some(id) = shm_find_path(&rp) {
                            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.path = None; }
                        }
                        v.remove_tree(&rp);
                        ret = 0;
                        return Some(ret);
                    }
                    if flags & 0x200 != 0 { // AT_REMOVEDIR
                        if kind != KIND_DIR { ret = -20; }
                        else { v.remove_tree(&rp); ret = 0; }
                    } else if kind == KIND_DIR { ret = -21; }
                    else { v.remove_tree(&rp); ret = 0; }
                }
                Err(e) => ret = e,
            }
        }
        82 => { // rename
            let a_raw = gread_cstr(p, a[0], 256);
            let b_raw = gread_cstr(p, a[1], 256);
            let ap = match resolve_at(p, 0xffff_ffff, &a_raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let bp = match resolve_at(p, 0xffff_ffff, &b_raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&ap, false) {
                Ok((arp, kind, sz, mode)) => {
                    let i = if let Some(&i) = v.idx.get(&arp) { i } else { match v.node_for_lower(&arp, kind, sz) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } } };
                    let _ = v.materialise(i);
                    v.ensure_upper(i);
                    let data = v.nodes[i].data.clone();
                    let oldpath = v.nodes[i].path.clone();
                    v.remove_tree(&arp);
                    // Reuse the node at its new path.
                    let ni = v.create_upper(&bp, kind, data, mode);
                    v.nodes[ni].path = bp.clone();
                    // re-key idx (create_upper inserted bp -> ni; arp index stale if same node)
                    v.idx.insert(bp.clone(), ni);
                    let _ = oldpath;
                    ret = 0;
                }
                Err(e) => ret = e,
            }
        }
        88 => { // symlink(target, linkpath)
            let target = gread_cstr(p, a[0], 512);
            let raw = gread_cstr(p, a[1], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            if v.lstat(&path).is_ok() { ret = -17; }
            else { v.create_upper(&path, KIND_SYMLINK, target, 0o120777); ret = 0; }
        }
        76 => { // truncate(path, len)
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&path, true) {
                Ok((rp, KIND_FILE, sz, _)) => {
                    let i = match v.node_for_lower(&rp, KIND_FILE, sz) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                    let i = match v.upper_materialised(i) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                    let n = a[1] as usize;
                    v.nodes[i].data.resize(n, 0);
                    ret = 0;
                }
                Ok(_) => ret = -22,
                Err(e) => ret = e,
            }
        }
        77 => { // ftruncate(fd, len)
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(&fd).copied() {
                let n = a[1] as usize;
                if f.is_dev == 14 {
                    if n > (256 << 20) { ret = -27; }
                    else {
                        if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) { sf.size = n; }
                        ret = 0;
                    }
                } else {
                    let v = vfs();
                    let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                    if n > (8 << 20) { ret = -27; }
                    else { v.nodes[i].data.resize(n, 0); ret = 0; }
                }
            } else { ret = -9; }
        }
        217 => { // getdents64(fd, dirp, count)
            let fd = a[0] as i32; let dirp = a[1]; let count = (a[2] as usize).min(1 << 20);
            if let Some(f) = p.fds.get(&fd).copied() {
                let v = vfs();
                if !f.is_dir { ret = -20; }
                else {
                    let mut ents = v.readdir(&v.nodes[f.file].path.clone()).unwrap_or_default();
                    let mut buf = alloc::vec![0u8; count];
                    let mut off = f.pos;
                    let mut o = 0usize;
                    while off < ents.len() + 2 {
                        let (kind, name): (u8, Vec<u8>) = if off == 0 { (KIND_DIR, b".".to_vec()) }
                            else if off == 1 { (KIND_DIR, b"..".to_vec()) }
                            else if off - 2 < ents.len() { ents[off - 2].clone() }
                            else { break; };
                        let d_type = match kind { KIND_DIR => 4u8, KIND_SYMLINK => 10u8, _ => 8u8 };
                        let reclen = (19 + name.len() + 1 + 7) & !7;
                        if o + reclen > count { break; }
                        let e = &mut buf[o..o + reclen];
                        e[0..8].copy_from_slice(&((off + 1) as u64).to_le_bytes()); // d_ino
                        e[8..16].copy_from_slice(&((off + 1) as i64).to_le_bytes()); // d_off
                        e[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
                        e[18] = d_type;
                        e[19..19 + name.len()].copy_from_slice(&name);
                        e[19 + name.len()] = 0;
                        o += reclen;
                        off += 1;
                    }
                    if o > 0 { gwrite(p, dirp, &buf[..o]); }
                    if let Some(ff) = p.fds.get_mut(&fd) { ff.pos = off; }
                    ret = o as i64;
                }
            } else { ret = -9; }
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
                0x1001 => { // SET_GS: recorded; %gs: accesses are emulated on fault
                    p.gs_base = a[1];
                    ret = 0;
                }
                0x1004 => { // GET_GS
                    if a[1] != 0 { gwrite(p, a[1], &p.gs_base.to_le_bytes()); }
                    ret = 0;
                }
                _ => { ret = -22; }
            }
        }
        131 => { ret = 0; } // sigaltstack
        14 => { ret = 0; } // rt_sigprocmask (mask ignored: no blocking)
        13 => { // rt_sigaction(sig, act, oldact, sigsetsize)
            let sig = a[0] as u32; let act = a[1]; let old = a[2];
            if old != 0 {
                let mut b = [0u8; 32];
                let h = *p.sig_handler.get(&sig).unwrap_or(&0);
                b[0..8].copy_from_slice(&h.to_le_bytes());
                b[16..24].copy_from_slice(&p.sig_restorer.to_le_bytes());
                gwrite(p, old, &b);
            }
            if act != 0 {
                let mut b = [0u8; 32];
                gread(p, act, &mut b);
                let h = rd64(&b, 0);
                p.sig_handler.insert(sig, h);
                let rest = rd64(&b, 16);
                if rest != 0 { p.sig_restorer = rest; }
            }
            ret = 0;
        }
        200 | 234 => { // tkill / tgkill(tgid, tid, sig) -> queue
            let sig = if nr == 234 { a[2] as u32 } else { a[1] as u32 };
            if sig != 0 { p.sig_pending.push(sig); }
            ret = 0;
        }
        130 => { e::sleep(5); ret = -4; } // rt_sigsuspend
        34 => { ret = 0; } // pause
        62 => { // kill(pid, sig): self or own pid; threads of same process get it
            let sig = a[1] as u32;
            let target = a[0] as i64;
            if target == p.pid as i64 { if sig != 0 { p.sig_pending.push(sig); } ret = 0; } else { ret = -3; }
        }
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
                let v: u64 = if res == 3 { 64 * 1024 * 1024 } else if res == 7 { 1024 * 1024 } else { 0x7fff_ffff_ffff_ffff };
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&v.to_le_bytes());
                b[8..16].copy_from_slice(&v.to_le_bytes());
                gwrite(p, oldp, &b);
            }
            ret = 0;
        }
        297 => { // rt_tgsigqueueinfo(tgid, tid, sig, info)
            let sig = a[2] as i32;
            if sig > 0 && sig < 64 {
                let tid = a[1] as usize;
                if let Some(q) = procs.iter_mut().find(|q| q.tid == tid && !q.exited) {
                    q.sig_pending.push(sig as u32);
                }
            }
            ret = 0;
        }
        318 => { // getrandom
            let ptr = a[0]; let len = (a[1] as usize).min(256);
            let mut b = [0u8; 256];
            let mut x: u64 = 0x9e3779b97f4a7c15u64 ^ p.tid as u64 ^ mono_ms();
            for i in 0..len { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[i] = x as u8; }
            if len > 0 { gwrite(p, ptr, &b[..len]); }
            ret = len as i64;
        }
        319 => { // memfd_create(name, flags): anonymous shm object fd
            let id = match shm_create(0, None) { Some(i) => i, None => { ret = -12; return Some(ret); } };
            let mname = gread_cstr(p, a[0], 64);
            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.name = mname; }
            let mut fd = 3i32;
            while p.fds.contains_key(&fd) { fd += 1; }
            let flags = if a[1] & 1 != 0 { 0x80000u32 } else { 0 }; // MFD_CLOEXEC
            p.fds.insert(fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 14, flags });
            ret = fd as i64;
        }
        290 => { // eventfd2(initval, flags)
            let id = eventfds().len();
            eventfds().push(Some(EventFd { count: a[0], semaphore: a[1] & 1 != 0 }));
            let mut fd = 3i32;
            while p.fds.contains_key(&fd) { fd += 1; }
            let mut fl = 0u32;
            if a[1] & 0x800 != 0 { fl |= 0x800; }     // EFD_NONBLOCK
            if a[1] & 0x80000 != 0 { fl |= 0x80000; } // EFD_CLOEXEC
            p.fds.insert(fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 11, flags: fl });
            ret = fd as i64;
        }
        283 => { // timerfd_create(clockid, flags)
            let id = timerfds().len();
            timerfds().push(Some(TimerFd { next_ns: 0, interval_ns: 0, armed: false }));
            let mut fd = 3i32;
            while p.fds.contains_key(&fd) { fd += 1; }
            let mut fl = 0u32;
            if a[1] & 0x800 != 0 { fl |= 0x800; }
            if a[1] & 0x80000 != 0 { fl |= 0x80000; }
            p.fds.insert(fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 12, flags: fl });
            ret = fd as i64;
        }
        286 => { // timerfd_settime(fd, flags, new_value, old_value)
            let fd = a[0] as i32;
            let tfid = p.fds.get(&fd).filter(|f| f.is_dev == 12).map(|f| f.file);
            if tfid.is_none() || tfid.unwrap() >= timerfds().len() || timerfds()[tfid.unwrap()].is_none() { ret = -9; }
            else {
                let tfid = tfid.unwrap();
                let mut b = [0u8; 32];
                if a[2] != 0 { gread(p, a[2], &mut b); }
                let isec = i64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                let insec = i64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]);
                let vsec = i64::from_le_bytes([b[16],b[17],b[18],b[19],b[20],b[21],b[22],b[23]]);
                let vnsec = i64::from_le_bytes([b[24],b[25],b[26],b[27],b[28],b[29],b[30],b[31]]);
                let now = mono_ns();
                let (next, armed) = if vsec == 0 && vnsec == 0 {
                    (0u64, false)
                } else {
                    let rel = (vsec.max(0) as u64) * 1_000_000_000 + (vnsec.max(0) as u64);
                    let abs = if a[1] & 1 != 0 { rel } else { now.saturating_add(rel) };
                    (abs, true)
                };
                let interval = (isec.max(0) as u64) * 1_000_000_000 + (insec.max(0) as u64);
                if let Some(tf) = timerfds()[tfid].as_mut() { tf.next_ns = next; tf.interval_ns = interval; tf.armed = armed; }
                if a[3] != 0 { gwrite(p, a[3], &[0u8; 32]); }
                ret = 0;
            }
        }
        289 => { // signalfd4(fd, mask, sizemask, flags)
            let mut m = [0u8; 8];
            if a[1] != 0 && a[2] >= 8 { gread(p, a[1], &mut m); }
            let mask = u64::from_le_bytes(m);
            let oldfd = a[0] as i32;
            if oldfd >= 0 {
                if let Some(f) = p.fds.get_mut(&oldfd) { if f.is_dev == 13 { f.file = signalfds().len(); } }
                let id = signalfds().len();
                signalfds().push(Some(SignalFd { mask }));
                if let Some(f) = p.fds.get_mut(&oldfd) { f.file = id; }
                ret = oldfd as i64;
            } else {
                let id = signalfds().len();
                signalfds().push(Some(SignalFd { mask }));
                let mut fd = 3i32;
                while p.fds.contains_key(&fd) { fd += 1; }
                let mut fl = 0u32;
                if a[3] & 0x800 != 0 { fl |= 0x800; }
                if a[3] & 0x80000 != 0 { fl |= 0x80000; }
                p.fds.insert(fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 13, flags: fl });
                ret = fd as i64;
            }
        }
        73 => { ret = 0; } // flock: single-process file locks are trivially granted
        221 => { ret = 0; } // fadvise64: no-op
        143 => { // sched_getparam(pid, param)
            if a[1] != 0 { gwrite(p, a[1], &0i32.to_le_bytes()); }
            ret = 0;
        }
        144 => { ret = 0; } // sched_setscheduler
        145 => { ret = 0; } // sched_getscheduler: SCHED_OTHER
        146 => { ret = 0; } // sched_get_priority_max
        147 => { ret = 0; } // sched_get_priority_min
        7 | 271 => { // poll / ppoll
            let fds_ptr = a[0]; let nfds = (a[1] as usize).min(256);
            // poll(): a[2] = timeout in ms; ppoll(): a[2] = *timespec (NULL = infinite).
            let timeout_ms: i64 = if nr == 7 {
                a[2] as i32 as i64
            } else if a[2] == 0 {
                -1
            } else {
                let mut tb = [0u8; 16];
                if gread(p, a[2], &mut tb) == 16 {
                    let sec = i64::from_le_bytes([tb[0],tb[1],tb[2],tb[3],tb[4],tb[5],tb[6],tb[7]]);
                    let nsec = i64::from_le_bytes([tb[8],tb[9],tb[10],tb[11],tb[12],tb[13],tb[14],tb[15]]);
                    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
                } else { -1 }
            };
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
                } else {
                    let r = fd_ready(p, fd, events as u32) as u16;
                    rev = r & (events | 0x18);
                }
                out[o+6..o+8].copy_from_slice(&rev.to_le_bytes());
                if rev != 0 { ready += 1; }
            }
            if ready > 0 { gwrite(p, fds_ptr, &out); ret = ready; }
            else if timeout_ms == 0 { gwrite(p, fds_ptr, &out); ret = 0; }
            else { ret = i64::MIN; } // park until ready or timeout (outer loop)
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
            let is_fb_fd = p.fds.get(&(a[0] as i32)).map(|f| f.is_dev == 6).unwrap_or(false);
            let dev_fd = p.fds.get(&(a[0] as i32)).map(|f| f.is_dev).unwrap_or(0);
            if dev_fd == 15 {
                let bid = p.fds.get(&(a[0] as i32)).map(|f| f.file).unwrap_or(0);
                ret = binder_ioctl_one(p, bid, req, a[2]);
            } else if dev_fd == 14 {
                let sid = p.fds.get(&(a[0] as i32)).map(|f| f.file).unwrap_or(0);
                ret = ashmem_ioctl(p, sid, req, a[2]);
            } else if req == 0x541B { // FIONREAD: bytes available without blocking
                let f = p.fds.get(&(a[0] as i32)).copied();
                let mut avail: i32 = 0;
                if let Some(f) = f {
                    if f.is_dev == 7 {
                        if let Some(Some(u)) = unix_socks().get(f.file) { avail = u.rx.len() as i32; }
                    } else if let Some((id, _)) = fd_pipe_end(&f) {
                        if let Some(pi) = pipes().get(id) { avail = pi.buf.len() as i32; }
                    }
                }
                if a[2] != 0 { gwrite(p, a[2], &avail.to_le_bytes()); }
                ret = 0;            } else if dev_fd == 9 || dev_fd == 10 {
                ret = evdev_ioctl(if dev_fd == 9 { 0u8 } else { 1u8 }, req, a[2], p);
            } else if is_fb_fd {
                match req {
                    0x4600 => { // FBIOGET_VSCREENINFO
                        let mut v = [0u8; 160]; fb_fill_var(&mut v); gwrite(p, a[2], &v); ret = 0;
                    }
                    0x4602 => { // FBIOGET_FSCREENINFO
                        let mut v = [0u8; 80]; fb_fill_fix(&mut v); gwrite(p, a[2], &v); ret = 0;
                    }
                    0x4601 | 0x4606 | 0x4611 => { ret = 0; } // FBIOPUT_VSCREENINFO / FBIOPAN_DISPLAY / FBIOBLANK
                    0x40044620 => { ret = 0; } // FBIO_WAITFORVSYNC
                    _ => { ret = -25; }
                }
            } else if a[0] <= 2 && is_tty_req {
                ret = -25; // ENOTTY
            } else {
                ret = 0;
            }
        }
        72 => { // fcntl(fd, cmd, arg)
            let fd = a[0] as i32; let cmd = a[1] as i32;
            match cmd {
                1 => { ret = p.fds.get(&fd).map(|f| if f.flags & 0x80000 != 0 { 1 } else { 0 }).unwrap_or(0); } // F_GETFD
                2 => { if let Some(f) = p.fds.get_mut(&fd) { if a[2] as u32 & 1 != 0 { f.flags |= 0x80000; } else { f.flags &= !0x80000; } } ret = 0; } // F_SETFD
                3 => { ret = p.fds.get(&fd).map(|f| (f.flags as i64) | 2).unwrap_or(0); } // F_GETFL
                4 => { if let Some(f) = p.fds.get_mut(&fd) { f.flags = (a[2] as u32) & 0x80800; } ret = 0; } // F_SETFL
                1033 | 1034 => { // F_ADD_SEALS / F_GET_SEALS (memfd)
                    ret = match p.fds.get(&fd).copied() {
                        Some(f) if f.is_dev == 14 => shm_fcntl_seals(f.file, cmd, a[2]),
                        _ => -25,
                    };
                }
                0 | 1030 => { // F_DUPFD / F_DUPFD_CLOEXEC
                    if let Some(f) = p.fds.get(&fd).copied() {
                        let minfd = if a[2] < 3 { 3 } else { a[2] as i32 };
                        let mut nfd = minfd;
                        while p.fds.contains_key(&nfd) { nfd += 1; }
                        let mut nf = f;
                        if cmd == 1030 { nf.flags |= 0x80000; }
                        inc_pipe_end(&nf);
                        p.fds.insert(nfd, nf);
                        ret = nfd as i64;
                    } else if fd <= 2 && cmd == 0 {
                        // dup a console fd (absent from the table): give a fresh
                        // entry referring to the console.
                        let mut nfd = if a[2] < 3 { 3 } else { a[2] as i32 };
                        while p.fds.contains_key(&nfd) { nfd += 1; }
                        p.fds.insert(nfd, Fd { file: fd as usize, pos: 0, is_dir: false, is_dev: 1, flags: if cmd == 1030 { 0x80000 } else { 0 } });
                        ret = nfd as i64;
                    } else { ret = -9; }
                }
                _ => { ret = 0; }
            }
        }
        202 => { // futex(uaddr, op, val, ...) — FUTEX_WAIT/WAKE handled in the outer loop
            let op = a[1] & 0x7f;
            let op = if op == 9 { 0 } else if op == 10 { 1 } else { op };
            if op == 0 {
                let mut b = [0u8; 4];
                gread(p, a[0], &mut b);
                let cur = u32::from_le_bytes(b);
                if cur != a[2] as u32 { ret = -11; } else { ret = i64::MIN; } // -EAGAIN or park
            } else if op == 1 {
                // FUTEX_WAKE: wake up to val waiters on uaddr (handled in outer loop).
                ret = -38;
            } else { ret = 0; }
        }
        15 => { // rt_sigreturn: restore the trap frame saved on handler entry
            // Frame at rsp: 12 u64 words
            // [rax,rdi,rsi,rdx,rcx,r8,r9,r10,r11,rflags,rsp,rip]
            let mut b = [0u8; 96];
            if gread(p, w[R_RSP], &mut b) >= 96 {
                w[R_RAX] = rd64(&b, 0);
                w[R_RDI] = rd64(&b, 8);
                w[R_RSI] = rd64(&b, 16);
                w[R_RDX] = rd64(&b, 24);
                w[R_RCX] = rd64(&b, 32);
                w[R_R8] = rd64(&b, 40);
                w[R_R9] = rd64(&b, 48);
                w[R_R10] = rd64(&b, 56);
                w[R_R11] = rd64(&b, 64);
                w[R_RFLAGS] = rd64(&b, 72);
                w[R_RSP] = rd64(&b, 80);
                w[R_RIP] = rd64(&b, 88);
                p.sig_saved = None;
            }
            ret = 0;
        }
        24 => { ret = 0; } // sched_yield
        28 => { ret = 0; } // madvise
        32 => { // dup
            let old = a[0] as i32;
            if let Some(f) = p.fds.get(&old).copied() {
                let mut fd = 3i32; while p.fds.contains_key(&fd) { fd += 1; }
                inc_pipe_end(&f);
                p.fds.insert(fd, f); ret = fd as i64;
            } else { ret = -9; }
        }
        33 => { // dup2 / dup3
            let old = a[0] as i32; let new = a[1] as i32;
            if new < 0 { ret = -9; }
            else if old == new { ret = if old <= 2 || p.fds.contains_key(&old) { new as i64 } else { -9 }; }
            else if let Some(f) = p.fds.get(&old).copied() {
                if let Some(oldf) = p.fds.remove(&new) { close_fd_entry(&oldf); }
                inc_pipe_end(&f);
                p.fds.insert(new, f); ret = new as i64;
            } else if old <= 2 {
                // Restore a console fd over a previously redirected target (e.g.
                // the shell saving stdout in `echo x > file` and putting it back):
                // console fds are "absent" from the fd map, so drop the entry.
                p.fds.remove(&new);
                ret = new as i64;
            } else { ret = -9; }
        }
        39 => { ret = if p.is_thread { p.group_id as i64 } else { p.pid as i64 }; } // getpid (tgid for threads)
        102 => { ret = 0; } // getuid
        104 => { ret = 0; } // getgid
        107 => { ret = 0; } // geteuid
        108 => { ret = 0; } // getegid
        105 | 106 | 116 | 117 => { ret = 0; } // setuid/setgid/setgroups/getgroups
        110 => { ret = p.parent_pid as i64; } // getppid
        186 => { ret = p.pid as i64; } // gettid (consistent with clone's return / clear_child_tid)
        218 => { p.clear_child_tid = a[0]; ret = p.pid as i64; } // set_tid_address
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
            if ptr == 0 || size == 0 { ret = -22; }
            else if p.cwd.len() + 1 > size { ret = -34; }
            else { let mut b = p.cwd.clone(); b.push(0); gwrite(p, ptr, &b); ret = b.len() as i64; }
        }
        80 => { // chdir
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&path, true) {
                Ok((rp, KIND_DIR, _, _)) => { p.cwd = rp; ret = 0; }
                Ok(_) => ret = -20,
                Err(e) => ret = e,
            }
        }
        81 => { // fchdir
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(&fd).copied() {
                let v = vfs();
                if f.file < v.nodes.len() && v.kind_of(f.file) == KIND_DIR {
                    p.cwd = v.nodes[f.file].path.clone(); ret = 0;
                } else { ret = -20; }
            } else { ret = -9; }
        }
        83 | 258 => { // mkdir / mkdirat
            let (dirfd, ptr) = if nr == 258 { (a[0] as i32 as i64, a[1]) } else { (0xffff_ffffi64, a[0]) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.lstat(&path) {
                Ok(_) => ret = -17,
                Err(_) => {
                    if v.is_lower_dir(&path_parent(&path)) || matches!(v.resolve(&path_parent(&path), true), Ok((_, KIND_DIR, _, _))) {
                        v.create_upper(&path, KIND_DIR, Vec::new(), 0o040755);
                        ret = 0;
                    } else { ret = -2; }
                }
            }
        }
        84 => { // rmdir
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&path, false) {
                Ok((rp, KIND_DIR, _, _)) => {
                    if rp == b"/" { ret = -16; }
                    else if v.readdir(&rp).map(|e| !e.is_empty()).unwrap_or(true) { ret = -39; }
                    else { v.remove_tree(&rp); ret = 0; }
                }
                Ok(_) => ret = -20,
                Err(e) => ret = e,
            }
        }
        87 | 263 => { // unlink / unlinkat
            let (dirfd, ptr, flags) = if nr == 263 { (a[0] as i32 as i64, a[1], a[2] as i32) } else { (0xffff_ffffi64, a[0], 0) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            let r = v.resolve(&path, false);
            match r {
                Ok((rp, kind, _, _)) => {
                    if flags & 0x200 != 0 { // AT_REMOVEDIR
                        if kind != KIND_DIR { ret = -20; }
                        else { v.remove_tree(&rp); ret = 0; }
                    } else if kind == KIND_DIR { ret = -21; }
                    else { v.remove_tree(&rp); ret = 0; }
                }
                Err(e) => ret = e,
            }
        }
        82 => { // rename
            let a_raw = gread_cstr(p, a[0], 256);
            let b_raw = gread_cstr(p, a[1], 256);
            let ap = match resolve_at(p, 0xffff_ffff, &a_raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let bp = match resolve_at(p, 0xffff_ffff, &b_raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&ap, false) {
                Ok((arp, kind, sz, mode)) => {
                    let i = if let Some(&i) = v.idx.get(&arp) { i } else { match v.node_for_lower(&arp, kind, sz) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } } };
                    let _ = v.materialise(i);
                    v.ensure_upper(i);
                    let data = v.nodes[i].data.clone();
                    let oldpath = v.nodes[i].path.clone();
                    v.remove_tree(&arp);
                    // Reuse the node at its new path.
                    let ni = v.create_upper(&bp, kind, data, mode);
                    v.nodes[ni].path = bp.clone();
                    // re-key idx (create_upper inserted bp -> ni; arp index stale if same node)
                    v.idx.insert(bp.clone(), ni);
                    let _ = oldpath;
                    ret = 0;
                }
                Err(e) => ret = e,
            }
        }
        88 => { // symlink(target, linkpath)
            let target = gread_cstr(p, a[0], 512);
            let raw = gread_cstr(p, a[1], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            if v.lstat(&path).is_ok() { ret = -17; }
            else { v.create_upper(&path, KIND_SYMLINK, target, 0o120777); ret = 0; }
        }
        76 => { // truncate(path, len)
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, 0xffff_ffff, &raw) { Some(x) => x, None => { ret = -2; return Some(ret); } };
            let v = vfs();
            match v.resolve(&path, true) {
                Ok((rp, KIND_FILE, sz, _)) => {
                    let i = match v.node_for_lower(&rp, KIND_FILE, sz) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                    let i = match v.upper_materialised(i) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                    let n = a[1] as usize;
                    v.nodes[i].data.resize(n, 0);
                    ret = 0;
                }
                Ok(_) => ret = -22,
                Err(e) => ret = e,
            }
        }
        77 => { // ftruncate(fd, len)
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(&fd).copied() {
                let v = vfs();
                let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(e) => { ret = e; return Some(ret); } };
                let n = a[1] as usize;
                if n > (8 << 20) { ret = -27; }
                else { v.nodes[i].data.resize(n, 0); ret = 0; }
            } else { ret = -9; }
        }
        217 => { // getdents64(fd, dirp, count)
            let fd = a[0] as i32; let dirp = a[1]; let count = (a[2] as usize).min(1 << 20);
            if let Some(f) = p.fds.get(&fd).copied() {
                let v = vfs();
                if !f.is_dir { ret = -20; }
                else {
                    let mut ents = v.readdir(&v.nodes[f.file].path.clone()).unwrap_or_default();
                    let mut buf = alloc::vec![0u8; count];
                    let mut off = f.pos;
                    let mut o = 0usize;
                    while off < ents.len() + 2 {
                        let (kind, name): (u8, Vec<u8>) = if off == 0 { (KIND_DIR, b".".to_vec()) }
                            else if off == 1 { (KIND_DIR, b"..".to_vec()) }
                            else if off - 2 < ents.len() { ents[off - 2].clone() }
                            else { break; };
                        let d_type = match kind { KIND_DIR => 4u8, KIND_SYMLINK => 10u8, _ => 8u8 };
                        let reclen = (19 + name.len() + 1 + 7) & !7;
                        if o + reclen > count { break; }
                        let e = &mut buf[o..o + reclen];
                        e[0..8].copy_from_slice(&((off + 1) as u64).to_le_bytes()); // d_ino
                        e[8..16].copy_from_slice(&((off + 1) as i64).to_le_bytes()); // d_off
                        e[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
                        e[18] = d_type;
                        e[19..19 + name.len()].copy_from_slice(&name);
                        e[19 + name.len()] = 0;
                        o += reclen;
                        off += 1;
                    }
                    if o > 0 { gwrite(p, dirp, &buf[..o]); }
                    if let Some(ff) = p.fds.get_mut(&fd) { ff.pos = off; }
                    ret = o as i64;
                }
            } else { ret = -9; }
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
                0x1001 => { // SET_GS: recorded; %gs: accesses are emulated on fault
                    p.gs_base = a[1];
                    ret = 0;
                }
                0x1004 => { // GET_GS
                    if a[1] != 0 { gwrite(p, a[1], &p.gs_base.to_le_bytes()); }
                    ret = 0;
                }
                _ => { ret = -22; }
            }
        }
        131 => { ret = 0; } // sigaltstack
        14 => { ret = 0; } // rt_sigprocmask (mask ignored: no blocking)
        13 => { // rt_sigaction(sig, act, oldact, sigsetsize)
            let sig = a[0] as u32; let act = a[1]; let old = a[2];
            if old != 0 {
                let mut b = [0u8; 32];
                let h = *p.sig_handler.get(&sig).unwrap_or(&0);
                b[0..8].copy_from_slice(&h.to_le_bytes());
                b[16..24].copy_from_slice(&p.sig_restorer.to_le_bytes());
                gwrite(p, old, &b);
            }
            if act != 0 {
                let mut b = [0u8; 32];
                gread(p, act, &mut b);
                let h = rd64(&b, 0);
                p.sig_handler.insert(sig, h);
                let rest = rd64(&b, 16);
                if rest != 0 { p.sig_restorer = rest; }
            }
            ret = 0;
        }
        200 | 234 => { // tkill / tgkill(tgid, tid, sig) -> queue
            let sig = if nr == 234 { a[2] as u32 } else { a[1] as u32 };
            if sig != 0 { p.sig_pending.push(sig); }
            ret = 0;
        }
        130 => { e::sleep(5); ret = -4; } // rt_sigsuspend
        34 => { ret = 0; } // pause
        62 => { // kill(pid, sig): self or own pid; threads of same process get it
            let sig = a[1] as u32;
            let target = a[0] as i64;
            if target == p.pid as i64 { if sig != 0 { p.sig_pending.push(sig); } ret = 0; } else { ret = -3; }
        }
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
                let v: u64 = if res == 3 { 64 * 1024 * 1024 } else if res == 7 { 1024 * 1024 } else { 0x7fff_ffff_ffff_ffff };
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
            let mut x: u64 = 0x9e3779b97f4a7c15u64 ^ p.tid as u64 ^ mono_ms();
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
            let is_fb_fd = p.fds.get(&(a[0] as i32)).map(|f| f.is_dev == 6).unwrap_or(false);
            let dev_fd = p.fds.get(&(a[0] as i32)).map(|f| f.is_dev).unwrap_or(0);
            if req == 0x541B { // FIONREAD: bytes available without blocking
                let f = p.fds.get(&(a[0] as i32)).copied();
                let mut avail: i32 = 0;
                if let Some(f) = f {
                    if f.is_dev == 7 {
                        if let Some(Some(u)) = unix_socks().get(f.file) { avail = u.rx.len() as i32; }
                    } else if let Some((id, _)) = fd_pipe_end(&f) {
                        if let Some(pi) = pipes().get(id) { avail = pi.buf.len() as i32; }
                    }
                }
                if a[2] != 0 { gwrite(p, a[2], &avail.to_le_bytes()); }
                ret = 0;
            } else if dev_fd == 9 || dev_fd == 10 {
                ret = evdev_ioctl(if dev_fd == 9 { 0u8 } else { 1u8 }, req, a[2], p);
            } else if is_fb_fd {
                match req {
                    0x4600 => { // FBIOGET_VSCREENINFO
                        let mut v = [0u8; 160]; fb_fill_var(&mut v); gwrite(p, a[2], &v); ret = 0;
                    }
                    0x4602 => { // FBIOGET_FSCREENINFO
                        let mut v = [0u8; 80]; fb_fill_fix(&mut v); gwrite(p, a[2], &v); ret = 0;
                    }
                    0x4601 | 0x4606 | 0x4611 => { ret = 0; } // FBIOPUT_VSCREENINFO / FBIOPAN_DISPLAY / FBIOBLANK
                    0x40044620 => { ret = 0; } // FBIO_WAITFORVSYNC
                    _ => { ret = -25; }
                }
            } else if a[0] <= 2 && is_tty_req {
                ret = -25; // ENOTTY
            } else {
                ret = 0;
            }
        }
        72 => { // fcntl(fd, cmd, arg)
            let fd = a[0] as i32; let cmd = a[1] as i32;
            match cmd {
                1 => { ret = p.fds.get(&fd).map(|f| if f.flags & 0x80000 != 0 { 1 } else { 0 }).unwrap_or(0); } // F_GETFD
                2 => { if let Some(f) = p.fds.get_mut(&fd) { if a[2] as u32 & 1 != 0 { f.flags |= 0x80000; } else { f.flags &= !0x80000; } } ret = 0; } // F_SETFD
                3 => { ret = p.fds.get(&fd).map(|f| (f.flags as i64) | 2).unwrap_or(0); } // F_GETFL
                4 => { if let Some(f) = p.fds.get_mut(&fd) { f.flags = (a[2] as u32) & 0x80800; } ret = 0; } // F_SETFL
                _ => { ret = 0; }
            }
        }
        202 => { // futex(uaddr, op, val, ...) — FUTEX_WAIT/WAKE handled in the outer loop
            let op = a[1] & 0x7f;
            let op = if op == 9 { 0 } else if op == 10 { 1 } else { op };
            if op == 0 {
                let mut b = [0u8; 4];
                gread(p, a[0], &mut b);
                let cur = u32::from_le_bytes(b);
                if cur != a[2] as u32 { ret = -11; } else { ret = i64::MIN; } // -EAGAIN or park
            } else if op == 1 {
                // FUTEX_WAKE: wake up to val waiters on uaddr (handled in outer loop).
                ret = -38;
            } else { ret = 0; }
        }
        15 => { // rt_sigreturn: restore the context saved on handler entry
            let mut r = [0u64; 10];
            let sp = w[R_RSP];
            let mut b = [0u8; 80];
            if sp != 0 && gread(p, sp, &mut b) >= 80 {
                for i in 0..10 { r[i] = rd64(&b, i * 8); }
                // layout: [rax, rdi, rsi, rdx, rcx, r8, r9, r10, r11, rip] ... rsp stored separately
                w[R_RIP] = r[9];
                w[R_RSP] = r[10.min(9)];
                ret = 0;
            }
            // if no frame: just return 0
            ret = 0;
        }
        56 => { // clone(flags, stack, ptid, ctid, tls) — fork-like handled in the
            // outer loop; this arm is only reached for the non-fork path.
            let _ = a;
            ret = -38;
        }
        57 | 58 | 435 => { // fork / vfork / clone3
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
            let mut envp_g: Vec<Vec<u8>> = Vec::new();
            if a[2] != 0 {
                for i in 0..128u64 {
                    let mut pb = [0u8; 8];
                    if gread(p, a[2] + i * 8, &mut pb) < 8 { break; }
                    let pp = rd64(&pb, 0);
                    if pp == 0 { break; }
                    envp_g.push(gread_cstr(p, pp, 1024));
                }
            }
            // Load the new image into the same process's VSpace: unmap all pages,
            // load ELF, build stack, restart the TCB at the new entry.
            match exec_into_env(p, &path, &argv, &envp_g) {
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
        41 => { // socket(domain, type, protocol)
            let domain = a[0] as i32; let ty = a[1] as i32; let _proto = a[2];
            if domain != 1 { ret = -97; } // AF_UNIX only -> EAFNOSUPPORT
            else {
                let nonblock = ty & 0x800 != 0;
                let cloexec = ty & 0x80000 != 0;
                let base_ty = ty & 0xf;
                if base_ty != 1 && base_ty != 2 && base_ty != 5 { ret = -94; } // STREAM / DGRAM / SEQPACKET
                else {
                    let sid = unix_new(0);
                    let fd = add_sock_fd(p, sid, (if nonblock { 0x800u32 } else { 0 }) | (if cloexec { 0x80000 } else { 0 }));
                    if nonblock || cloexec { let _ = (nonblock, cloexec); }
                    ret = fd as i64;
                }
            }
        }
        42 => { // connect(fd, addr, len)
            let fd = a[0] as i32; let addr = a[1]; let alen = a[2] as usize;
            if alen < 2 || alen > 110 { ret = -22; }
            else if unix_sock_fd(p, fd).is_none() { ret = -88; } // ENOTSOCK
            else {
                let mut sb = [0u8; 110];
                gread(p, addr, &mut sb[..alen]);
                let fam = u16::from_le_bytes([sb[0], sb[1]]);
                if fam != 1 { ret = -97; }
                else {
                    let path = sockaddr_path(&sb[..alen]);
                    let (sid, _) = unix_sock_fd(p, fd).unwrap();
                    if let Some(lid) = unix_find_listener(&path) {
                        // Create the server-side endpoint and queue it on the
                        // listener's accept backlog; link both ends.
                        let csid = unix_new(1);
                        let us = unix_socks();
                        let lpath = us.get(lid).and_then(|x| x.as_ref()).map(|l| l.path.clone()).unwrap_or_default();
                        let synth = us.get(lid).and_then(|x| x.as_ref()).map(|l| l.synth).unwrap_or(0);
                        if let Some(Some(cl)) = us.get_mut(sid) { cl.kind = 1; cl.peer = csid; cl.bound_path = lpath.clone(); cl.synth = synth; }
                        if let Some(Some(sv)) = us.get_mut(csid) { sv.kind = 1; sv.peer = sid; sv.listener = lid; sv.bound_path = lpath.clone(); sv.synth = synth; }
                        if let Some(Some(l)) = us.get_mut(lid) { l.pending.push(csid); }
                        mark_io_dirty();
                        ret = 0;
                    } else if !path.is_empty() && path[0] != 0 && vfs().lstat(&path).is_err() {
                        ret = -2; // ENOENT (pathname socket does not exist)
                    } else { ret = -111; } // ECONNREFUSED
                }
            }
        }
        43 | 288 => { // accept / accept4(fd, addr, addrlen[, flags])
            let fd = a[0] as i32; let addr = a[1]; let alenp = a[2];
            let (sid, _) = match unix_sock_fd(p, fd) { Some(x) => x, None => { ret = -88; return Some(ret); } };
            let us = unix_socks();
            let pending_pop = match us.get_mut(sid) { Some(Some(l)) if l.kind == 0 => l.pending.first().copied(), _ => None };
            match pending_pop {
                Some(peer_sid) => {
                    if let Some(Some(l)) = us.get_mut(sid) { l.pending.remove(0); }
                    mark_io_dirty();
                    let aflags = if nr == 288 { a[3] as u32 } else { 0 };
                    let mut fl = 0u32;
                    if aflags & 0x800 != 0 { fl |= 0x800; }       // SOCK_NONBLOCK
                    if aflags & 0x80000 != 0 { fl |= 0x80000; }   // SOCK_CLOEXEC
                    let nfd = add_sock_fd(p, peer_sid, fl);
                    if addr != 0 {
                        // write sockaddr_un { sa_family=AF_UNIX, path }
                        let mut sb = [0u8; 110];
                        sb[0] = 1; sb[1] = 0;
                        let path = us.get(peer_sid).and_then(|x| x.as_ref()).map(|u| u.bound_path.clone()).unwrap_or_default();
                        let pl = core::cmp::min(path.len(), 107);
                        sb[2..2+pl].copy_from_slice(&path[..pl]);
                        let mut l = [0u8; 4];
                        gread(p, alenp, &mut l);
                        let want = (u32::from_le_bytes(l) as usize).min(110);
                        gwrite(p, addr, &sb[..want]);
                        let newlen = (2 + path.len() + 1).min(110) as u32;
                        gwrite(p, alenp, &newlen.to_le_bytes());
                    }
                    ret = nfd as i64;
                }
                None => { ret = -11; } // EAGAIN (non-blocking accept; X servers poll EPOLLIN first)
            }
        }
        44 => { // sendto(fd, buf, len, flags, addr, addrlen) -> same as write/send
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            ret = proc_write(p, fd, ptr, len);
        }
        45 => { // recvfrom(fd, buf, len, flags, addr, addrlen)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            ret = proc_read(p, fd, ptr, len);
        }
        46 => { // sendmsg(fd, msg, flags) — data + SCM_RIGHTS fd passing
            let fd = a[0] as i32; let msgp = a[1];
            let mut hdr = [0u8; 56];
            if gread(p, msgp, &mut hdr) < 56 { ret = -14; }
            else {
                let iovp = rd64(&hdr, 16) as u64; let iovlen = rd64(&hdr, 24) as usize;
                let ctlp = rd64(&hdr, 32); let ctllen = rd64(&hdr, 40) as usize;
                let mut sent = 0i64;
                for i in 0..iovlen.min(64) {
                    let mut io = [0u8; 16];
                    if gread(p, iovp + (i * 16) as u64, &mut io) < 16 { break; }
                    let base = rd64(&io, 0); let l = rd64(&io, 8) as usize;
                    let r = proc_write(p, fd, base, l);
                    if r == i64::MIN && (a[2] & 0x40) != 0 { sent = -11; break; } // MSG_DONTWAIT
                    if r <= 0 { if sent == 0 { sent = r; } break; }
                    sent += r;
                    if (r as usize) < l { break; }
                }
                // SCM_RIGHTS: move the listed fds to the peer's rx_fds queue.
                if sent >= 0 && ctlp != 0 && ctllen >= 16 && ctllen <= 256 {
                    let mut cb = alloc::vec![0u8; ctllen];
                    gread(p, ctlp, &mut cb);
                    let mut off = 0usize;
                    while off + 16 <= ctllen {
                        let clen = rd64(&cb, off) as usize;
                        if clen < 16 || off + clen > ctllen { break; }
                        let level = i32::from_le_bytes([cb[off+8],cb[off+9],cb[off+10],cb[off+11]]);
                        let ctype = i32::from_le_bytes([cb[off+12],cb[off+13],cb[off+14],cb[off+15]]);
                        if level == 1 && ctype == 1 { // SOL_SOCKET, SCM_RIGHTS
                            let n = (clen - 16) / 4;
                            let peer = unix_sock_fd(p, fd).and_then(|(sid, _)| unix_socks().get(sid).and_then(|x| x.as_ref()).map(|u| u.peer));
                            if let Some(peer) = peer {
                                for k in 0..n {
                                    let fno = i32::from_le_bytes([cb[off+16+k*4],cb[off+17+k*4],cb[off+18+k*4],cb[off+19+k*4]]);
                                    if let Some(f) = p.fds.get(&fno).copied() {
                                        inc_pipe_end(&f);
                                        if let Some(Some(pu)) = unix_socks().get_mut(peer) { pu.rx_fds.push(f); }
                                    }
                                }
                            }
                        }
                        let step = (clen + 7) & !7;
                        if step == 0 { break; }
                        off += step;
                    }
                }
                ret = sent;
            }
        }
        47 => { // recvmsg(fd, msg, flags) — scatter + SCM_RIGHTS receive
            let fd = a[0] as i32; let msgp = a[1];
            let mut hdr = [0u8; 56];
            if gread(p, msgp, &mut hdr) < 56 { ret = -14; }
            else {
                let iovp = rd64(&hdr, 16) as u64; let iovlen = rd64(&hdr, 24) as usize;
                let ctlp = rd64(&hdr, 32); let ctllen = rd64(&hdr, 40) as usize;
                let mut got = 0i64;
                for i in 0..iovlen.min(64) {
                    let mut io = [0u8; 16];
                    if gread(p, iovp + (i * 16) as u64, &mut io) < 16 { break; }
                    let base = rd64(&io, 0); let l = rd64(&io, 8) as usize;
                    let r = proc_read(p, fd, base, l);
                    if r == i64::MIN && (a[2] & 0x40) != 0 { got = -11; break; } // MSG_DONTWAIT
                    if r <= 0 { if got == 0 { got = r; } break; }
                    got += r;
                    if (r as usize) < l { break; }
                }
                // Deliver pending SCM_RIGHTS fds (installed in this process).
                let mut newctl = [0u8; 8];
                let mut clen = 0usize;
                if got >= 0 && ctlp != 0 && ctllen >= 16 {
                    let sid = unix_sock_fd(p, fd).map(|(s, _)| s);
                    if let Some(sid) = sid {
                        let mut fds: Vec<Fd> = Vec::new();
                        if let Some(Some(u)) = unix_socks().get_mut(sid) {
                            let maxn = (ctllen - 16) / 4;
                            while fds.len() < maxn {
                                match u.rx_fds.pop() { Some(f) => fds.push(f), None => break }
                            }
                        }
                        if !fds.is_empty() {
                            let mut cbuf = alloc::vec![0u8; 16 + 4 * fds.len()];
                            let cl = (16 + 4 * fds.len()) as u64;
                            cbuf[0..8].copy_from_slice(&cl.to_le_bytes());
                            cbuf[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
                            cbuf[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
                            for (k, f) in fds.iter().enumerate() {
                                let mut nfd = 3i32;
                                while p.fds.contains_key(&nfd) { nfd += 1; }
                                p.fds.insert(nfd, *f);
                                cbuf[16 + k * 4..20 + k * 4].copy_from_slice(&nfd.to_le_bytes());
                            }
                            gwrite(p, ctlp, &cbuf);
                            clen = cbuf.len();
                        }
                    }
                }
                // msg_controllen @40, msg_flags @48
                let mut z = [0u8; 16];
                z[0..8].copy_from_slice(&(clen as u64).to_le_bytes());
                gwrite(p, msgp + 40, &z);
                ret = got;
            }
        }
        48 => { // shutdown(fd, how)
            let fd = a[0] as i32;
            if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let us = unix_socks();
                let peer = match us.get(sid) { Some(Some(u)) => u.peer, _ => usize::MAX };
                if peer != usize::MAX {
                    if let Some(Some(pu)) = us.get_mut(peer) { pu.closed_peer = true; }
                }
                ret = 0;
            } else { ret = -88; }
        }
        49 => { // bind(fd, addr, len)
            let fd = a[0] as i32; let addr = a[1]; let alen = a[2] as usize;
            if alen < 2 || alen > 110 { ret = -22; }
            else if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let mut sb = [0u8; 110];
                gread(p, addr, &mut sb[..alen]);
                let fam = u16::from_le_bytes([sb[0], sb[1]]);
                if fam != 1 { ret = -97; }
                else {
                    let path = sockaddr_path(&sb[..alen]);
                    if path.is_empty() { ret = 0; }
                    else if unix_find_listener(&path).is_some() { ret = -98; } // EADDRINUSE
                    else {
                        if let Some(Some(u)) = unix_socks().get_mut(sid) { u.path = path.to_vec(); }
                        // A pathname socket appears in the filesystem namespace
                        // (clients poll for it with access()/stat()). Also bind
                        // the parent directory node so the path resolves.
                        let v = vfs();
                        if v.resolve(&path, false).is_err() {
                            if let Ok((_, KIND_DIR, _, _)) = v.resolve(&path_parent(&path), true) {
                                v.create_upper(&path, KIND_FILE, Vec::new(), 0o140755);
                            }
                        }
                        ret = 0;
                    }
                }
            } else { console(b"[lsrv] bind: bad fd\n"); ret = -88; }
        }
        50 => { // listen(fd, backlog)
            let fd = a[0] as i32;
            if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let us = unix_socks();
                if let Some(Some(u)) = us.get_mut(sid) {
                    if u.path.is_empty() { ret = -22; }
                    else {
                        u.kind = 0; u.listening = true; ret = 0;
                        // A listening pathname socket appears in the filesystem
                        // namespace (X clients poll for /tmp/.X11-unix/X0). Create
                        // it only at listen() so clients cannot race ahead of the
                        // listening state.
                        let path = u.path.clone();
                        if path[0] != 0 && path.len() < 108 {
                            vfs().create_upper(&path, KIND_FILE, Vec::new(), 0o140777);
                        }
                    }
                } else { ret = -88; }
            } else { ret = -88; }
        }
        51 => { // getsockname(fd, addr, alen)
            let fd = a[0] as i32; let addr = a[1]; let alenp = a[2];
            if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let us = unix_socks();
                let path = us.get(sid).and_then(|x| x.as_ref()).map(|u| u.path.clone()).unwrap_or_default();
                let mut sb = [0u8; 110];
                sb[0] = 1; sb[1] = 0;
                let pl = core::cmp::min(path.len(), 107);
                sb[2..2+pl].copy_from_slice(&path[..pl]);
                let mut l = [0u8; 4];
                gread(p, alenp, &mut l);
                let want = (u32::from_le_bytes(l) as usize).min(110);
                gwrite(p, addr, &sb[..want]);
                let newlen = (2 + path.len() + 1).min(110) as u32;
                gwrite(p, alenp, &newlen.to_le_bytes());
                ret = 0;
            } else { ret = -88; }
        }
        52 => { // getpeername(fd, addr, alen)
            let fd = a[0] as i32; let addr = a[1]; let alenp = a[2];
            if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let us = unix_socks();
                let path = us.get(sid).and_then(|x| x.as_ref()).map(|u| u.bound_path.clone()).unwrap_or_default();
                let mut sb = [0u8; 110];
                sb[0] = 1; sb[1] = 0;
                let pl = core::cmp::min(path.len(), 107);
                sb[2..2+pl].copy_from_slice(&path[..pl]);
                let mut l = [0u8; 4];
                gread(p, alenp, &mut l);
                let want = (u32::from_le_bytes(l) as usize).min(110);
                gwrite(p, addr, &sb[..want]);
                let newlen = (2 + path.len() + 1).min(110) as u32;
                gwrite(p, alenp, &newlen.to_le_bytes());
                ret = 0;
            } else { ret = -88; }
        }
        53 => { // socketpair(domain, type, protocol, sv)
            let domain = a[0] as i32; let ty = a[1] as i32; let svp = a[3];
            if domain != 1 { ret = -97; }
            else if (ty & 0xf) != 1 { ret = -94; }
            else {
                let a_id = unix_new(1); let b_id = unix_new(1);
                {
                    let us = unix_socks();
                    if let Some(Some(u)) = us.get_mut(a_id) { u.peer = b_id; }
                    if let Some(Some(u)) = us.get_mut(b_id) { u.peer = a_id; }
                }
                let fl = if ty & 0x800 != 0 { 0x800u32 } else { 0 }; let fa = add_sock_fd(p, a_id, fl); let fb = add_sock_fd(p, b_id, fl);
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&fa.to_le_bytes());
                b[4..8].copy_from_slice(&fb.to_le_bytes());
                gwrite(p, svp, &b);
                ret = 0;
            }
        }
        54 => { // setsockopt(fd, level, opt, val, len) — accept & ignore
            ret = 0;
        }
        55 => { // getsockopt(fd, level, opt, val, lenp)
            let fd = a[0] as i32; let _level = a[1] as i32; let opt = a[2] as i32; let val = a[3]; let lenp = a[4];
            if unix_sock_fd(p, fd).is_none() { ret = -88; }
            else {
                let mut l = [0u8; 4];
                gread(p, lenp, &mut l);
                let lv = u32::from_le_bytes(l) as usize;
                if opt == 17 { // SO_PEERCRED: struct ucred { pid, uid, gid }
                    let mut vb = [0u8; 12];
                    vb[0..4].copy_from_slice(&(p.pid as i32).to_le_bytes());
                    vb[4..8].copy_from_slice(&0i32.to_le_bytes());
                    vb[8..12].copy_from_slice(&0i32.to_le_bytes());
                    let want = core::cmp::min(lv, 12);
                    gwrite(p, val, &vb[..want]);
                    gwrite(p, lenp, &12u32.to_le_bytes());
                    ret = 0;
                } else {
                    let v: u32 = match opt {
                        3 => 1,        // SO_TYPE = SOCK_STREAM
                        4 => 0,        // SO_ERROR
                        7 | 8 => 212992, // SO_SNDBUF / SO_RCVBUF
                        30 => 0,       // SO_ACCEPTCONN
                        39 => 1,       // SO_DOMAIN = AF_UNIX
                        38 => 0,       // SO_PROTOCOL
                        _ => 0,
                    };
                    let want = core::cmp::min(lv, 4);
                    let vb = v.to_le_bytes();
                    gwrite(p, val, &vb[..want]);
                    gwrite(p, lenp, &4u32.to_le_bytes());
                    ret = 0;
                }
            }
        }
        137 | 138 => { // statfs / fstatfs
            let ptr = a[1];
            if ptr != 0 {
                let mut b = [0u8; 120];
                b[0..8].copy_from_slice(&0x0102_1994u64.to_le_bytes());
                b[8..16].copy_from_slice(&4096u64.to_le_bytes());
                b[16..24].copy_from_slice(&(1u64 << 16).to_le_bytes());
                b[24..32].copy_from_slice(&(1u64 << 16).to_le_bytes());
                b[32..40].copy_from_slice(&(1u64 << 16).to_le_bytes());
                b[40..48].copy_from_slice(&(1u64 << 16).to_le_bytes());
                b[56..64].copy_from_slice(&255u64.to_le_bytes());
                gwrite(p, ptr, &b);
            }
            ret = 0;
        }
        157 => { // prctl
            let opt = a[0] as i32;
            ret = match opt { 23 => 1, _ => 0 };
        }
        95 => { ret = 0o022; } // umask
        92 | 94 | 260 => { ret = 0; } // chown / lchown / fchownat: accept
        86 => { // link(oldpath, newpath)
            let oldraw = gread_cstr(p, a[0], 256); let newraw = gread_cstr(p, a[1], 256);
            let op = resolve_at(p, 0xffff_ffff, &oldraw); let np = resolve_at(p, 0xffff_ffff, &newraw);
            match (op, np) {
                (Some(op), Some(np)) => {
                    let v = vfs();
                    match v.resolve(&op, false) {
                        Ok((rp, kind, sz, mode)) => {
                            if v.lstat(&np).is_ok() { ret = -17; }
                            else {
                                let data = if kind == KIND_FILE { v.node_for_lower(&rp, kind, sz).ok().map(|i| { let _ = v.materialise(i); v.data_of(i).to_vec() }).unwrap_or_default() } else { Vec::new() };
                                v.create_upper(&np, kind, data, mode);
                                ret = 0;
                            }
                        }
                        Err(e) => ret = e,
                    }
                }
                _ => ret = -2,
            }
        }
        90 | 91 | 93 | 268 => { // chmod / fchmod / fchown / fchmodat: record the mode
            let v = vfs();
            if nr == 90 || nr == 268 {
                let (dirfd, ptr) = if nr == 268 { (a[0] as i32 as i64, a[1]) } else { (0xffff_ffffi64, a[0]) };
                let raw = gread_cstr(p, ptr, 256);
                if let Some(path) = resolve_at(p, dirfd, &raw) {
                    if let Ok((rp, kind, sz, _)) = v.resolve(&path, true) {
                        let i = if let Some(&i) = v.idx.get(&rp) { i } else if let Ok(i) = v.node_for_lower(&rp, kind, sz) { i } else { usize::MAX };
                        if i != usize::MAX { v.nodes[i].mode = (v.nodes[i].mode & 0o170000) | ((a[1] as u32) & 0o7777); }
                    }
                }
            } else if nr == 91 {
                let fd = a[0] as i32;
                if let Some(f) = p.fds.get(&fd).copied() {
                    if f.is_dev == 0 && f.file < v.nodes.len() { v.nodes[f.file].mode = (v.nodes[f.file].mode & 0o170000) | ((a[1] as u32) & 0o7777); }
                }
            }
            ret = 0;
        }
        118 => { for ptr in [a[0], a[1], a[2]] { if ptr != 0 { gwrite(p, ptr, &0u32.to_le_bytes()); } } ret = 0; } // getresuid
        120 => { for ptr in [a[0], a[1], a[2]] { if ptr != 0 { gwrite(p, ptr, &0u32.to_le_bytes()); } } ret = 0; } // getresgid
        115 => { ret = 0; } // getgroups
        111 | 121 | 112 | 109 => { ret = p.pid as i64; } // getpgrp/getpgid/setsid/setpgid
        36 => { // getitimer(which, curr)
            if a[1] != 0 { gwrite(p, a[1], &[0u8; 32]); }
            ret = 0;
        }
        38 => { // setitimer(which, new, old)
            let which = a[0] as i32;
            if a[2] != 0 { gwrite(p, a[2], &[0u8; 32]); }
            if which == 0 {
                let mut b = [0u8; 32];
                if a[1] != 0 { gread(p, a[1], &mut b); }
                let isec = i64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                let iusec = i64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]);
                let vsec = i64::from_le_bytes([b[16],b[17],b[18],b[19],b[20],b[21],b[22],b[23]]);
                let vusec = i64::from_le_bytes([b[24],b[25],b[26],b[27],b[28],b[29],b[30],b[31]]);
                let interval = (isec.max(0) as u64) * 1000 + (iusec.max(0) as u64) / 1000;
                let value = (vsec.max(0) as u64) * 1000 + (vusec.max(0) as u64) / 1000;
                p.itimer_interval = interval;
                p.itimer_next = if value == 0 { 0 } else { mono_ms() + value.max(1) };
            }
            ret = 0;
        }
        _ => { ret = -38; }
    }
    Some(ret)
}

/// execve into an existing Proc: unmap all pages, load the ELF, build stack.
fn exec_into(p: &mut Proc, path: &[u8], argv: &[Vec<u8>]) -> Result<(u64, u64), i64> {
    exec_into_env(p, path, argv, &[])
}
fn exec_into_env(p: &mut Proc, path: &[u8], argv: &[Vec<u8>], envp_g: &[Vec<u8>]) -> Result<(u64, u64), i64> {
    let real_prog = if !argv.is_empty() { argv[0].clone() } else { path.to_vec() };
    let which = find_executable(path).ok_or(-2i64)?;
    let mut elf: &[u8] = executable_slice(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    if args.is_empty() { args.push(path.to_vec()); }
    let mut elf_idx = which;
    let interp = elf_interp(elf);
    if !interp.is_empty() {
        let mut ipath = interp.clone();
        let mut idx = vfs_lookup_file(&ipath);
        if idx.is_none() {
            for cand in [b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice(),
                         b"/lib/ld-linux-x86-64.so.2".as_slice(),
                         b"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice()] {
                if let Some(i) = vfs_lookup_file(cand) { idx = Some(i); ipath = cand.to_vec(); break; }
            }
        }
        if let Some(i) = idx {
            let mut av: Vec<Vec<u8>> = Vec::new();
            av.push(ipath.clone());
            // Android's linker64 takes the program directly (no --library-path;
            // it reads ld.config.txt namespaces) and is normally invoked by the
            // kernel through PT_INTERP with argv[0] still naming the program.
            let is_android_linker = ipath.rsplit(|&c| c == b'/').next()
                .map(|b| b.starts_with(b"linker")).unwrap_or(false);
            if !is_android_linker {
                av.push(b"--library-path".to_vec());
                av.push(b"/lib/x86_64-linux-gnu".to_vec());
            }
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
    let mut envp = default_env(elf);
    // Guest-supplied environment (execve envp) overrides/extends the defaults:
    // a key present in the guest env replaces the same default key.
    for g in envp_g.iter() {
        if let Some(eq) = g.iter().position(|&c| c == b'=') {
            let key = &g[..=eq];
            envp.retain(|e| !(e.len() >= key.len() && &e[..key.len()] == key));
        }
        envp.push(g.clone());
    }
    let rsp = build_initial_stack(p, stack_top, &args, &envp, &auxv);
    p.argv0 = real_prog;
    p.cmdline = args.clone();    Ok((loaded.entry, rsp))
}

fn wregs_get_rax(p: &Proc) -> u64 { tf_load(p)[R_RAX] }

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

    // ---- VFS backend selection: easyos fs server (FsSession) or embedded ----
    let mut fs_ep: Option<u64> = None;
    for nm in [b"fs-open-send".as_slice(), b"fs-open".as_slice(), b"cube-rootfs".as_slice()] {
        if let Some(ep) = e::endpoint_named(nm) { fs_ep = Some(ep); break; }
    }
    let mut root_path: Vec<u8> = Vec::new();
    #[cfg(not(target_os = "linux"))]
    {
        for i in 0..e::startup_env_count() {
            let mut tmp = [0u8; 256];
            let n = e::startup_env(i, &mut tmp);
            let v = &tmp[..n];
            if v.starts_with(b"ZONE_FS_ROOT=") { root_path = v[13..].to_vec(); }
        }
    }
    {
        let mut chosen = false;
        if let Some(ep) = fs_ep {
            if let Some(c) = FsClient::open(ep, &root_path) {
                unsafe { VFS = Some(Vfs::new(Lower::Session(c), ROOTFS_FILES, ROOTFS_DIRS)); }
                console(b"[lsrv] vfs: fs server lower\n");
                chosen = true;
            }
        }
        if !chosen {
            unsafe { VFS = Some(Vfs::new(Lower::Embedded(BTreeMap::new()), ROOTFS_FILES, ROOTFS_DIRS)); }
            console(b"[lsrv] vfs: embedded lower\n");
        }
    }
    // Embedded fast-path library (LD_PRELOAD): only useful for glibc guests and
    // only where the rootfs actually has the target directory (after resolving
    // symlinks such as /lib -> usr/lib). Foreign images (musl, static) skip it.
    let mut session_lower = false;
    if let Some(v) = unsafe { VFS.as_ref() } { if let Lower::Session(_) = v.lower { session_lower = true; } }
    if !FASTLIB_ELF.is_empty() && !session_lower {
        let dir = path_parent(FASTLIB_GUEST_PATH);
        let have_dir = matches!(vfs().resolve(&dir, true), Ok((_, KIND_DIR, _, _)));
        if have_dir {
            let rp = norm_path(b"/", FASTLIB_GUEST_PATH);
            let mut final_path = rp.clone();
            if let Ok((rdir, KIND_DIR, _, _)) = vfs().resolve(&dir, true) {
                final_path = path_join(&rdir, b"libeasyfast.so");
            }
            vfs().create_upper(&final_path, KIND_FILE, FASTLIB_ELF.to_vec(), 0o100755);
        } else {
            unsafe { NO_FASTLIB = true; }
        }
    } else if session_lower {
        unsafe { NO_FASTLIB = true; }
    }

    // ---- initial argv/env ----
    // Sources, in order of preference:
    //   1. /etc/cube/cmd + /etc/cube/env in the container rootfs (run config from
    //      easy-cube; NUL-separated entries);
    //   2. the startup page argv/env when the parent launched us with a real
    //      command (not the generic zonemgr ["zone-svc", <name>] stub);
    //   3. the compile-time INIT_ARGV/INIT_PROG (single-binary benchmark path).
    let mut argv: Vec<Vec<u8>> = Vec::new();
    let mut ev: Vec<Vec<u8>> = Vec::new();
    let mut have_cube_cfg = false;
    // A startup page argv with more than the generic zone stub is an explicit
    // per-container command (cube_rs runtime `run`): it takes precedence over the
    // image's default command stored in /etc/cube/cmd.
    #[cfg(not(target_os = "linux"))]
    let mut startup_argv_v: Vec<Vec<u8>> = Vec::new();
    #[cfg(not(target_os = "linux"))]
    {
        for i in 0..e::startup_arg_count() {
            let mut tmp = [0u8; 512];
            let n = e::startup_argv(i, &mut tmp);
            if n > 0 { startup_argv_v.push(tmp[..n].to_vec()); }
        }
        let zone_stub = startup_argv_v.len() == 2
            && (startup_argv_v[0] == b"zone-svc" || startup_argv_v[0] == b"linuxserver")
            && startup_argv_v[1] == b"linuxserver";
        if startup_argv_v.len() == 1 && startup_argv_v[0] == b"linuxserver" { startup_argv_v.clear(); }
        if zone_stub { startup_argv_v.clear(); }
        if !startup_argv_v.is_empty() { argv = startup_argv_v.clone(); }
    }
    if let Some(i) = vfs_lookup_file(b"/etc/cube/cmd") {
        let v = vfs();
        if v.is_lazy(i) { let _ = v.materialise(i); }
        let mut cur = Vec::new();
        let mut cfg_argv: Vec<Vec<u8>> = Vec::new();
        for &c in v.data_of(i) {
            if c == 0 { if !cur.is_empty() { cfg_argv.push(core::mem::take(&mut cur)); } } else { cur.push(c); }
        }
        if !cur.is_empty() { cfg_argv.push(cur); }
        if argv.is_empty() { argv = cfg_argv.clone(); }
        have_cube_cfg = !cfg_argv.is_empty();
    }
    if let Some(i) = vfs_lookup_file(b"/etc/cube/env") {
        let v = vfs();
        if v.is_lazy(i) { let _ = v.materialise(i); }
        let mut cur = Vec::new();
        for &c in v.data_of(i) {
            if c == 0 { if !cur.is_empty() { ev.push(core::mem::take(&mut cur)); } } else { cur.push(c); }
        }
        if !cur.is_empty() { ev.push(cur); }
    }
    #[cfg(not(target_os = "linux"))]
    if true {
        if ev.is_empty() {
            for i in 0..e::startup_env_count() {
                let mut tmp = [0u8; 512];
                let n = e::startup_env(i, &mut tmp);
                if n > 0 {
                    let v = tmp[..n].to_vec();
                    // Internal zone plumbing is not part of the guest environment.
                    if v.starts_with(b"ZONE_FS_ROOT=") { continue; }
                    // CUBE_REQ_CAPS / CUBE_QUOTA_MEM / CUBE_NAME are orchestrator
                    // metadata; keep them visible to the container's processes.
                    if v.starts_with(b"ZONE_LOCAL_PORT=") || v.starts_with(b"ZONE_NET_PORT=") { continue; }
                    if v.starts_with(b"ZONE_NAME=") {
                        let mut e = b"EASYOS_ZONE=".to_vec(); e.extend_from_slice(&v[10..]); ev.push(e); continue;
                    }
                    ev.push(v);
                }
            }
        }
    }
    // Build-config argv override (LSRV_CMD): wins over /etc/cube/cmd and the
    // startup page. Used for `container run <image> -- <argv>` style tests and
    // the single-guest benchmark path.
    if !INIT_CMD.is_empty() {
        argv.clear();
        for part in INIT_CMD.split(|&c| c == 0) {
            if !part.is_empty() { argv.push(part.to_vec()); }
        }
    }
    if argv.is_empty() && !INIT_ARGV.is_empty() {
        for part in INIT_ARGV.split(|&c| c == 0) {
            if !part.is_empty() { argv.push(part.to_vec()); }
        }
    }
    let mut prog: Vec<u8> = if !argv.is_empty() { argv[0].clone() } else { INIT_PROG.to_vec() };
    // The benchmark path passes the guest ELF separately (INIT_GUEST_ELF) and
    // INIT_ARGV[0] is only argv[0]; the image path is INIT_PROG.
    if INIT_CMD.is_empty() && !INIT_GUEST_ELF.is_empty() && !INIT_ARGV.is_empty() {
        // Single-guest benchmark build: the ELF is INIT_GUEST_ELF and INIT_PROG
        // names the path it should appear as.
        prog = INIT_PROG.to_vec();
    }
    // OCI configs often use a bare command name (e.g. ["sh"]): resolve it with
    // PATH from the environment (or the default) against the VFS.
    if !prog.is_empty() && !prog.contains(&b'/') {
        let mut path_val: Vec<u8> = Vec::new();
        for e in ev.iter() {
            if e.starts_with(b"PATH=") { path_val = e[5..].to_vec(); }
        }
        if path_val.is_empty() { path_val = b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_vec(); }
        for dir in path_val.split(|&c| c == b':') {
            if dir.is_empty() { continue; }
            let cand = path_join(dir, &prog);
            if vfs_lookup_file(&cand).is_some() { prog = cand; break; }
        }
    }
    if INIT_CMD.is_empty() && INIT_ARGV.is_empty() && INIT_GUEST_ELF.is_empty() && argv.is_empty() {
        prog = INIT_PROG.to_vec();
    }
    if argv.is_empty() { argv.push(prog.clone()); }
    // Working directory from the run config (/etc/cube/workdir), if any.
    let mut initial_cwd: Vec<u8> = b"/".to_vec();
    if let Some(i) = vfs_lookup_file(b"/etc/cube/workdir") {
        let v = vfs();
        if v.is_lazy(i) { let _ = v.materialise(i); }
        let d = v.data_of(i).to_vec();
        let d: Vec<u8> = d.into_iter().take_while(|&c| c != 0 && c != b'\n').collect();
        if !d.is_empty() { initial_cwd = norm_path(b"/", &d); }
    }
    unsafe { STARTUP_ENV = Some(ev.clone()); }
    fb_init(&ev);
    input_init();
    logd_init();
    {
        let (w, h) = match fb_dev() { Some(f) => (f.w, f.h), None => (64, 48) };
        vfs_sysfs_init(w, h);
    }
    for v in ev.iter() {
        if v == b"LSRV_STATS=1" { unsafe { STAT_ON = true; } }
        if v.starts_with(b"LSRV_TRACE_PID=") {
            let mut x = 0u64;
            for &c in &v[15..] { if c.is_ascii_digit() { x = x * 10 + (c - b'0') as u64; } }
            unsafe { ST_TRACE_PID = x; }
        }
    }
    let mut procs: Vec<Proc> = Vec::new();
    let mut init = match spawn_exec(&prog, &argv) {
        Some(p) => p,
        None => { console(b"[lsrv] spawn init fail\n"); e::exit(2) }
    };
    init.parent_pid = 0;
    init.cwd = initial_cwd;
    procs.push(init);

    // Next fault-endpoint message: either received by recvv (initial event,
    // fault, exit, fork) or already delivered by the previous reply_recv_regs
    // (the syscall fast path combines register write-back + reply + next recv).
    let mut w = [0u64; 9];
    let mut n = 0usize;
    let mut have_msg = false;
    unsafe { ST_T0_NS = mono_ns(); }
    loop {
        if procs.iter().all(|p| p.exited) { break; }
        if stats_enabled() { dump_procs(&procs); }
        // Wait for the next guest event on the fault endpoint. Every delegated
        // syscall / fault arrives as a one-shot Call: words [kind, addr, rip,
        // err] (kind 1=VM fault, 2=user exception, 3=delegated syscall) and the
        // faulting task's tid as the message badge (seL4 fault endpoint).
        if !have_msg {
            // Poll only when a parked task has a finite timer deadline or an
            // external input source (evdev/timerfd/signalfd/eventfd) that cannot
            // wake us through a guest syscall. Infinite-timeout waiters are
            // woken by wake_* after each guest syscall, so with none of those we
            // can block in recvv (no kernel-trap polling while the guest runs).
            let has_epoll = procs.iter().any(|p| !p.exited && (
                p.pending_sleep.is_some()
                || p.itimer_next != 0
                || p.pending_epoll.map(|(_, _, _, to, dl, _)| to >= 0 && dl != u64::MAX).unwrap_or(false)
                || p.pending_poll.map(|(_, _, _, dl, _)| dl != u64::MAX).unwrap_or(false)
                || p.pending_pipe.map(|(fd, _, _, _)| p.fds.get(&fd).map(|f| f.is_dev == 9 || f.is_dev == 10 || f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13).unwrap_or(false)).unwrap_or(false)            ));
            if has_epoll {
                let mut idle = 0u32;
                let mut last_chk_ms = u64::MAX;
                let tw0 = if stats_enabled() { mono_ns() } else { 0 };
                loop {
                    n = e::recvv_nb(ep_id, &mut w[..8]);
                    if n != 0 && n != usize::MAX { break; }
                    if procs.iter().all(|p| p.exited) { break; }
                    // A parked task can only become woken by a timer deadline or
                    // an fd becoming ready. Timers tick at 10 ms (clock page
                    // resolution), so re-scanning every spin just burns CPU and
                    // allocates per-waiter epoll snapshots; check once per ms.
                    let now = mono_ms();
                    if now != last_chk_ms {
                        last_chk_ms = now;
                        let woke = wake_epoll_waiters(&mut procs) | wake_sleepers(&mut procs) | wake_pipe_waiters(&mut procs);
                        if woke { continue; }
                    }
                    // No guest message pending: yield immediately so the guest
                    // tasks (same CPU as the server) get the CPU instead of
                    // competing with a server spin loop. The next guest syscall
                    // wakes us via the fault endpoint.
                    idle += 1;
                    unsafe { ST_SPIN += 1; }
                    if idle % 4 == 0 { unsafe { ST_SLEEP += 1; } e::sleep(1); } else { unsafe { ST_YIELD += 1; } e::yield_now(); }
                }
                if stats_enabled() { unsafe { ST_WAIT_NS += mono_ns().saturating_sub(tw0); } }
            } else {
                let tw0 = if stats_enabled() { mono_ns() } else { 0 };
                n = e::recvv(ep_id, &mut w[..8]);
                if stats_enabled() { unsafe { ST_WAIT_NS += mono_ns().saturating_sub(tw0); } }
            }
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

        if stats_enabled() {
            if procs[pi].first_sys_ms == 0 { procs[pi].first_sys_ms = mono_ms().max(1); }
            procs[pi].last_sys_ms = mono_ms();
            unsafe { if kind == e::FAULT_SYSCALL { ST_SYSCALL += 1; } else { ST_FAULT += 1; } }
            if kind == e::FAULT_SYSCALL {
                let nr0 = wregs_get_rax(&procs[pi]);
                stats_nr(nr0);
                stats_pid(procs[pi].pid);
                unsafe {
                    if ST_LAST_NR.is_none() { ST_LAST_NR = Some(BTreeMap::new()); }
                    ST_LAST_NR.as_mut().unwrap().insert(procs[pi].pid, nr0);
                    if ST_LAST_NRS.is_none() { ST_LAST_NRS = Some(BTreeMap::new()); }
                    let r = ST_LAST_NRS.as_mut().unwrap().entry(procs[pi].pid).or_insert_with(Vec::new);
                    r.push(nr0); if r.len() > 8 { r.remove(0); }
                }
            }
        }
        // Reply to the current event and receive the next one in one syscall
        // (reply_recv_regs with no register write-back) when other guests are
        // still alive; otherwise a plain reply.
        if kind == e::FAULT_VM || kind == e::FAULT_USER {
            let faddr = w[1];
            let ferr_raw = w[3];
            // Qualify exception faults: bits 48..55 carry the signal number and
            // bits 32..47 the si_code (packed by base-linux's SIGSEGV handler;
            // easyos packs the same bits). A memory fault has err in bits 0..31.
            let fsig = ((ferr_raw >> 48) & 0xff) as u32;
            let ferr = ferr_raw & 0xffff_ffff;
            if fsig != 0 && (fsig != 11 || faddr == 0) {
                // Not a demand-page fault (SIGILL/SIGTRAP/SIGBUS/SIGFPE, or a
                // SIGSEGV without a qualifying address). Deliver as a fatal
                // signal to the process group.
                let code = -(fsig as i32);
                let t = procs[pi].tid;
                let _ = e::task_kill(t);
                procs[pi].exited = true;
                procs[pi].exit_code = code;
                let gpid = if procs[pi].is_thread { procs[pi].group_id } else { procs[pi].pid };
                let tids: Vec<usize> = procs.iter()
                    .filter(|p| p.pid == gpid || (p.is_thread && p.group_id == gpid))
                    .map(|p| p.tid).collect();
                for th in tids {
                    if let Some(i) = procs.iter().position(|p| p.tid == th && !p.exited) {
                        procs[i].exited = true; procs[i].exit_code = code;
                        let _ = e::task_kill(th);
                    }
                }
                if let Some(li) = procs.iter().position(|p| p.pid == gpid) {
                    destroy_proc_space(&mut procs[li]);
                    close_all_fds(&mut procs[li]);
                }
                wake_pipe_waiters(&mut procs);
                reap_waiters(&mut procs);
                continue;
            }
            let page = faddr & !0xfff;
            let is_write = ferr & 2 != 0;
            let tf0 = if stats_enabled() { mono_ns() } else { 0 };
            let mut ok = handle_fault(&mut procs[pi], page, is_write);
            if !ok && procs[pi].gs_base != 0 {
                // easyos pins GS to the kernel per-CPU area; service the %gs:
                // access against the recorded per-thread GS base.
                let mut gw = tf_load(&procs[pi]);
                if gs_emulate(&mut procs[pi], &mut gw) {
                    tf_store(&procs[pi], &gw);
                    ok = true;
                }
            }
            if stats_enabled() { unsafe { ST_FAULT_NS += mono_ns().saturating_sub(tf0); } }            if !ok {
                let mut rw = tf_load(&procs[pi]);
                let fpc = rw[R_RIP];
                let frsp = rw[R_RSP];
                console(b"[lsrv] segv pid="); putn(procs[pi].pid); console(b" prog="); console(&procs[pi].argv0); console(b" addr="); hex(faddr); console(b" pc="); hex(fpc); console(b" rsp="); hex(frsp); console(b"\n");
                if procs[pi].is_thread {
                    // A fatal fault in a thread kills the whole thread group.
                    let gpid = procs[pi].group_id;
                    let tids: Vec<usize> = procs.iter().filter(|p| p.pid == gpid || (p.is_thread && p.group_id == gpid)).map(|p| p.tid).collect();
                    for t in tids {
                        if let Some(i) = procs.iter().position(|p| p.tid == t) {
                            clear_child_tid_and_wake(&mut procs, i);
                            procs[i].exited = true; procs[i].exit_code = -11;
                            let _ = e::task_kill(t);
                        }
                    }
                    if let Some(li) = procs.iter().position(|p| p.pid == gpid) {
                        destroy_proc_space(&mut procs[li]);
                        close_all_fds(&mut procs[li]);
                    }
                } else {
                    let _ = e::task_kill(procs[pi].tid);
                    procs[pi].exited = true;
                    procs[pi].exit_code = -11; // SIGSEGV-like
                    let tids: Vec<usize> = procs[pi].threads.clone();
                    for t in tids {
                        if let Some(i) = procs.iter().position(|p| p.tid == t && !p.exited) {
                            procs[i].exited = true; procs[i].exit_code = -11;
                            let _ = e::task_kill(t);
                        }
                    }
                    destroy_proc_space(&mut procs[pi]);
                    close_all_fds(&mut procs[pi]);
                }
                wake_pipe_waiters(&mut procs);
                reap_waiters(&mut procs);
                continue;
            }
            if procs.iter().any(|p| !p.exited) {
                if has_parked(&procs) { let _ = e::reply(0); continue; }
                let k = e::reply_recv_regs(ep_id, 0, &mut w, &[]);
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        if kind != e::FAULT_SYSCALL {
            if procs.iter().any(|p| !p.exited) {
                if has_parked(&procs) { let _ = e::reply(0); continue; }
                let k = e::reply_recv_regs(ep_id, 0, &mut w, &[]);
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        let ttf0 = if stats_enabled() { mono_ns() } else { 0 };
        let mut wregs = tf_load(&procs[pi]);
        if ttf0 != 0 { unsafe { ST_TF_NS += mono_ns().saturating_sub(ttf0); } }
        let nr = wregs[R_RAX];
        let a = [wregs[R_RDI], wregs[R_RSI], wregs[R_RDX], wregs[R_R10], wregs[R_R8], wregs[R_R9]];
        let ts0 = if stats_enabled() { mono_ns() } else { 0 };        let ret = do_syscall(&mut procs, pi, nr, a, &mut wregs);
        if stats_enabled() {
            let dt = mono_ns().saturating_sub(ts0);
            unsafe { ST_SYSCALL_NS += dt; if (nr as usize) < 512 { ST_NR_NS[nr as usize] += dt; } }
        }
        // Deliver a pending signal: if a handler is installed, push the return
        // state (rip/rsp) on the guest stack and jump to the handler. The
        // restorer is not executed (handler usually calls _exit or returns once);
        // default action for unhandled signals is ignored except SIGKILL.
        if !procs[pi].sig_pending.is_empty() {
            let sig = procs[pi].sig_pending.remove(0);
            if sig == 9 { procs[pi].exited = true; procs[pi].exit_code = -9; }
            else if let Some(&h) = procs[pi].sig_handler.get(&sig) {
                if h > 1 {
                    // Full sigframe: [rax,rdi,rsi,rdx,rcx,r8,r9,r10,r11,rflags,rsp,rip]
                    let mut frame = [0u8; 96];
                    let vals = [wregs[R_RAX], wregs[R_RDI], wregs[R_RSI], wregs[R_RDX],
                                wregs[R_RCX], wregs[R_R8], wregs[R_R9], wregs[R_R10],
                                wregs[R_R11], wregs[R_RFLAGS], wregs[R_RSP], wregs[R_RIP]];
                    for (i, v) in vals.iter().enumerate() { frame[i*8..i*8+8].copy_from_slice(&v.to_le_bytes()); }
                    let sp = (wregs[R_RSP] - 128) & !0xf;
                    gwrite(&mut procs[pi], sp, &frame);
                    // Return address at the top of the handler stack is the restorer
                    // (if set) so a plain `ret` from the handler runs rt_sigreturn.
                    let sp2 = sp - 8;
                    let rest = procs[pi].sig_restorer;
                    gwrite(&mut procs[pi], sp2, &rest.to_le_bytes());
                    wregs[R_RSP] = sp2;
                    wregs[R_RDI] = sig as u64;
                    wregs[R_RIP] = h;
                }
            }
        }
        if let Some(v) = ret {
            if v == i64::MIN && (nr == 35 || nr == 230) {
                let ms = if nr == 35 { a[0] } else { a[2] };
                let mut b = [0u8; 16];
                let mut total_ms = 0u64;
                if gread(&mut procs[pi], ms, &mut b) == 16 {
                    let sec = i64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                    let nsec = i64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]);
                    total_ms = (sec.max(0) as u64) * 1000 + (nsec.max(0) as u64) / 1_000_000;
                }
                match e::save_caller() {
                    Some(rc) => { procs[pi].pending_sleep = Some((mono_ms() + total_ms, rc)); }
                    None => { wregs[R_RAX] = (-11i64) as u64; tf_store(&procs[pi], &wregs); let _ = e::reply(0); }
                }
                if procs[pi].pending_sleep.is_some() { continue; }
                continue;
            }
            if v == i64::MIN && (nr == 7 || nr == 271) {
                // poll/ppoll with no ready fd: park until an fd becomes ready
                // or the timeout expires (wake_epoll_waiters handles both).
                let timeout: i64 = if nr == 7 { a[2] as i32 as i64 }
                    else if a[2] == 0 { -1 }
                    else {
                        let mut tb = [0u8; 16];
                        if gread(&mut procs[pi], a[2], &mut tb) == 16 {
                            let sec = i64::from_le_bytes([tb[0],tb[1],tb[2],tb[3],tb[4],tb[5],tb[6],tb[7]]);
                            let nsec = i64::from_le_bytes([tb[8],tb[9],tb[10],tb[11],tb[12],tb[13],tb[14],tb[15]]);
                            sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
                        } else { -1 }
                    };
                let deadline = if timeout < 0 { u64::MAX } else { mono_ms() + timeout as u64 };
                match e::save_caller() {
                    Some(rc) => {
                        procs[pi].pending_poll = Some((a[0], (a[1] as usize).min(256), timeout, deadline, rc));
                    }
                    None => {
                        wregs[R_RAX] = (-11i64) as u64;
                        tf_store(&procs[pi], &wregs);
                        let _ = e::reply(0);
                    }
                }
                if procs[pi].pending_poll.is_some() { continue; }
                continue;
            }
            if v == i64::MIN && (nr == 232 || nr == 281) {
                // epoll_wait with no ready fd: park the task; wake_epoll_waiters
                // resumes it when an fd becomes ready or the timeout expires.
                let timeout = a[3] as i32;
                let deadline = if timeout < 0 { u64::MAX } else { mono_ms() + timeout as u64 };
                match e::save_caller() {
                    Some(rc) => {
                        procs[pi].pending_epoll = Some((a[0] as i32, a[1], a[2] as usize, timeout, deadline, rc));
                    }
                    None => {
                        wregs[R_RAX] = (-11i64) as u64;
                        tf_store(&procs[pi], &wregs);
                        let _ = e::reply(0);
                    }
                }
                if procs[pi].pending_epoll.is_some() { continue; }
                continue;
            }
            if v == i64::MIN {
                // Blocking pipe read/write: park the task (save its one-shot
                // Reply cap; the waiter wakes it when the pipe has data/room).
                let ptr = a[1];
                let len = a[2] as usize;
                // write-family syscalls: write, writev, sendto, sendmsg
                let is_write = nr == 1 || nr == 20 || nr == 44 || nr == 46;
                match e::save_caller() {
                    Some(rc) => {
                        procs[pi].pending_pipe = Some((a[0] as i32, ptr, len, is_write));
                        procs[pi].pending_pipe_reply = Some(rc);
                        procs[pi].pending_pipe_nr = nr;
                        procs[pi].pending_pipe_args = a;
                    }
                    None => {
                        wregs[R_RAX] = (-11i64) as u64;
                        tf_store(&procs[pi], &wregs);
                        let _ = e::reply(0);
                    }
                }
                if procs.iter().any(|p| !p.exited) && procs[pi].pending_pipe.is_none() {
                    let nrx = e::reply_recv_regs(ep_id, 0, &mut w, &wregs[..TF_WORDS]);
                    if nrx == usize::MAX { continue; }
                    n = nrx; have_msg = true;
                } else if procs[pi].pending_pipe.is_none() {
                    let _ = e::reply(0);
                    continue;
                }
                continue;
            }
            wregs[R_RAX] = v as u64;
        }
        stats_dump(b"step");
        let twk0 = if stats_enabled() { mono_ns() } else { 0 };
        // A pipe/socket write or close may have unblocked readers/writers.
        // fd readiness can only change on I/O, close, or a timer signal, so
        // skip the (potentially large) epoll re-scan for unrelated syscalls
        // (mmap, futex, getpid, ... — the vast majority).
        // A read or write on a pipe/socket may change readiness on either
        // end (new data, freed buffer room for EPOLLOUT, HUP/EOF), so re-scan
        // waiters after any I/O-family syscall; unrelated syscalls (mmap,
        // futex, getpid, ...) skip the scan.
        let io_dirty = unsafe { let d = IO_DIRTY; IO_DIRTY = false; d };
        if io_dirty {
            let a0 = if stats_enabled() { mono_ns() } else { 0 };
            let _ = wake_pipe_waiters(&mut procs);
            if a0 != 0 { unsafe { ST_WK_PIPE_NS += mono_ns().saturating_sub(a0); } }
            let a1 = if stats_enabled() { mono_ns() } else { 0 };
            let _ = wake_epoll_waiters(&mut procs);
            if a1 != 0 { unsafe { ST_WK_EPOLL_NS += mono_ns().saturating_sub(a1); } }
        }
        let _ = wake_epoll_waiters(&mut procs);
        let _ = wake_sleepers(&mut procs);
        let _ = wake_binder_waiters(&mut procs);
        {
            let a2 = if stats_enabled() { mono_ns() } else { 0 };
            let _ = wake_sleepers(&mut procs);
            if a2 != 0 { unsafe { ST_WK_SLEEP_NS += mono_ns().saturating_sub(a2); } }
        }
        if twk0 != 0 { unsafe { ST_WAKE_NS += mono_ns().saturating_sub(twk0); } }        // One syscall: write the edited register context into the TCB, reply to
        // the guest, and block for the next fault-endpoint message (L4
        // reply_and_wait + seL4 ReplyRecv).
        let tsc0 = if stats_enabled() { mono_ns() } else { 0 };
        let has_evdev_waiter = procs.iter().any(|p| {
            p.pending_pipe.map(|(fd, _, _, _)| p.fds.get(&fd).map(|f| f.is_dev == 9 || f.is_dev == 10 || f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13).unwrap_or(false)).unwrap_or(false)
        });
        let parked_any = has_parked(&procs);
        if tsc0 != 0 { unsafe { ST_SCAN_NS += mono_ns().saturating_sub(tsc0); } }
        if has_evdev_waiter || parked_any {
            // At least one task is parked in epoll_wait/nanosleep/evdev read:
            // reply and return to the poll loop so readiness/timers are
            // re-checked (a blocking reply_recv_regs would never reach wakers).
            let tr0 = if stats_enabled() { mono_ns() } else { 0 };
            tf_store(&procs[pi], &wregs);
            let _ = e::reply(0);
            if tr0 != 0 { unsafe { ST_REPLY_NS += mono_ns().saturating_sub(tr0); } }
            continue;
        }
        let tr0 = if stats_enabled() { mono_ns() } else { 0 };
        let nrx = e::reply_recv_regs(ep_id, 0, &mut w, &wregs[..TF_WORDS]);
        if stats_enabled() { unsafe { ST_REPLY_NS += mono_ns().saturating_sub(tr0); } }

        if nrx == usize::MAX { continue; }
        n = nrx;
        have_msg = true;
    }
    console(b"[lsrv] all guests exited\n");
    // easy-cube builder hook: if a SharedRegion named `cube-upper` was granted,
    // serialize the writable overlay (files created/modified/deleted by the
    // container's commands) so the builder can commit it as a new image layer.
    #[cfg(not(target_os = "linux"))]
    if let Some(slot) = e::cap_slot_named(e::CAP_REGION, b"cube-upper").or_else(|| e::cap_slot_named(e::CAP_SHAREDPAGE, b"cube-upper")) {
        let pages = e::region_pages(slot);
        if let Some(va) = e::region_map(slot) {
            let out = e::slice_at_mut(va, (pages as usize) * 4096);
            let n = vfs().dump_upper(out);
            e::console_write(b"[lsrv] upper dumped "); putn(n as u64); e::console_write(b"\n");
        }
    }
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
        // Exited threads are not waitable children: their Proc entry shares the
        // leader's VSpace/pages/fds and must never go through
        // destroy_proc_space (that would tear down the live thread group's
        // address space while the leader is still running). Reap their entries
        // here first, without touching the shared space.
        let mut thread_dead: Vec<usize> = procs.iter().enumerate()
            .filter(|(_, p)| p.is_thread && p.exited).map(|(i, _)| i).collect();
        if !thread_dead.is_empty() {
            thread_dead.sort_unstable();
            thread_dead.reverse();
            for j in thread_dead {
                let t = procs.remove(j);
                let gpid = t.group_id;
                for p in procs.iter_mut() {
                    if p.pid == gpid && !p.is_thread {
                        p.threads.retain(|&tid| tid != t.tid);
                    }
                }
            }
        }
        let mut exited: Vec<(u64, u64, usize)> = Vec::new(); // (parent_pid, pid, idx)
        for (j, cp) in procs.iter().enumerate() {
            if cp.exited && !cp.is_thread { exited.push((cp.parent_pid, cp.pid, j)); }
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

/// Task exited: clear its clear_child_tid word (CLONE_CHILD_CLEARTID /
/// set_tid_address) and futex-wake waiters on it, so pthread_join returns.
fn clear_child_tid_and_wake(procs: &mut Vec<Proc>, idx: usize) {
    let addr = procs[idx].clear_child_tid;
    if stats_enabled() {
    }
    if addr == 0 { return; }
    procs[idx].clear_child_tid = 0;
    let z = 0u32.to_le_bytes();
    gwrite(&mut procs[idx], addr, &z);
    let my_gid = if procs[idx].is_thread { procs[idx].group_id } else { procs[idx].pid };
    for j in 0..procs.len() {
        if j == idx || procs[j].exited { continue; }
        let j_gid = if procs[j].is_thread { procs[j].group_id } else { procs[j].pid };
        if j_gid != my_gid { continue; }
        if let Some((wa, _exp, rc)) = procs[j].futex_wait {
            if wa == addr {
                procs[j].futex_wait = None;
                let mut tw = tf_load(&procs[j]);
                tw[R_RAX] = 0;
                tf_store(&procs[j], &tw);
                let _ = e::reply_cap(rc, 0);
            }
        }
    }
}

/// True when some guest task is parked (epoll/poll/nanosleep/evdev read) and
/// therefore needs the server's polling loop to run wakers rather than a
/// blocking reply_recv_regs (which would never observe timer deadlines).
fn has_parked(procs: &[Proc]) -> bool {
    procs.iter().any(|p| !p.exited && (
        p.pending_epoll.is_some() || p.pending_poll.is_some() || p.pending_sleep.is_some() || p.pending_binder.is_some() ||
        p.pending_pipe.map(|(fd, _, _, _)| p.fds.get(&fd).map(|f| f.is_dev >= 9 && f.is_dev <= 13).unwrap_or(false)).unwrap_or(false)
    ))
}

/// Resume tasks parked in nanosleep whose deadline passed (or with a pending
/// signal, which interrupts the sleep with -EINTR). Returns true if any woke.
fn wake_sleepers(procs: &mut Vec<Proc>) -> bool {
    if !procs.iter().any(|p| !p.exited && p.pending_sleep.is_some()) { return false; }
    let mut woke = false;
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (deadline, cap) = match procs[i].pending_sleep { Some(v) => v, None => continue };
        let now = mono_ms();
        let res = if !procs[i].sig_pending.is_empty() { Some(-4i64) } else if now >= deadline { Some(0i64) } else { None };
        if let Some(r) = res {
            procs[i].pending_sleep = None;
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = r as u64;
            tf_store(&procs[i], &w);
            let _ = e::reply_cap(cap, 0);
            woke = true;
        }
    }
    woke
}

/// Resume tasks parked in epoll_wait whose fds became ready or whose timeout
/// expired (or a signal is pending). Returns true if any waiter was resumed.
static mut EP_OUT: [u8; 12 * 64] = [0; 12 * 64];
/// Set whenever an operation changes the readiness of a pollable object (pipe
/// bytes / buffer room, socket rx / HUP / accept backlog, eventfd count, or a
/// close of such an fd). The main loop only re-scans epoll/poll waiters when
/// this is set, instead of after every read/write (most of which are regular
/// files and can never wake an epoll waiter).
static mut IO_DIRTY: bool = false;
#[inline]
fn mark_io_dirty() { unsafe { IO_DIRTY = true; } }
fn wake_epoll_waiters(procs: &mut Vec<Proc>) -> bool {
    // Fast path: most syscalls have no poll/epoll waiter at all.
    if !procs.iter().any(|p| !p.exited && (p.pending_epoll.is_some() || p.pending_poll.is_some())) {
        return false;
    }
    let mut woke = false;
    // poll/ppoll waiters: re-scan the pollfd array.
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (fds_ptr, nfds, _timeout, deadline, cap) = match procs[i].pending_poll { Some(v) => v, None => continue };
        let nfds = core::cmp::min(nfds, 128);
        let mut out = [0u8; 128 * 8];
        gread(&mut procs[i], fds_ptr, &mut out[..nfds * 8]);
        let mut ready = 0i64;
        for k in 0..nfds {
            let o = k * 8;
            let fd = i32::from_le_bytes([out[o],out[o+1],out[o+2],out[o+3]]);
            if fd < 0 { continue; }
            let events = u16::from_le_bytes([out[o+4],out[o+5]]);
            let mut rev = 0u16;
            if fd == 0 {
                if !stdin_buf().is_empty() && events & 1 != 0 { rev = 1; }
            } else {
                let r = fd_ready(&procs[i], fd, events as u32) as u16;
                rev = r & (events | 0x18);
            }
            out[o+6..o+8].copy_from_slice(&rev.to_le_bytes());
            if rev != 0 { ready += 1; }
        }
        let timed_out = deadline != u64::MAX && mono_ms() >= deadline;
        if ready > 0 || timed_out {
            if ready > 0 { gwrite(&mut procs[i], fds_ptr, &out[..nfds * 8]); }
            procs[i].pending_poll = None;
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = ready as u64;
            tf_store(&procs[i], &w);
            let _ = e::reply_cap(cap, 0);
            woke = true;
        }
    }
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (epfd, evp, maxev, _timeout, deadline, cap) = match procs[i].pending_epoll { Some(v) => v, None => continue };
        let epid = procs[i].fds.get(&epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
        let ep_ptr: *const Epoll = match epid.and_then(|id| epolls().get(id)).and_then(|e| e.as_ref()) {
            Some(e) => e as *const Epoll,
            None => continue,
        };
        let mut ready = 0i64;
        let nmax = core::cmp::min(maxev, 64);
        unsafe {
            for &(fd, ev, data) in (*ep_ptr).fds.iter() {
                if ready as usize >= nmax { break; }
                let rev = fd_ready(&procs[i], fd, ev);
                if rev != 0 {
                    let o = (ready as usize) * 12;
                    EP_OUT[o..o + 4].copy_from_slice(&rev.to_le_bytes());
                    EP_OUT[o + 4..o + 12].copy_from_slice(&data.to_le_bytes());
                    ready += 1;
                }
            }
        }
        let mut result: Option<i64> = None;
        if ready > 0 {
            if evp != 0 {
                let n = (ready as usize) * 12;
                let mut tmp = [0u8; 12 * 64];
                unsafe { tmp[..n].copy_from_slice(&EP_OUT[..n]); }
                gwrite(&mut procs[i], evp, &tmp[..n]);
            }
            result = Some(ready);
        } else if !procs[i].sig_pending.is_empty() {
            result = Some(-4);
        } else if procs[i].itimer_next != 0 && mono_ms() >= procs[i].itimer_next {
            procs[i].sig_pending.push(14);
            if procs[i].itimer_interval != 0 { procs[i].itimer_next = mono_ms() + procs[i].itimer_interval; }
            else { procs[i].itimer_next = 0; }
            result = Some(-4);
        } else if deadline != u64::MAX && mono_ms() >= deadline {
            result = Some(0);
        }
        if let Some(res) = result {
            procs[i].pending_epoll = None;
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = res as u64;
            tf_store(&procs[i], &w);
            let _ = e::reply_cap(cap, 0);
            woke = true;
        }
    }
    woke
}

/// Wake processes parked on a pipe read/write that can now proceed. Returns
/// true if any waiter was resumed.
fn wake_pipe_waiters(procs: &mut Vec<Proc>) -> bool {
    if !procs.iter().any(|p| !p.exited && p.pending_pipe.is_some()) { return false; }
    let mut woke = false;
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (fd, ptr, len, is_write) = match procs[i].pending_pipe { Some(v) => v, None => continue };
        let f = match procs[i].fds.get(&fd).copied() { Some(f) => f, None => {
            procs[i].pending_pipe = None;
            let cap = procs[i].pending_pipe_reply.take();
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = (-9i64) as u64;
            tf_store(&procs[i], &w);
            if let Some(c) = cap { let _ = e::reply_cap(c, 0); woke = true; }
            continue;
        } };
        // recvmsg/sendmsg need the full scatter/gather + cmsg handling: retry
        // the whole syscall (it returns i64::MIN again if still blocked).
        if procs[i].pending_pipe_nr == 46 || procs[i].pending_pipe_nr == 47 {
            let pnr = procs[i].pending_pipe_nr;
            let pargs = procs[i].pending_pipe_args;
            let mut dummy = [0u64; 52];
            let res = match do_syscall(procs, i, pnr, pargs, &mut dummy) { Some(r) => r, None => -38 };
            if res == i64::MIN { continue; }
            procs[i].pending_pipe = None;
            let cap = procs[i].pending_pipe_reply.take();
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = res as u64;
            tf_store(&procs[i], &w);
            if let Some(c) = cap { let _ = e::reply_cap(c, 0); woke = true; }
            continue;
        }
        // Sockets (is_dev 7) park on the same pending_pipe slot: retry the
        // read/write (proc_read/proc_write return i64::MIN if still blocked).
        if f.is_dev == 7 || f.is_dev == 9 || f.is_dev == 10 || f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13 || f.is_dev == 14 {
            let res = if is_write { proc_write(&mut procs[i], fd, ptr, len) } else { proc_read(&mut procs[i], fd, ptr, len) };
            if res == i64::MIN { continue; }
            procs[i].pending_pipe = None;
            let cap = procs[i].pending_pipe_reply.take();
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = res as u64;
            tf_store(&procs[i], &w);
            if let Some(c) = cap { let _ = e::reply_cap(c, 0); woke = true; }
            continue;
        }
        let (id, is_read) = match fd_pipe_end(&f) { Some(x) => x, None => {
            procs[i].pending_pipe = None;
            let cap = procs[i].pending_pipe_reply.take();
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = (-9i64) as u64;
            tf_store(&procs[i], &w);
            if let Some(c) = cap { let _ = e::reply_cap(c, 0); woke = true; }
            continue;
        } };
        let res = if is_read { pipe_read(id, ptr, len, &mut procs[i]) } else { pipe_write(id, ptr, len, &mut procs[i]) };
        if res == i64::MIN { continue; }
        procs[i].pending_pipe = None;
        let cap = procs[i].pending_pipe_reply.take();
        let mut w = tf_load(&procs[i]);
        w[R_RAX] = res as u64;
        tf_store(&procs[i], &w);
        if let Some(c) = cap { let _ = e::reply_cap(c, 0); woke = true; }
    }
    woke
}

/// Close pipe end references of a process that is exiting/exec'ing (so peers
/// see EOF / EPIPE) and wake any blocked peer.
fn release_proc_pipes(p: &mut Proc, procs: &mut Vec<Proc>) {
    // Collect only pipe fds so regular fds stay (exec keeps them; exit clears).
    let ids: Vec<i32> = p.fds.iter().filter(|(_, f)| fd_pipe_end(f).is_some()).map(|(&fd, _)| fd).collect();
    for fd in ids {
        if let Some(f) = p.fds.remove(&fd) { close_fd_entry(&f); }
    }
    wake_pipe_waiters(procs);
}

/// Resolve a guest page fault: lazily materialise a VMA page, or copy a
/// copy-on-write page. Returns false to kill the task (segfault).
/// Drop any materialised pages in [addr, addr+len) and clip VMAs (used when a
/// new mmap replaces an existing mapping, e.g. ld.so MAP_FIXED over a page
/// that was already faulted in as anonymous memory). Without this a stale
/// anon page would shadow the file-backed VMA forever.
fn unmap_range_pages(p: &mut Proc, addr: u64, len: u64) {
    let hbases: Vec<u64> = p.huge.keys().copied()
        .filter(|&hb| hb < addr + len && hb + 0x20_0000 > addr).collect();
    for hb in hbases {
        if hb >= addr && hb + 0x20_0000 <= addr + len {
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
    let victims: Vec<u64> = p.pages.keys().copied()
        .filter(|&va| va >= addr && va < addr + len).collect();
    for va in victims { remove_page(p, va); }
}

fn handle_fault(p: &mut Proc, page: u64, is_write: bool) -> bool {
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
        // Page is materialised but its PTE rights may be narrower than the
        // current VMA (mremap move, or mprotect widening). Widen the PTE.
        if is_write && vma.rights & P_WRITE != 0 {
            let _ = e::vspace_protect(p.vspace, page, vma.rights);
        }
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
            p.pages.insert(page, Page { slot: nslot, objid: 0, cow: false, fb: false, shm: false, fcache: false });
            return true;
        }
        // Already mapped and writable (or a read fault): re-execute.
        return true;
    }
    // Anonymous VMAs that fully cover a 2 MiB-aligned range get one huge Frame
    // (one fault for 512 pages). Otherwise fall through to the 4 KiB path.
    if try_map_huge(p, page, &vma) { return true; }
    // /dev/fb0 VMA: map the zone framebuffer SharedPage at this VA (zero-copy).
    if matches!(vma.backing, Backing::Fb) {
        if let Some(f) = fb_dev() {
            let idx = ((page - vma.start) / 0x1000) as usize;
            if idx < f.pages.len() && p.tid != 0 {
                if e::map_into(p.tid, f.pages[idx], page).is_some() {
                    p.pages.insert(page, Page { slot: f.pages[idx], objid: 0, cow: false, fb: true, shm: false, fcache: false });
                    return true;
                }
            }
        }
        return false;
    }
    // Lazy first touch: materialise a forward window of the VMA from the
    // faulting page in one trap. File-backed (rootfs) segments are dense and
    // read through at startup, so they get a much larger window than anonymous
    // mappings (which may be large and sparse, e.g. a 2 MiB heap or a mmap).
    // Forward-fault window. Read-only file pages come from the shared file
    // cache (cheap, shared across processes), so a moderate window is enough;
    // writable file segments are private copies, and eagerly copying 512 pages
    // (2 MiB) on the first data-segment fault wastes a lot of CPU on mostly
    // untouched .data/.bss pages, so keep it small.
    let win_pages: u64 = match vma.backing {
        Backing::Rootfs { .. } => if vma.rights & P_WRITE != 0 { 8 } else { 512 },
        Backing::Anon | Backing::Fb | Backing::Shm { .. } => 64,
    };
    if populate_window(p, page, win_pages, &vma) { return true; }
    // Single-page fallback if the windowed populator failed on the faulting
    // page (e.g. a 2 MiB huge page was split concurrently or allocation
    // pressure); retry just this page as a zero page.
    let hb = page & !(0x20_0000u64 - 1);
    if p.huge.contains_key(&hb) { let _ = split_huge_page(p, hb); }
    if let Some((slot, _)) = alloc_frame_zeroed() {
        if e::vspace_map_rights(p.vspace, slot, page, vma.rights) {
            p.pages.insert(page, Page { slot, objid: 0, cow: false, fb: false, shm: false, fcache: false });
            return true;
        }
        free_frame(slot, 0);
    }
    false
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
        let mut cached = [false; 64];
        let mut n = 0usize;
        let mut q = cur;
        while q < win_end && n < 64 {
            if p.pages.contains_key(&q) {
                // Already present: advance past it (a batch cannot span a hole
                // in the VA sequence because MAP_RANGE maps consecutive pages).
                if n == 0 { cur = q + 0x1000; q += 0x1000; continue; }
                break;
            }
            if let Some(cslot) = fcache_for_vma(vma, q) {
                va_list[n] = q; slots[n] = cslot; objs[n] = 0; cached[n] = true;
                n += 1; q += 0x1000;
                continue;
            }
            let full_page = match vma.backing {
                Backing::Rootfs { idx, vaddr, off, filesz } => {
                    if q >= vaddr && q + 0x1000 <= vaddr + filesz {
                        let fpos = off + (q - vaddr);
                        match idx {
                            Some(i) => fpos + 0x1000 <= vfs().size_of(i),
                            None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                        }
                    } else { false }
                }
                Backing::Anon | Backing::Fb | Backing::Shm { .. } => false,
            };
            let (slot, objid) = match if full_page { alloc_frame_uninit() } else { alloc_frame_zeroed() } {
                Some(x) => x,
                None => break,
            };
            va_list[n] = q; slots[n] = slot; objs[n] = objid; cached[n] = false;
            n += 1;
            q += 0x1000;
        }
        if n == 0 {
            if cur == page { return false; }
            break;
        }
        // Map the batch in one invoke (<=64 pages); fall back per page.
        if va_list[0] < 0x80_0000_0000 { for k in 0..n { prepare_low_va(p, va_list[k]); } }
        // Cached pages are shared read-only; writable private pages use VMA rights.
        let all_cached = cached[..n].iter().all(|&c| c);
        let any_cached = cached[..n].iter().any(|&c| c);
        let mut ok = 0usize;
        if !any_cached {
            let mapped = e::vspace_map_range(p.vspace, &slots[..n], va_list[0], vma.rights);
            if mapped == n as u64 {
                ok = n;
            } else {
                for k in 0..n {
                    if e::vspace_map_rights(p.vspace, slots[k], va_list[k], vma.rights) { ok = k + 1; } else { break; }
                }
            }
        } else if all_cached {
            let mapped = e::vspace_map_range(p.vspace, &slots[..n], va_list[0], vma.rights & !P_WRITE);
            if mapped == n as u64 {
                ok = n;
            } else {
                for k in 0..n {
                    if e::vspace_map_rights(p.vspace, slots[k], va_list[k], vma.rights & !P_WRITE) { ok = k + 1; } else { break; }
                }
            }
        } else {
            let mut all_ok = true;
            for k in 0..n {
                let r = if cached[k] { vma.rights & !P_WRITE } else { vma.rights };
                if !e::vspace_map_rights(p.vspace, slots[k], va_list[k], r) { all_ok = false; break; }
            }
            if all_ok { ok = n; }
        }
        // Copy contents and register the successfully mapped pages.
        for k in 0..ok {
            let va = va_list[k];
            if cached[k] {
                p.pages.insert(va, Page { slot: slots[k], objid: 0, cow: true, fb: false, shm: false, fcache: true });
                continue;
            }
            if let Backing::Rootfs { idx, vaddr, off, filesz } = vma.backing {
                let poff = va + 0x1000;
                let lo = core::cmp::max(va, vaddr);
                let hi = core::cmp::min(poff, vaddr + filesz);
                if hi > lo {
                    let fpos = (off + (lo - vaddr)) as usize;
                    let want = (hi - lo) as usize;
                    copy_node_chunk_to_frame(idx, fpos, want, slots[k], (lo - va) as usize);
                }
            }
            p.pages.insert(va, Page { slot: slots[k], objid: 0, cow: false, fb: false, shm: false, fcache: false });
        }
        // Release any frames that failed to map (or were never mapped).
        for k in ok..n { if !cached[k] { free_frame(slots[k], objs[k]); } }
        if ok < n { break; }
        cur = q;
    }
    // Success means the faulting page itself is now materialised (a later
    // window page may legitimately fail under memory pressure).
    p.pages.contains_key(&page)
}

/// Fork a process: new VSpace, share every materialised Frame copy-on-write,
/// Create a thread in the parent's VSpace (CLONE_VM): a new Proc entry that
/// shares the parent's pages/huge/vmas/fds/vspace (COW-free: direct sharing),
/// with a fresh TCB at the same RIP and the given stack/registers. Returns the
/// new tid.
fn do_clone_thread(parent: &mut Proc, tw: &[u64; 52], entry: u64, tls: u64) -> Option<Proc> {
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let tid = e::create_task_in_vspace(parent.vspace, entry, tw[R_RSP], 0)?;
    let mut t = Proc {
        pid, tid, vspace: parent.vspace, pages: parent.pages.clone_shallow(), huge: parent.huge.clone_shallow(),
        vmas: parent.vmas.clone_shallow(), brk_base: parent.brk_base, brk_cur: parent.brk_cur,
        mmap_next: parent.mmap_next, fs_base: if tls != 0 { tls } else { parent.fs_base }, gs_base: parent.gs_base, fds: parent.fds.clone_shallow(),
        exited: false, exit_code: 0, parent_pid: parent.pid, argv0: parent.argv0.clone(), cmdline: parent.cmdline.clone(),
        wait_for: None, wait_reply: None, vdso_base: parent.vdso_base, cwd: parent.cwd.clone(),
        pending_pipe: None, pending_pipe_reply: None, pending_pipe_nr: 0, pending_pipe_args: [0; 6],
        pending_epoll: None, pending_poll: None,
        pending_sleep: None,
        pending_binder: None,
        futex_wait: None, sig_saved: None,
        sig_pending: Vec::new(), sig_handler: parent.sig_handler.clone(), sig_restorer: parent.sig_restorer,
        threads: Vec::new(), is_thread: true, group_id: if parent.is_thread { parent.group_id } else { parent.pid },
        itimer_next: 0, itimer_interval: 0, clear_child_tid: 0, first_sys_ms: 0, last_sys_ms: 0,
    };
    // Threads share the leader's fd table (CLONE_FILES): no refcount change.
    // Wire the thread's TCB exactly like a process task: fault endpoint,
    // syscall delegation, TLS, then start it at the clone return point.
    let ep = unsafe { HANDLER_EP };
    if !e::set_fault_endpoint(tid, Some(ep)) { let _ = e::task_kill(tid); return None; }
    if !e::set_delegate(tid, true) { let _ = e::task_kill(tid); return None; }
    if t.fs_base != 0 { let _ = e::set_tls(tid, t.fs_base); }
    if e::write_regs(tid, &tw[..TF_WORDS]).is_none() { let _ = e::task_kill(tid); return None; }
    if !e::start_task(tid) { let _ = e::task_kill(tid); return None; }
    Some(t)
}

/// copy VMAs, create a TCB with the parent's full register state.
fn do_fork(parent: &mut Proc, parent_w: &[u64; 52], child_rsp: u64) -> Option<Proc> {
    let vspace = e::vspace_create()?;
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let mut child = Proc {
        pid, tid: 0, vspace, pages: Shared::new(BTreeMap::new()), huge: Shared::new(BTreeMap::new()), vmas: parent.vmas.clone(),
        brk_base: parent.brk_base, brk_cur: parent.brk_cur, mmap_next: parent.mmap_next,
        fs_base: parent.fs_base, gs_base: parent.gs_base, fds: parent.fds.clone(), exited: false, exit_code: 0,
        parent_pid: if parent.is_thread { parent.group_id } else { parent.pid }, argv0: parent.argv0.clone(), cmdline: parent.cmdline.clone(), wait_for: None, wait_reply: None, vdso_base: 0, cwd: parent.cwd.clone(),
        pending_pipe: None, pending_pipe_reply: None, pending_pipe_nr: 0, pending_pipe_args: [0; 6],
        pending_epoll: None,
        pending_poll: None,
        pending_sleep: None,
        pending_binder: None,
        futex_wait: None, sig_saved: None,
        sig_pending: Vec::new(), sig_handler: parent.sig_handler.clone(), sig_restorer: parent.sig_restorer,
        threads: Vec::new(), is_thread: false, group_id: 0,
        itimer_next: 0, itimer_interval: 0, clear_child_tid: 0, first_sys_ms: 0, last_sys_ms: 0,
    };
    for f in child.fds.values() { inc_pipe_end(f); }
    // COW fork: share the parent's materialised Frames read-only with the child.
    // /dev/fb0 pages are zone framebuffer SharedPages: they are NOT COW-shared
    // (writes must stay visible to the zone). Drop them from the COW set and let
    // the child fault them in via Backing::Fb / handle_fault.
    for (&va, pg) in parent.pages.iter() { let _ = (va, pg); }
    // (fb pages keep fb=true; see the mapping loop below)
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
        if pg0.fb || pg0.shm || pg0.fcache { i += 1; continue; } // re-mapped shared in the child below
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
            child.pages.insert(va, Page { slot: pg.slot, objid: oid, cow: np0, fb: false, shm: false, fcache: false });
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
    w[R_RSP] = child_rsp;

    // create the child TCB in the new VSpace, seed its register context, bind
    // the fault endpoint and start it.
    let tid = e::create_task_in_vspace(child.vspace, parent_w[R_RIP], child_rsp, 0)?;
    // Map the zone framebuffer SharedPages into the child VSpace (zero-copy
    // shared with the parent; /dev/fb0 is shared memory, not COW).
    for (&va, pg) in parent.pages.iter() {
        if pg.fb {
            if e::map_into(tid, pg.slot, va).is_some() {
                child.pages.insert(va, Page { slot: pg.slot, objid: 0, cow: false, fb: true, shm: false, fcache: false });
            }
            continue;
        }
        if pg.shm {
            // Shared-memory object mapping: both processes share the same
            // Frame writable (no COW break), exactly like two mmaps of the
            // same memfd.
            let r = vma_for(parent, va).map(|v| v.rights).unwrap_or(P_READ | P_WRITE | P_USER);
            if e::vspace_map_rights(tid, pg.slot, va, r) {
                child.pages.insert(va, Page { slot: pg.slot, objid: 0, cow: false, fb: false, shm: true, fcache: false });
            }
            continue;
        }
        if pg.fcache {
            // Shared read-only file-cache page: map the same Frame read-only
            // in the child (writes on either side break COW privately).
            let r = vma_for(parent, va).map(|v| v.rights & !P_WRITE).unwrap_or(P_READ | P_USER);
            if e::vspace_map_rights(tid, pg.slot, va, r) {
                child.pages.insert(va, Page { slot: pg.slot, objid: 0, cow: true, fb: false, shm: false, fcache: true });
            }
        }
    }
    child.tid = tid;
    if e::write_regs(tid, &w[..TF_WORDS]).is_none() { return None; }
    if !e::set_fault_endpoint(tid, Some(unsafe { HANDLER_EP })) { return None; }
    if !e::set_delegate(tid, true) { return None; }
    if child.fs_base != 0 { let _ = e::set_tls(tid, child.fs_base); }
    if !e::start_task(tid) { return None; }
    Some(child)
}

e::easy_entry!(main);
