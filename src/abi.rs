//! abi — linuxserver's seL4 mechanism layer.
//!
//! The server is a Linux-ABI kernel in ring 3: it owns guest VSpaces, TCBs and
//! Frame caps, receives guest syscalls/faults as fault-endpoint messages, and
//! manages per-process address spaces. This module is the thin, documented
//! boundary over `easyrt` / `easy-svc::caps` for those seL4 primitives.
//!
//! What lives here and why (see kernel issue #38):
//!   * full 18-word guest register context read/write (`TCB_ReadRegisters` /
//!     `TCB_WriteRegisters` with count 18, mostly in the IPC buffer);
//!   * fault-endpoint receive + deferred Reply (`save_caller`/`reply_cap`) and
//!     fault dispatch (`decode_msg`) — the server's whole event loop;
//!   * per-guest-VSpace Frame mapping with one dup cap per mapping and a
//!     VSpace/TCB/SC/CNode factory (`create_task_in_vspace`), because guest
//!     VSpaces and TCBs are created/destroyed per Linux process.
//! Everything else (startup page, service clients, heap growth, slot
//! allocation, frame/object retyping) comes directly from `easyrt::safe`,
//! `easy-svc` and `easy-alloc` — see `plat.rs` for the service clients.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use easyrt as rt;
use easy_svc::caps;

pub use easyrt::easy_entry;

// ---- legacy constants (bit layout of the old easyrt) ----
pub const CAP_READ: u8 = 1 << 0;
pub const CAP_WRITE: u8 = 1 << 1;
pub const CAP_GRANT: u8 = 1 << 2;
pub const CAP_SEND: u8 = 1 << 3;
pub const CAP_RECV: u8 = 1 << 4;
pub const CAP_EXEC: u8 = 1 << 5;
pub const CAP_SHAREDPAGE: u64 = 1;
pub const CAP_REGION: u64 = 3;
pub const CAP_NOTIFICATION: u64 = 4;
pub const CAP_DEVICE: u64 = 5;
pub const CAP_ENDPOINT: u64 = 0;

pub const FAULT_VM: u64 = 1;
pub const FAULT_USER: u64 = 2;
pub const FAULT_SYSCALL: u64 = 3;

pub const TASK_UNUSED: u8 = 0;
pub const TASK_RUNNABLE: u8 = 1;
pub const TASK_BLOCKED: u8 = 2;
pub const TASK_DEAD: u8 = 3;
pub const TASK_FAULTED: u8 = 4;

pub const FRAME_SIZE_4K: u64 = 4096;
pub const FRAME_SIZE_2M: u64 = 0x20_0000;

// Startup capability slot indices (order of REQUIRES in service.rs).
const CAP_FS_IDX: usize = 2;
const CAP_UNTYPED_IDX: usize = 3;
const CAP_DISPLAY_IDX: usize = 4;
const CAP_INPUT_IDX: usize = 5;
const CAP_NET_IDX: usize = 6;
const CAP_UNTYPED2_IDX: usize = 7;

// Fixed VAs in the server's own VSpace for coreland service frames.
const ARENA_VA: u64 = 0x7000_4000_0000;
const NET_FRAME_VA: u64 = 0x7000_5000_0000;

// Server VAs (distinct from image/stack/startup/bootinfo/clock and from the
// easy-svc FsClient frame at 0x7000_9000_0000).
// easy_alloc owns the 0x6000_0000_0000 window for its heap growth arenas;
// the server's own frame-mapping window starts well above it.
const SELF_VA_BASE: u64 = 0x7100_0000_0000;
const REGION_VA_BASE: u64 = 0x5000_0000_0000;
const GUEST_IPC_BUF_VA: u64 = 0x80_3000_0000;

#[derive(Clone, Copy)]
struct TaskRec {
    tid: u64,
    tcb: u64,
    sc: u64,
    cnode: u64,
    ipc_frame: u64,
    vspace: u64,
    fault_cap: u64,
    tls: u64,
}

struct RegionRec {
    va: u64,
    pages: u64,
    slots: Vec<u64>,
}

struct State {
    fs_ep: u64,
    display_ep: u64,
    input_ep: u64,
    net_ep: u64,
    ut: u64,
    /// All RAM untyped cap slots currently available to this server (the
    /// startup-granted ones plus child untypeds acquired from `memmgr`).
    ut_list: Vec<u64>,
    /// IF_MEMMGR endpoint cap slot (0 when no memmgr was granted).
    mem_ep: u64,
    // displayd arena
    fb_ready: bool,
    fb_head: usize,
    fb_w: u32,
    fb_h: u32,
    fb_bpp: u32,
    fb_buf: u8,
    fb_arena_slots: Vec<u64>,
    fb_arena_base: u64,
    fb_arena_len: u64,
    // netstack scratch frame
    net_frame: u64,
    net_frame_va: u64,
    tasks: Vec<TaskRec>,
    // (vspace_slot, va) -> (dup_cap_slot, source_frame_slot)
    vmaps: BTreeMap<(u64, u64), (u64, u64)>,
    // source frame slot -> (server VA, dup cap)
    self_maps: BTreeMap<u64, (u64, u64)>,
    /// Frame slots that were retyped as 2 MiB LargePage objects (so the
    /// server's self-map aligns them to 2 MiB and advances by the full size).
    huge_slots: BTreeMap<u64, bool>,
    self_va_next: u64,
    regions: BTreeMap<u64, RegionRec>,
    region_va_next: u64,
    region_tok_next: u64,
    reply_pool: Vec<u64>,
    cur_reply: u64,
    cur_badge: u64,
    cur_is_fault: bool,
    /// easyos P0-1: full register context from the last UnknownSyscall fault
    /// (seL4 SYSCALL_MSG_CTX order: RAX,RBX,RCX,RDX,RSI,RDI,RBP,R8..R15,
    /// FaultIP,SP,FLAGS on x86_64). Valid while `has_fault_regs` is set: the
    /// delegated syscall path reads it instead of TCB_ReadRegisters and writes
    /// it back through the fault reply instead of TCB_WriteRegisters.
    fault_regs: [u64; 18],
    has_fault_regs: bool,
    /// easyos P1-2: Notification cap slot bound to this server's TCB for the
    /// notification timer (0 = none/unavailable). Armed with the next parked
    /// deadline so the server blocks in SYS_RECV instead of polling.
    timer_ntfn: u64,
    /// Set when the last blocking recv was woken by the timer notification
    /// (badge == TIMER_BADGE) rather than by a fault-endpoint message.
    timer_woke: bool,
}

static mut STATE: Option<State> = None;

fn st() -> &'static mut State {
    unsafe {
        if STATE.is_none() {
            STATE = Some(State {
                fs_ep: 0, display_ep: 0, input_ep: 0, net_ep: 0, ut: 0, ut_list: Vec::new(), mem_ep: 0,
                fb_ready: false, fb_head: 0, fb_w: 0, fb_h: 0, fb_bpp: 0, fb_buf: 0,
                fb_arena_slots: Vec::new(), fb_arena_base: 0, fb_arena_len: 0,
                net_frame: 0, net_frame_va: 0,
                tasks: Vec::new(),
                vmaps: BTreeMap::new(),
                self_maps: BTreeMap::new(),
                huge_slots: BTreeMap::new(),
                self_va_next: SELF_VA_BASE,
                regions: BTreeMap::new(),
                region_va_next: REGION_VA_BASE,
                region_tok_next: 1,
                reply_pool: Vec::new(),
                cur_reply: 0, cur_badge: 0, cur_is_fault: false,
                fault_regs: [0; 18], has_fault_regs: false,
                timer_ntfn: 0, timer_woke: false,
            });
        }
        STATE.as_mut().unwrap()
    }
}

/// Capability-slot recycling.
///
/// `easy_svc::caps::alloc_slot` is a monotonic counter that never reuses a
/// deleted slot; the guest pager allocates one dup Frame cap per mapped page
/// and deletes it on unmap/exit, so a long-lived desktop session walks the
/// slot counter past the root CNode's radix (2^20 = 1M slots) and
/// CNode_Copy starts failing with FailedLookup. Keep a free list of deleted
/// slots and hand them out first.
static mut FREE_SLOTS: Option<Vec<u64>> = None;
fn free_slots() -> &'static mut Vec<u64> {
    unsafe { if FREE_SLOTS.is_none() { FREE_SLOTS = Some(Vec::new()); } FREE_SLOTS.as_mut().unwrap() }
}
/// Slot 128 is `easyrt::safe::RECV_SLOT`: easy-alloc (coreland) installs the
/// memmgr child-untyped capability there when growing the server heap. Keep it
/// free so the heap can grow (coreland's easy_svc::ipc::RECV_SLOT is 4095, but
/// the kernel's easyrt::safe::RECV_SLOT constant is still 128).
const RESERVED_HEAP_RECV_SLOT: u64 = 128;
pub fn slot_alloc() -> u64 {
    let fl = free_slots();
    while let Some(s) = fl.pop() {
        if s == easy_svc::ipc::RECV_SLOT || s == RESERVED_HEAP_RECV_SLOT { continue; }
        if unsafe { rt::debug_cap_identify(s) } == 0 { return s; }
    }
    loop {
        let s = unsafe { caps::alloc_slot() };
        if s == RESERVED_HEAP_RECV_SLOT { continue; }
        return s;
    }
}
/// Delete the capability in `slot` and return the slot to the free list.
pub fn slot_free(slot: u64) {
    if slot == 0 { return; }
    let _ = unsafe { rt::cnode_delete(slot, rt::ROOT_DEPTH as u64) };
    if slot == easy_svc::ipc::RECV_SLOT || slot == RESERVED_HEAP_RECV_SLOT { return; }
    // Slots below DYNAMIC_SLOT_BASE are the seL4 initial caps / init-granted
    // capabilities and must never be recycled.
    if slot < easy_svc::caps::DYNAMIC_SLOT_BASE { return; }
    let fl = free_slots();
    if fl.len() < 1 << 19 { fl.push(slot); }
}

/// Discover the startup-page capabilities granted by init.  Called once at
/// the top of main() before any other compat call.
pub fn compat_init() {
    let s = st();
    // init installs each declared requirement at CNode slot 16 + requires
    // index, regardless of whether an earlier grant was skipped.  The startup
    // page lists only the granted caps (compacted), so its indices are NOT
    // the manifest positions when a grant fails.  linuxserver's manifest
    // requires order (must match sys.ncl / cube manifest):
    //   0 own_ep, 1 own_reply, 2 fs(IF 2), 3 untyped(29), 4 displayd(IF 14),
    //   5 virtio-input(IF 9), 6 netstack(IF 4), 7 untyped(28), 8 untyped(28),
    //   9 memmgr(IF 21)
    // Identify each slot by its cap kind (4=endpoint, 8=reply, 2=untyped).
    let kind_at = |sl: u64| -> u64 { unsafe { rt::debug_cap_identify(sl) } };
    let ep_slot = |idx: u64| -> u64 {
        let sl = 16 + idx;
        if kind_at(sl) == 4 { sl } else { 0 }
    };
    let ut_slot_at = |idx: u64| -> u64 {
        let sl = 16 + idx;
        if kind_at(sl) == 2 { sl } else { 0 }
    };
    s.fs_ep = ep_slot(2);
    s.display_ep = ep_slot(4);
    s.input_ep = ep_slot(5);
    s.net_ep = ep_slot(6);
    let mem_slot = ep_slot(9);
    let ut_slot = ut_slot_at(3);
    let ut2_slot = ut_slot_at(7);
    let ut3_slot = ut_slot_at(8);
    unsafe {
        s.ut = if ut_slot != 0 { ut_slot } else { caps::boot_untyped() };
        s.mem_ep = mem_slot;
        // Collect every granted RAM untyped: the fixed slots above plus any
        // untyped found by scanning startup slots 16..=79 (covers MAX_CAPS=64
        // requirements), plus BootInfo's primary untyped.
        let mut list: Vec<u64> = Vec::new();
        let mut push = |u: u64| { if u != 0 && !list.contains(&u) { list.push(u); } };
        push(s.ut);
        push(ut2_slot);
        push(ut3_slot);
        for sl in 16u64..80 {
            if kind_at(sl) == 2 { push(sl); }
        }
        if let Some((_, _, ncaps)) = easy_svc::startup::header() {
            for i in 0..ncaps.min(easy_svc::startup::MAX_CAPS) {
                if let Some(sl) = easy_svc::startup::cap_slot(i) {
                    if sl != 0 && kind_at(sl) == 2 { push(sl); }
                }
            }
        }
        let (bl, bn) = caps::untyped_list();
        for i in 0..bn { push(bl[i].0); }
        s.ut_list = list;
    }
    // Enable `easy_alloc` heap growth through memmgr.  It adopts one untyped
    // for the explicit PageTable objects that back its heap mappings; hand it
    // the dedicated page-table untyped (requires[8] = slot 24), removed from
    // the raw pool so the two allocators never share a retype source.
    let pt_ut_slot = {
        let s = st();
        let mut pt = ut3_slot;
        if pt == 0 && s.ut_list.len() > 1 {
            if let Some(pos) = s.ut_list.iter().rposition(|&u| u != s.ut && u != 0) {
                pt = s.ut_list.remove(pos);
            }
        } else if pt != 0 {
            s.ut_list.retain(|&u| u != pt);
        }
        pt
    };
    easy_alloc::init_memmgr(mem_slot, pt_ut_slot);
    // Pre-grow the easy-alloc heap so the server starts with a few large
    // arenas: coreland memmgr caps leases at MAX_LEASES=128 while easy-alloc
    // requests one child untyped per growth chunk (64 KiB for small requests),
    // so on-demand growth from a 64 KiB arena would exhaust memmgr leases at
    // ~8 MiB.  Holding several 16 MiB buffers forces easy-alloc to map large
    // chunks (32 MiB each for a 512 MiB pool), then releasing them returns the
    // memory to the free list for the rest of the session.
    {
        // Configurable heap pre-grow (P2.1): LSRV_HEAP_MB (default 192 MiB).
        // The old hard-coded 192 MiB hurt small guests and exhausted leases on
        // big ones; the target is env-tunable and bounded by grow_bytes().
        let target_mb: u64 = {
            let mut v: u64 = 192;
            // env is on the startup page: search the startup env strings
            let mut i = 0usize;
            let mut buf = [0u8; 64];
            while i < 64 {
                let n = startup_env(i, &mut buf);
                if n == 0 { break; }
                let e = &buf[..n];
                if let Some(rest) = e.strip_prefix(b"LSRV_HEAP_MB=") {
                    let mut x: u64 = 0;
                    let mut ok = false;
                    for &c in rest { if c.is_ascii_digit() { x = x * 10 + (c - b'0') as u64; ok = true; } else { break; } }
                    if ok && x >= 16 { v = x; }
                    break;
                }
                i += 1;
            }
            v
        };
        let target = target_mb * 1024 * 1024;
        let mut hold: Vec<Vec<u8>> = Vec::new();
        for _ in 0..16 {
            if easy_alloc::grow_bytes() >= target as usize { break; }
            let mut v: Vec<u8> = Vec::new();
            if v.try_reserve_exact(16 * 1024 * 1024).is_err() { break; }
            hold.push(v);
        }
        drop(hold);
    }
    // init creates every child's root CNode with radix 12 (4096 slots). The
    // guest pager needs one live Frame cap per mapped guest page, and a full
    // desktop (Xorg + libraries + Xfce clients) maps far more than 4096 pages.
    // Replace our root CNode with a larger one we retype from our own RAM
    // untyped, moving every existing capability across and reconfiguring our
    // TCB's CSpace root (seL4 TCB_Configure). All CPtrs keep their slot indices.
    // Keep slot 128 free: easy-alloc (coreland) installs the memmgr
    // child-untyped cap at easyrt::safe::RECV_SLOT == 128 when growing the
    // server heap. easy-svc's slot allocator starts at 64 and would otherwise
    // hand out 128 for a Frame cap (observed: heap growth then fails and
    // linuxserver panics on a large desktop like enlightenment).
    unsafe { caps::bump_slot_allocator(129); }
    upgrade_root_cnode();
}

/// Build a larger root CNode (radix 14..16 = 16k..64k slots), copy every live
/// capability from the init-granted 4096-slot CNode into it, and install it as
/// this thread's CSpace root. Untyped caps that already have children cannot
/// be derived (CNode_Copy returns RevokeFirst), so they are moved after the
/// switch via a saved capability to the old root CNode.
fn upgrade_root_cnode() {
    let ut = ut();
    let big_slot = unsafe { slot_alloc() }; // big CNode object cap
    let g_slot = unsafe { slot_alloc() };   // guarded view of big (in old root)
    let h_slot = unsafe { slot_alloc() };   // saved old root cap (in big)
    let mut rbits = 0u64;
    // The guest pager keeps one dup Frame cap per mapped guest page (and
    // fcache pages are mapped into every process that loads the library), so
    // a full Xfce session needs ~250k+ live slots. Radix 20 (1M slots, 32 MiB
    // of CNode untyped memory, cte_t == 32 bytes) is the kernel maximum
    // (CapTable::init_in_place accepts bits <= 20).
    'outer: for &rb in &[20u64, 19, 18, 17, 16, 15, 14] {
        for &u in st().ut_list.iter() {
            if u == 0 { continue; }
            if unsafe { rt::untyped_retype(u, rt::OT_CAP_TABLE, rb, rt::SELF_CNODE, 0, 0, big_slot, 1) }.is_ok() {
                rbits = rb;
                break 'outer;
            }
        }
    }
    if rbits == 0 { return; }
    let guard_size = 64 - rbits;
    if unsafe {
        rt::cnode_mint(g_slot, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, big_slot,
                       rt::ROOT_DEPTH as u64, rt::CAP_ALL_RIGHTS, guard_size, rt::SELF_CNODE)
    }.is_err() { return; }
    let mut failed: Vec<u64> = Vec::new();
    // Scan the old root's 4096 slots (init grants radix 12). The old root cap
    // itself (slot 2) is installed below as a guarded view of the new CNode.
    for i in 0..4096u64 {
        if i == 2 { continue; }
        if unsafe { rt::debug_cap_identify(i) } == 0 { continue; }
        let r = unsafe {
            rt::cnode_copy(i, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, i,
                           rt::ROOT_DEPTH as u64, rt::CAP_ALL_RIGHTS, g_slot)
        };
        if r.is_err() { failed.push(i); }
    }
    if unsafe {
        rt::cnode_copy(h_slot, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, 2,
                       rt::ROOT_DEPTH as u64, rt::CAP_ALL_RIGHTS, g_slot)
    }.is_err() { return; }
    if unsafe {
        rt::cnode_mint(2, rt::ROOT_DEPTH as u64, g_slot, big_slot,
                       rt::ROOT_DEPTH as u64, rt::CAP_ALL_RIGHTS, guard_size, g_slot)
    }.is_err() { return; }
    let ipc_va = unsafe { rt::bootinfo_ipc_buffer() };
    if unsafe {
        rt::tcb_configure(rt::SELF_TCB, g_slot, guard_size, 3, 0, ipc_va, 10)
    }.is_err() { return; }
    for i in failed {
        let _ = unsafe {
            rt::cnode_move(i, rt::ROOT_DEPTH as u64, h_slot, i,
                           rt::ROOT_DEPTH as u64, rt::SELF_CNODE)
        };
    }
}

#[inline]
fn ut() -> u64 { st().ut }

// ---- console / time / misc ----
pub fn console_write(s: &[u8]) { rt::console_write(s); }
pub fn console_put(c: u8) { rt::console_put(c); }
/// No kernel exit syscall on bare metal: park the server instead of halting
/// the machine so the rest of the system (init, test harness) keeps running.
pub fn exit(_code: i64) -> ! {
    loop { unsafe { rt::yield_now(); } }
}
pub fn yield_now() { unsafe { rt::yield_now() } }
pub unsafe fn slice_at_mut(va: usize, len: usize) -> &'static mut [u8] {
    core::slice::from_raw_parts_mut(va as *mut u8, len)
}

pub fn counter_hz() -> u64 { rt::clock::counter_hz() }

pub fn clock_ns() -> u64 {
    // Design D (seL4-style user-space time): the kernel no longer maps a
    // shared clock page; time is the hardware counter (rdtsc / CNTVCT_EL0 /
    // rdtime) converted with the platform frequency (CTR_HZ startup env or
    // BootInfo X86_TSC_FREQ), as implemented by easyrt::clock.
    rt::clock::now_ns()
}

/// Legacy sleep in 100 Hz ticks (busy-yield until the clock advances).
pub fn sleep(ticks: u64) {
    let target = clock_ns().saturating_add(ticks.saturating_mul(10_000_000));
    while clock_ns() < target { unsafe { rt::yield_now() } }
}

// ---- startup page (easy_svc::startup) ----
/// argv without the service name that init prepends (service.rs / startup page
/// convention: argv[0] = service name, then manifest argv).
pub fn startup_arg_count() -> usize {
    match easy_svc::startup::header() { Some((a, _, _)) => a.saturating_sub(1), None => 0 }
}
pub fn startup_env_count() -> usize {
    match easy_svc::startup::header() { Some((_, e, _)) => e, None => 0 }
}
pub fn startup_argv(i: usize, dst: &mut [u8]) -> usize { easy_svc::startup::argv(i + 1, dst) }
pub fn startup_env(i: usize, dst: &mut [u8]) -> usize { easy_svc::startup::env(i, dst) }

// ---- service capability slots (startup page, see service.rs) ----
/// Startup-page cap by role index (order of REQUIRES in service.rs).
pub fn cap_role(idx: usize) -> Option<usize> {
    match easy_svc::startup::cap_slot(idx) {
        Some(s) if s != 0 => Some(s as usize),
        _ => None,
    }
}
pub fn endpoint_named(name: &[u8]) -> Option<u64> {
    let s = st();
    match name {
        b"fs-open-send" | b"fs-open" | b"fs-open-recv" | b"cube-rootfs" =>
            if s.fs_ep != 0 { Some(s.fs_ep) } else { None },
        _ => None,
    }
}
/// Frozen-launcher compatibility: no named SharedPages exist in the coreland
/// boot model (displayd arena Frames replace fb0-buf; inputs are polled on the
/// IF_INPUT endpoint). Always None; callers synthesize what they need.
pub fn cap_slot_named(_kind_tag: u64, _name: &[u8]) -> Option<usize> { None }
/// Synthetic object identity: cap slot (new ABI has no kernel object ids).
pub fn cap_objid(slot: usize) -> Option<u64> { Some(slot as u64) }
pub fn cap_delete(slot: usize) -> u64 {
    let vs = slot as u64;
    let t0 = if crate::stats_enabled_pub() { crate::mono_ns_pub() } else { 0 };
    // Delete the object cap first so a VSpace is destroyed in one
    // free_user_space pass; the per-mapping duplicate Frame caps are dropped
    // afterwards (their finalise then sees no live VSpace and skips the
    // per-page Page_Unmap/TLB shootdown).
    let _ = unsafe { slot_free(vs) };
    let t1 = if t0 != 0 { crate::mono_ns_pub() } else { 0 };
    let s = st();
    let keys: Vec<(u64, u64)> = s.vmaps.keys().filter(|&&(v, _)| v == vs).copied().collect();
    let nk = keys.len() as u64;
    for k in keys {
        if let Some((dup, _)) = s.vmaps.remove(&k) {
            unsafe { let _ = slot_free(dup); }
        }
    }
    let t2 = if t0 != 0 { crate::mono_ns_pub() } else { 0 };
    if t0 != 0 { crate::stats_capdel_add(t1.saturating_sub(t0), t2.saturating_sub(t1), nk); }
    1
}
pub fn create_endpoint(_rights: u8) -> Option<usize> {
    unsafe { create_any(rt::OT_ENDPOINT, 4).ok().map(|s| s as usize) }
}
pub fn create_shared_page(_rights: u8) -> Option<usize> {
    unsafe { create_frame_any().ok().map(|s| s as usize) }
}

/// easyos P1-2: create a Notification, mint it with the fixed timer badge and
/// bind it to this server's TCB (`TCB_BindNotification`). The kernel timer
/// (`SYS_EXT_NTFN_TIMEOUT`) then signals it with that badge, and a blocking
/// receive on any endpoint is cancelled and woken by the signal (seL4
/// sendSignal Idle + bound TCB BlockedOnReceive). Returns the cap slot.
pub const TIMER_BADGE: u64 = 0x5449_4d45_52; // "TIMER"
pub fn timer_notification_init() -> Option<usize> {
    unsafe {
        let slot = create_any(rt::OT_NOTIFICATION, 6).ok()?;
        // Give the cap all rights + the fixed timer badge so arm() (send
        // right) and bind (receive right) both succeed and the signal carries
        // TIMER_BADGE; cnode_mutate replaces the cap at the same slot.
        if rt::cnode_mutate(slot, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, slot,
                            rt::ROOT_DEPTH as u64, TIMER_BADGE, rt::SELF_CNODE).is_err() {
            let _ = slot_free(slot);
            return None;
        }
        if rt::tcb_bind_notification(rt::SELF_TCB, slot).is_err() {
            let _ = slot_free(slot);
            return None;
        }
        st().timer_ntfn = slot;
        Some(slot as usize)
    }
}
/// Arm the bound timer notification for `timeout_us` microseconds (0 = cancel).
pub fn timer_arm_us(timeout_us: u64) -> bool {
    let slot = st().timer_ntfn;
    if slot == 0 { return false; }
    unsafe { rt::ntfn_set_timeout(slot, timeout_us) == 0 }
}
/// True when the last blocking recvv() call was woken by the timer.
pub fn take_timer_woke() -> bool {
    let s = st();
    let v = s.timer_woke;
    s.timer_woke = false;
    v
}

// ---- coreland service clients (displayd / virtio-input / netstack) ----
/// One service Call via the shared easy-svc envelope: returns
/// `(reply_word, recv_cap_slot)` (the installed receive-slot cap when the
/// reply carried one).
pub fn svc_call(ep: u64, op: u64, words: &[u64], caps: &[u64]) -> (u64, u64) {
    if ep == 0 { return (u64::MAX, 0); }
    let m = unsafe { easy_svc::ipc::call(ep, op, words, caps) };
    (m.get(0), if m.ncaps > 0 { m.caps[0] } else { 0 })
}

/// Move the capability installed in our receive slot to a fresh dynamic slot
/// (so the receive slot is free for the next reply).
pub fn adopt_recv_cap() -> Option<u64> {
    let src = easy_svc::ipc::RECV_SLOT;
    unsafe {
        if rt::debug_cap_identify(src) == 0 { return None; }
        let dest = slot_alloc();
        rt::cnode_copy(dest, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, src, rt::ROOT_DEPTH as u64,
                       rt::CAP_ALL_RIGHTS, rt::SELF_CNODE).ok()?;
        let _ = slot_free(src);
        Some(dest)
    }
}

/// Query displayd through the shared `easy_svc::display::DisplayClient`
/// (typed IF_DISPLAY_MGR protocol): geometry, head selection (DISPLAY_HEAD
/// env), acquire a scanout buffer and obtain the arena Frame caps (one or
/// more 2 MiB Frames, mapped contiguously at ARENA_VA + i*2MiB). Returns
/// false when no displayd endpoint was granted.
///
/// displayd's protocol is per-head only (`OP_INFO`/`OP_HEAD_COUNT`/
/// `OP_FRAME_COUNT`/`OP_ACQUIRE_HEAD`/`OP_GET_FRAME`/`OP_PRESENT_HEAD`);
/// head 0 uses the same ops with head = 0.
pub fn display_init() -> bool {
    let s = st();
    if s.display_ep == 0 { return false; }
    let dc = match easy_svc::display::DisplayClient::from_slot(s.display_ep) { Ok(d) => d, Err(_) => return false };
    let info = match dc.info() { Ok(i) => i, Err(_) => return false };
    s.fb_w = info.width;
    s.fb_h = info.height;
    s.fb_bpp = info.bpp;
    if s.fb_w == 0 || s.fb_h == 0 { s.fb_w = 64; s.fb_h = 48; }
    if s.fb_bpp == 0 { s.fb_bpp = 32; }
    // Multi-head: DISPLAY_HEAD=<n> in the startup env (zone config
    // `display = { kind = "head", head = N }`).
    let mut head: usize = 0;
    {
        let mut i = 0usize;
        let mut buf = [0u8; 64];
        while i < 64 {
            let n = startup_env(i, &mut buf);
            if n == 0 { break; }
            let e = &buf[..n];
            if let Some(rest) = e.strip_prefix(b"DISPLAY_HEAD=") {
                let mut x: usize = 0; let mut ok = false;
                for &c in rest { if c.is_ascii_digit() { x = x * 10 + (c - b'0') as usize; ok = true; } else { break; } }
                if ok { head = x; }
                break;
            }
            i += 1;
        }
    }
    let heads = dc.head_count().map(|v| v as usize).unwrap_or(1).clamp(1, 4);
    if head >= heads { head = 0; }
    s.fb_head = head;
    let nframes = dc.frame_count().map(|v| v as usize).unwrap_or(1).clamp(1, 32);
    let acq = match dc.acquire_head(head as u64) { Ok(v) => v, Err(_) => return false };
    s.fb_buf = acq;
    s.fb_arena_slots.clear();
    for i in 0..nframes {
        let frame = match dc.get_frame(i as u64) { Ok(f) => f, Err(_) => return false };
        // The typed client returns the transferred Frame in the safe layer's
        // receive slot (4095). Move it to a dynamic slot and clear the receive
        // slot so the next OP_GET_FRAME can install its Frame there too.
        let recv = frame.into_raw();
        let arena = slot_alloc();
        let moved = unsafe {
            rt::cnode_copy(arena, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, recv,
                           rt::ROOT_DEPTH as u64, rt::CAP_ALL_RIGHTS, rt::SELF_CNODE).is_ok()
        };
        unsafe { let _ = rt::cnode_delete(recv, rt::ROOT_DEPTH as u64); }
        if !moved { unsafe { let _ = slot_free(arena); } return false; }
        let va = ARENA_VA + (i as u64) * FRAME_SIZE_2M;
        if unsafe { frame_map_any(arena, rt::SELF_VSPACE, va, rt::CAP_READ_WRITE, 0) }.is_err() {
            unsafe { let _ = slot_free(arena); }
            return false;
        }
        s.fb_arena_slots.push(arena);
    }
    s.fb_arena_base = ARENA_VA;
    s.fb_arena_len = (nframes as u64) * FRAME_SIZE_2M;
    s.fb_ready = true;
    true
}

pub fn fb_geometry() -> Option<(u32, u32)> {
    let s = st();
    if s.fb_ready { Some((s.fb_w, s.fb_h)) } else { None }
}
/// Arena frames: (cap slots, server base VA, mapped length, acquired buffer id).
pub fn fb_arena() -> Option<(Vec<u64>, u64, u64, u8)> {
    let s = st();
    if !s.fb_ready { return None; }
    Some((s.fb_arena_slots.clone(), s.fb_arena_base, s.fb_arena_len, s.fb_buf))
}
/// Present the acquired scanout buffer (flush through virtio-gpu).
pub fn fb_present() -> bool {
    let s = st();
    if s.display_ep == 0 || !s.fb_ready { return false; }
    let dc = match easy_svc::display::DisplayClient::from_slot(s.display_ep) { Ok(d) => d, Err(_) => return false };
    dc.present_head(s.fb_head as u64, s.fb_buf).is_ok()
}

/// Poll virtio-input for one event word (0 = none). Word layout:
/// type<<56 | code<<32 | value (low 24 bits signed).
pub fn has_input() -> bool { st().input_ep != 0 }
pub fn has_net() -> bool { st().net_ep != 0 }
pub fn input_poll() -> Option<u64> {
    let ep = st().input_ep;
    if ep == 0 { return None; }
    // easy_svc has no typed input client yet; use the typed Endpoint path
    // (the virtio-inputd OP_READ=0x31 protocol) instead of raw svc_call.
    let e = easyrt::safe::Endpoint::borrow_slot(ep).ok()?;
    let m = e.call(0x31 /* OP_READ */, &[]);
    let r = easy_svc::session::Reply(m.word(0));
    if r.is_err() || r.value() == 0 { None } else { Some(r.value()) }
}

/// netstack Call with an optional data Frame cap (typed `NetClient` protocol;
/// returns the raw reply word, `u64::MAX` when no netstack endpoint).
pub fn net_call(op: u64, words: &[u64], frame_cap: u64) -> u64 {
    let ep = st().net_ep;
    if ep == 0 { return u64::MAX; }
    let e = match easyrt::safe::Endpoint::borrow_slot(ep) { Ok(x) => x, Err(_) => return u64::MAX };
    let m = if frame_cap != 0 { e.call_with_caps(op, words, &[frame_cap]) } else { e.call(op, words) };
    let r = easy_svc::session::Reply(m.word(0));
    r.word()
}

/// Shared 4 KiB scratch Frame for netstack bulk transfers (mapped at
/// NET_FRAME_VA in our VSpace). Returns (cap_slot, va).
pub fn net_frame() -> Option<(u64, u64)> {
    let s = st();
    if s.net_frame != 0 { return Some((s.net_frame, s.net_frame_va)); }
    let slot = unsafe { create_frame_any().ok()? };
    if unsafe { frame_map_any(slot, rt::SELF_VSPACE, NET_FRAME_VA, rt::CAP_READ_WRITE, 0) }.is_err() {
        unsafe { let _ = slot_free(slot); }
        return None;
    }
    s.net_frame = slot;
    s.net_frame_va = NET_FRAME_VA;
    Some((slot, NET_FRAME_VA))
}



// ---- untyped-backed allocation (easyrt::safe + memmgr) ----
/// Snapshot of the RAM untyped cap slots currently available.
fn uts() -> Vec<u64> { st().ut_list.clone() }

/// Ask the coreland `memmgr` service for a child RAM untyped covering `pages`
/// 4 KiB pages (rounded up to a power of two by the manager) and register it
/// in `ut_list`. Returns the local cap slot on success.
fn memmgr_get_untyped(pages: u64) -> Option<u64> {
    let ep = st().mem_ep;
    if ep == 0 { return None; }
    let (reply, _) = svc_call(ep, 1 /* OP_ALLOC */, &[pages], &[]);
    if reply & (1u64 << 63) != 0 || reply == 0 { return None; }
    let slot = adopt_recv_cap()?;
    if !st().ut_list.contains(&slot) { st().ut_list.push(slot); }
    Some(slot)
}

/// Retype one object from the first granted untyped that has room, growing the
/// pool through the coreland `memmgr` service on OOM.
///
/// Note: easy-svc's `caps::create` does the same scan for fixed object types,
/// but linuxserver needs to retype arbitrary seL4 object types (guest 4 KiB
/// Frames, PageTables, TCBs, SCs, CNodes, VSpaces) and batch up to 256 Frames
/// into a contiguous slot range per restart. This loop is the batch-capable
/// form of that mechanism; slot allocation itself stays with easy-svc
/// (`caps::alloc_slot`), which skips occupied slots.
fn create_any(ty: u64, bits: u64) -> Result<u64, rt::Error> {
    let slot = unsafe { slot_alloc() };
    let mut last = rt::Error::NotEnoughMemory;
    for attempt in 0..2 {
        for u in uts() {
            if u == 0 { continue; }
            match unsafe { rt::untyped_retype(u, ty, bits, rt::SELF_CNODE, 0, 0, slot, 1) } {
                Ok(()) => return Ok(slot),
                Err(er) => last = er,
            }
        }
        if attempt == 0 && memmgr_get_untyped(4096).is_none() { break; }
    }
    let _ = unsafe { slot_free(slot) };
    Err(last)
}

/// Retype `n` contiguous objects into a slot range with one batched
/// `Untyped_Retype` (kernel batches >256 internally), growing via memmgr on OOM.
fn retype_n(ty: u64, bits: u64, dest: u64, n: u64) -> bool {
    for attempt in 0..2 {
        for u in uts() {
            if u == 0 { continue; }
            if unsafe { rt::untyped_retype(u, ty, bits, rt::SELF_CNODE, 0, 0, dest, n) }.is_ok() {
                return true;
            }
        }
        if attempt == 0 && memmgr_get_untyped(4096).is_none() { break; }
    }
    false
}

fn ty_4k() -> u64 {
    #[cfg(target_arch = "x86_64")] { rt::OT_X86_4K }
    #[cfg(target_arch = "aarch64")] { rt::OT_ARM_SMALL_PAGE }
    #[cfg(target_arch = "riscv64")] { rt::OT_RISCV_4K_PAGE }
}

fn create_frame_any() -> Result<u64, rt::Error> { create_any(ty_4k(), 12) }

/// `Page_Map` with the explicit PageTable path (seL4 never allocates
/// intermediate tables implicitly): map first; on FailedLookup retype the
/// next level's table from the granted untypeds and map it (`safe::Untyped`
/// + the arch PageTable_Map label), then retry.
fn frame_map_any(frame: u64, vspace: u64, vaddr: u64, rights: u64, attrs: u64) -> Result<(), rt::Error> {
    let mut last = Ok(());
    for attempt in 0..4u8 {
        match unsafe { rt::frame_map(frame, vspace, vaddr, rights, attrs) } {
            Ok(()) => return Ok(()),
            Err(rt::Error::FailedLookup) => {
                last = Err(rt::Error::FailedLookup);
                #[cfg(target_arch = "x86_64")]
                let level = (attempt + 1).min(3);
                #[cfg(not(target_arch = "x86_64"))]
                let level = 3u8;
                let ty = pt_type_for_level(level);
                match create_any(ty, 12) {
                    Ok(pt) => {
                        let label = pt_map_label(level);
                        if let Err(er) = unsafe { rt::invoke(pt, label, &[vaddr, 0], &[vspace]) } {
                            let _ = unsafe { slot_free(pt) };
                        }
                    }
                    Err(_) => return last,
                }
            }
            Err(e) => return Err(e),
        }
    }
    last
}
fn pt_type_for_level(level: u8) -> u64 {
    #[cfg(target_arch = "x86_64")]
    { match level { 1 => rt::OT_X86_PDPT, 2 => rt::OT_X86_PAGE_DIRECTORY, _ => rt::OT_X86_PAGE_TABLE } }
    #[cfg(target_arch = "aarch64")]
    { let _ = level; rt::OT_ARM_PAGE_TABLE }
    #[cfg(target_arch = "riscv64")]
    { let _ = level; rt::OT_RISCV_PAGE_TABLE }
}
fn pt_map_label(level: u8) -> u32 {
    #[cfg(target_arch = "x86_64")]
    { match level { 1 => rt::arch_labels::INV_X86PDPTMAP, 2 => rt::arch_labels::INV_X86PAGEDIRECTORYMAP, _ => rt::arch_labels::INV_X86PAGETABLEMAP } }
    #[cfg(target_arch = "aarch64")]
    { let _ = level; rt::arch_labels::INV_ARMPAGETABLEMAP }
    #[cfg(target_arch = "riscv64")]
    { let _ = level; rt::arch_labels::INV_RISCVPAGETABLEMAP }
}

/// Carve a child VSpace root (`Untyped::retype_vspace`) and assign its ASID
/// from the initial pool (easy_svc::caps::assign_asid).
fn create_vspace_any() -> Option<u64> {
    let (ty, bits) = vspace_root_type();
    let v = create_any(ty, bits).ok()?;
    if unsafe { caps::assign_asid(v) }.is_err() {
        let _ = unsafe { slot_free(v) };
        return None;
    }
    Some(v)
}
fn vspace_root_type() -> (u64, u64) {
    #[cfg(target_arch = "x86_64")] { (rt::OT_X64_PML4, 12) }
    #[cfg(target_arch = "aarch64")] { (rt::OT_ARM_VSPACE, 12) }
    #[cfg(target_arch = "riscv64")] { (rt::OT_RISCV_PAGE_TABLE, 0) }
}

/// Legacy "create an untyped handle": the seL4 untyped cap is consumed
/// sequentially (free_index), so the boot untyped slot is the handle.
pub fn untyped_create(_pages: u64) -> Option<usize> { Some(ut() as usize) }

/// Retype one Frame of `size` bytes (4 KiB or 2 MiB) from the granted
/// untyped. seL4 Frame objects come in SmallPage (4K) and LargePage (2M)
/// sizes; the 2 MiB object is the native huge-page mechanism (no VSPACE_SPLIT
/// is needed: huge mappings are unmapped/protected as a whole).
pub fn untyped_retype_frame_sized(_untyped: usize, _off: u64, size: u64) -> Option<usize> {
    let (ty, bits) = match size {
        FRAME_SIZE_4K => (ty_4k(), 12),
        FRAME_SIZE_2M => (ty_2m(), 21),
        _ => return None,
    };
    let slot = unsafe { slot_alloc() };
    if unsafe { retype_n(ty, bits, slot, 1) } {
        if size == FRAME_SIZE_2M { st().huge_slots.insert(slot, true); }
        Some(slot as usize)
    } else { None }
}

fn ty_2m() -> u64 {
    #[cfg(target_arch = "x86_64")] { rt::OT_X86_LARGE_PAGE }
    #[cfg(target_arch = "aarch64")] { rt::OT_ARM_LARGE_PAGE }
    #[cfg(target_arch = "riscv64")] { rt::OT_RISCV_MEGA_PAGE }
}

pub fn untyped_retype_frames(_untyped: usize, _offset: u64, count: u64) -> Option<usize> {
    let n = count.clamp(1, 256);
    let base = unsafe { caps::alloc_slots(n) };
    if unsafe { retype_n(ty_4k(), 12, base, n) } { Some(base as usize) } else { None }
}

pub fn frame_create() -> Option<usize> {
    unsafe { create_frame_any().ok().map(|s| s as usize) }
}

// ---- Frame / VSpace mapping ----
fn rights_word(rights: u8) -> u64 {
    // Legacy P_READ=1, P_WRITE=2, P_USER=4, P_EXEC=8.
    let mut w = 0u64;
    if rights & 1 != 0 { w |= rt::CAP_READ; }
    if rights & 2 != 0 { w |= rt::CAP_WRITE; }
    if rights & 8 != 0 { w |= rt::CAP_READ; } // x86 exec needs the read right
    w
}

fn dup_frame_cap(frame: u64) -> Option<u64> {
    let dest = unsafe { slot_alloc() };
    unsafe {
        rt::cnode_copy(dest, rt::ROOT_DEPTH as u64, rt::SELF_CNODE, frame, rt::ROOT_DEPTH as u64,
                       rt::CAP_ALL_RIGHTS, rt::SELF_CNODE).ok()?;
    }
    Some(dest)
}

/// Map a Frame into `vspace_slot` at `va`.  seL4 requires one Frame cap per
/// mapping, so every mapping uses a fresh duplicate cap; remapping the same
/// source frame at the same VA changes permissions.
pub fn vspace_map_rights(vspace_slot: usize, frame_slot: usize, va: u64, rights: u8) -> bool {
    let vs = vspace_slot as u64;
    let fr = frame_slot as u64;
    let va = va & !0xfff;
    let s = st();
    if let Some(&(dup, src)) = s.vmaps.get(&(vs, va)) {
        if src == fr {
            return unsafe { frame_map_any(dup, vs, va, rights_word(rights), 0).is_ok() };
        }
        unsafe {
            let _ = rt::frame_unmap(dup);
            let _ = slot_free(dup);
        }
        s.vmaps.remove(&(vs, va));
    }
    let dup = match dup_frame_cap(fr) { Some(d) => d, None => return false };
    if unsafe { frame_map_any(dup, vs, va, rights_word(rights), 0) }.is_err() {
        unsafe { let _ = slot_free(dup); }
        return false;
    }
    s.vmaps.insert((vs, va), (dup, fr));
    true
}

pub fn vspace_map_range(vspace_slot: usize, frame_slots: &[usize], va: u64, rights: u8) -> u64 {
    let mut ok = 0u64;
    for (i, &f) in frame_slots.iter().enumerate() {
        if vspace_map_rights(vspace_slot, f, va + (i as u64) * 0x1000, rights) { ok += 1; } else { break; }
    }
    ok
}

pub fn vspace_protect(vspace_slot: usize, va: u64, rights: u8) -> bool {
    let vs = vspace_slot as u64;
    let va = va & !0xfff;
    if let Some(&(dup, _)) = st().vmaps.get(&(vs, va)) {
        return unsafe { frame_map_any(dup, vs, va, rights_word(rights), 0).is_ok() };
    }
    // A 2 MiB huge mapping (e.g. the fb arena frame): the map key is the
    // mapping base (2 MiB aligned), and Page_Map needs the whole frame VA.
    let base = va & !0x1f_ffff;
    if base != va {
        if let Some(&(dup, _)) = st().vmaps.get(&(vs, base)) {
            return unsafe { frame_map_any(dup, vs, base, rights_word(rights), 0).is_ok() };
        }
    }
    false
}
pub fn vspace_protect_range(vspace_slot: usize, va: u64, count: u64, rights: u8) -> u64 {
    let mut n = 0;
    for i in 0..count {
        if vspace_protect(vspace_slot, va + i * 0x1000, rights) { n += 1; } else { break; }
    }
    n
}

pub fn vspace_unmap_va(vspace_slot: usize, va: u64) -> bool {
    let vs = vspace_slot as u64;
    let mut va = va & !0xfff;
    if !st().vmaps.contains_key(&(vs, va)) {
        let base = va & !0x1f_ffff;
        if base != va && st().vmaps.contains_key(&(vs, base)) { va = base; }
    }
    if let Some((dup, _)) = st().vmaps.remove(&(vs, va)) {
        unsafe {
            let _ = rt::frame_unmap(dup);
            let _ = slot_free(dup);
        }
        return true;
    }
    false
}
pub fn vspace_unmap_range(vspace_slot: usize, va: u64, count: u64) -> u64 {
    let mut n = 0;
    for i in 0..count { if vspace_unmap_va(vspace_slot, va + i * 0x1000) { n += 1; } }
    n
}

pub fn vspace_create() -> Option<usize> {
    unsafe { create_vspace_any().map(|s| s as usize) }
}

pub fn vspace_split(_vspace_slot: usize, _va: u64) -> bool { false }

// Server-side mapping of a guest Frame into linuxserver's own VSpace.
pub fn map_shared(slot: usize) -> Option<usize> { self_map(slot as u64) }
pub fn map_frame(slot: usize) -> Option<usize> { self_map(slot as u64) }
fn self_map(frame: u64) -> Option<usize> {
    let s = st();
    if let Some(&(va, _dup)) = s.self_maps.get(&frame) { return Some(va as usize); }
    let is_huge = s.huge_slots.contains_key(&frame);
    let mut va = s.self_va_next;
    if is_huge { va = (va + 0x1f_ffff) & !0x1f_ffffu64; }
    let dup = dup_frame_cap(frame)?;
    // A 2 MiB Frame (seL4 LargePage) needs a 2 MiB-aligned VA; the kernel
    // returns AlignmentError when the server's next free VA is not aligned.
    if let Err(er) = unsafe { frame_map_any(dup, rt::SELF_VSPACE, va, rt::CAP_READ_WRITE, 0) } {
        if er == rt::Error::AlignmentError {
            va = (va + 0x1f_ffff) & !0x1f_ffffu64;
            if unsafe { frame_map_any(dup, rt::SELF_VSPACE, va, rt::CAP_READ_WRITE, 0) }.is_err() {
                unsafe { let _ = slot_free(dup); }
                return None;
            }
        } else {
            unsafe { let _ = slot_free(dup); }
            return None;
        }
    }
    s.self_va_next = va + if is_huge { 0x20_0000 } else { 0x1000 };
    s.self_maps.insert(frame, (va, dup));
    Some(va as usize)
}
pub fn unmap_frame(frame_slot: usize) -> u64 {
    let s = st();
    if let Some((_va, dup)) = s.self_maps.remove(&(frame_slot as u64)) {
        unsafe {
            let _ = rt::frame_unmap(dup);
            let _ = slot_free(dup);
        }
        return 1;
    }
    0
}

/// Map a Frame held by linuxserver into a child task's VSpace.
pub fn map_into(tid: usize, page_slot: usize, va: u64) -> Option<u64> {
    let vs = st().tasks.iter().find(|t| t.tid == tid as u64)?.vspace;
    if vspace_map_rights(vs as usize, page_slot, va, CAP_READ | CAP_WRITE) {
        Some(va)
    } else { None }
}

// ---- Regions (legacy scatter-region API: contiguous Frames mapped in server) ----
pub fn region_create_scatter(pages: u64) -> Option<usize> {
    if pages == 0 { return None; }
    let s = st();
    // Each region is a contiguous server VA range backed by 2 MiB Frames: one
    // Frame cap can be mapped at one VA only, so a region of N pages uses
    // ceil(N*4KiB / 2MiB) large Frames (1-4 caps per 16 MiB heap arena).
    // If a 2 MiB retype fails (untyped fragmented by many small frames), fall
    // back to 4 KiB Frames mapped consecutively across the same VA range.
    let bytes = pages.checked_mul(0x1000)?;
    let n2m = (bytes + 0x1f_ffff) / 0x20_0000;
    let va_base = (s.region_va_next + 0x1f_ffff) & !0x1f_ffff;
    #[cfg(target_arch = "x86_64")] let ty = rt::OT_X86_LARGE_PAGE;
    #[cfg(target_arch = "aarch64")] let ty = rt::OT_ARM_LARGE_PAGE;
    #[cfg(target_arch = "riscv64")] let ty = rt::OT_RISCV_MEGA_PAGE;
    let mut slots: Vec<u64> = Vec::new();
    for i in 0..n2m {
        let slot = unsafe { slot_alloc() };
        if !unsafe { retype_n(ty, 21, slot, 1) } {
            unsafe { let _ = slot_free(slot); }
            for c in slots { unsafe { let _ = slot_free(c); } }
            return region_create_4k(pages, va_base);
        }
        if unsafe { frame_map_any(slot, rt::SELF_VSPACE, va_base + i * 0x20_0000, rt::CAP_READ_WRITE, 0) }.is_err() {
            unsafe { let _ = slot_free(slot); }
            for c in slots { unsafe { let _ = slot_free(c); } }
            return region_create_4k(pages, va_base);
        }
        slots.push(slot);
    }
    s.region_va_next = va_base + n2m * 0x20_0000;
    let tok = s.region_tok_next;
    s.region_tok_next += 1;
    s.regions.insert(tok, RegionRec { va: va_base, pages, slots });
    Some(tok as usize)
}

fn region_create_4k(pages: u64, va_base: u64) -> Option<usize> {
    let s = st();
    let mut slots: Vec<u64> = Vec::new();
    for i in 0..pages {
        let slot = unsafe { slot_alloc() };
        if !unsafe { retype_n(ty_4k(), 12, slot, 1) } {
            for c in slots { unsafe { let _ = slot_free(c); } }
            return None;
        }
        if unsafe { frame_map_any(slot, rt::SELF_VSPACE, va_base + i * 0x1000, rt::CAP_READ_WRITE, 0) }.is_err() {
            unsafe { let _ = slot_free(slot); }
            for c in slots { unsafe { let _ = slot_free(c); } }
            return None;
        }
        slots.push(slot);
    }
    s.region_va_next = va_base + pages * 0x1000;
    let tok = s.region_tok_next;
    s.region_tok_next += 1;
    s.regions.insert(tok, RegionRec { va: va_base, pages, slots });
    Some(tok as usize)
}
pub fn region_map(cap_slot: usize) -> Option<usize> {
    st().regions.get(&(cap_slot as u64)).map(|r| r.va as usize)
}
pub fn region_pages(cap_slot: usize) -> usize {
    st().regions.get(&(cap_slot as u64)).map(|r| r.pages as usize).unwrap_or(0)
}

// ---- tasks / TCBs ----
fn find_task(tid: u64) -> Option<TaskRec> {
    st().tasks.iter().find(|t| t.tid == tid).copied()
}

const TASK_PRIO: u64 = 100;

pub fn create_task_in_vspace(vspace_slot: usize, entry: u64, stack_top: u64, arg: u64) -> Option<usize> {
    unsafe {
        let tcb = create_any(rt::OT_TCB, 0).ok()?;
        let sc = create_any(rt::OT_SCHED_CONTEXT, 7).ok()?;
        let cnode = create_any(rt::OT_CAP_TABLE, 12).ok()?;
        let ipc_frame = create_frame_any().ok()?;
        let _ = caps::configure_sc(sc, 100, 100);
        // Map the guest's IPC buffer frame into its VSpace (separate dup cap:
        // the original goes into TCB_Configure as the buffer capability).
        if let Some(dup) = dup_frame_cap(ipc_frame) {
            if frame_map_any(dup, vspace_slot as u64, GUEST_IPC_BUF_VA, rt::CAP_READ_WRITE, 0).is_err() {
                let _ = slot_free(dup);
                return None;
            }
        }
        // Guest root CNode: radix 12 with a guard of all-ones in the top 52
        // bits (guard_size = 52).  The guest never looks up its own seL4 caps
        // (its Linux syscalls are intercepted as int 0x80 and handled by the
        // server); the guard ensures that a guest RDX value colliding with a
        // seL4 syscall number turns the kernel's capability lookup into a
        // FailedLookup CapFault (delivered to linuxserver) instead of a silent
        // InvalidCapability error reply.  Linux arguments (fds, pointers,
        // flags) never have their top 52 bits all set.
        let cspace_data = (0x000f_ffff_ffff_ffffu64 << 6) | 52;
        if rt::tcb_configure(tcb, cnode, cspace_data, vspace_slot as u64, 0, GUEST_IPC_BUF_VA, ipc_frame).is_err() {
            return None;
        }
        if rt::tcb_set_sched_params(tcb, rt::SELF_TCB, TASK_PRIO, TASK_PRIO, sc, 0).is_err() {
            return None;
        }
        // Logical context: 0=FaultIP(entry), 1=SP, 2=FLAGS, 6=RDX, 8=RDI.
        let mut l = [0u64; 18];
        l[0] = entry; l[1] = stack_top; l[2] = 0x202;
        l[6] = arg; l[8] = arg;
        if rt::tcb_write_registers(tcb, false, 18, &l).is_err() { return None; }
        let s = st();
        // Task ids are the fault-endpoint badges of each TCB. They MUST be
        // unique and never reused: task_kill removes records from `tasks`, so
        // deriving the id from `tasks.len()` let a new task reuse the tid of a
        // still-live task, misattributing its faults/register context.
        static mut NEXT_TID: u64 = 0;
        NEXT_TID += 1;
        let tid = NEXT_TID;
        s.tasks.push(TaskRec { tid, tcb, sc, cnode, ipc_frame, vspace: vspace_slot as u64, fault_cap: 0, tls: 0 });
        Some(tid as usize)
    }
}

pub fn set_fault_endpoint(child: usize, ep_slot: Option<usize>) -> bool {
    let idx = match st().tasks.iter().position(|t| t.tid == child as u64) {
        Some(i) => i, None => return false,
    };
    let rec = st().tasks[idx];
    let Ok(tcb) = rt::safe::Tcb::from_slot_borrowed(rec.tcb) else { return false; };
    let Ok(sc) = rt::safe::SchedContext::from_slot_borrowed(rec.sc) else { return false; };
    let auth = rt::safe::Tcb::self_tcb();
    let mut minted = 0u64;
    if let Some(ep) = ep_slot {
        let dest = unsafe { slot_alloc() };
        let root = rt::safe::CNode::root_borrowed();
        if root.mint_into(dest, ep as u64, rt::safe::Rights::ALL, rec.tid).is_err() {
            return false;
        }
        minted = dest;
    }
    // `borrow_slot` validates the minted cap without claiming it in the safe
    // allocator's bitmap: the slot belongs to `easy_svc::caps::alloc_slot`
    // and must stay live in the CNode as the child's fault endpoint. Using
    // `Endpoint::from_slot` + `into_raw` here would return the still-live
    // fault cap to the safe allocator's free list (a later safe allocation
    // then overwrote it, breaking Xorg input device activation).
    let fault_ep = if minted != 0 {
        match rt::safe::Endpoint::borrow_slot(minted) {
            Ok(e) => Some(e),
            Err(_) => { let _ = unsafe { slot_free(minted) }; return false; }
        }
    } else { None };
    if tcb.set_fault_endpoint(&auth, &sc, TASK_PRIO, TASK_PRIO, fault_ep.as_ref()).is_err() {
        if minted != 0 { let _ = unsafe { slot_free(minted) }; }
        return false;
    }
    if rec.fault_cap != 0 { let _ = unsafe { slot_free(rec.fault_cap) }; }
    st().tasks[idx].fault_cap = minted;
    true
}

/// easyos P0-1 extension: enable/disable syscall delegation on a guest TCB
/// (`TCB_FLAG_SYSCALL_DELEGATE` via TCB_SetFlags). With it, every guest
/// `syscall` arrives as a seL4 UnknownSyscall fault carrying the 18-register
/// context (no ud2/`#UD` rewrite, no TCB_Read/WriteRegisters).
pub fn set_delegate(tid: usize, on: bool) -> bool {
    let rec = match find_task(tid as u64) { Some(r) => r, None => return false };
    unsafe { rt::tcb_set_syscall_delegate(rec.tcb, on).is_ok() }
}

pub fn start_task(tid: usize) -> bool {
    match find_task(tid as u64) {
        Some(r) => unsafe { rt::tcb_resume(r.tcb).is_ok() },
        None => false,
    }
}

pub fn task_kill(tid: usize) -> bool {
    let idx = match st().tasks.iter().position(|t| t.tid == tid as u64) { Some(i) => i, None => return false };
    let rec = st().tasks.remove(idx);
    unsafe {
        let _ = rt::tcb_suspend(rec.tcb);
        let _ = slot_free(rec.tcb);
        let _ = slot_free(rec.cnode);
        let _ = slot_free(rec.ipc_frame);
        let _ = slot_free(rec.sc);
        if rec.fault_cap != 0 { let _ = slot_free(rec.fault_cap); }
    }
    true
}

/// Replace a task's VSpace root in place (execve fast path): map the task's
/// IPC buffer frame into `new_vspace`, point the TCB at it (TCB_SetSpace),
/// keeping CSpace, fault endpoint and TLS. The old VSpace is left to the
/// caller to delete; the task keeps running (the caller writes the new entry
/// RIP/RSP into the trap frame). Only valid for a non-thread task.
pub fn task_replace_vspace(tid: usize, new_vspace: usize) -> bool {
    let idx = match st().tasks.iter().position(|t| t.tid == tid as u64) { Some(i) => i, None => return false };
    let rec = st().tasks[idx];
    let dup = match dup_frame_cap(rec.ipc_frame) { Some(d) => d, None => return false };
    if unsafe { frame_map_any(dup, new_vspace as u64, GUEST_IPC_BUF_VA, rt::CAP_READ_WRITE, 0) }.is_err() {
        unsafe { let _ = slot_free(dup); }
        return false;
    }
    let cspace_data = (0x000f_ffff_ffff_ffffu64 << 6) | 52;
    if unsafe { rt::tcb_set_space(rec.tcb, rec.fault_cap, rec.cnode, cspace_data, new_vspace as u64, 0) }.is_err() {
        return false;
    }
    st().tasks[idx].vspace = new_vspace as u64;
    true
}

pub fn set_tls(tid: usize, base: u64) -> bool {
    let idx = match st().tasks.iter().position(|t| t.tid == tid as u64) { Some(i) => i, None => return false };
    let rec = st().tasks[idx];
    let ok = rt::safe::Tcb::from_slot_borrowed(rec.tcb).ok()
        .map(|t| t.set_tls_base(base).is_ok()).unwrap_or(false);
    if ok { st().tasks[idx].tls = base; }
    ok
}
pub fn get_tls(tid: usize) -> Option<u64> {
    find_task(tid as u64).map(|r| r.tls)
}

/// Convert the legacy x86 TrapFrame word layout (22 words) into seL4 logical
/// register order (18 frameRegisters) and back.
fn old_to_logical(old: &[u64]) -> [u64; 18] {
    let g = |i: usize| if i < old.len() { old[i] } else { 0 };
    // old: 0=r15 1=r14 2=r13 3=r12 4=r11 5=r10 6=r9 7=r8 8=rbp 9=rdi 10=rsi
    //      11=rdx 12=rcx 13=rbx 14=rax 15=vector 16=err 17=rip 18=cs
    //      19=rflags 20=rsp 21=ss
    // logical: 0=FaultIP 1=RSP 2=FLAGS 3=RAX 4=RBX 5=RCX 6=RDX 7=RSI
    //          8=RDI 9=RBP 10=R8 11=R9 12=R10 13=R11 14=R12 15=R13 16=R14 17=R15
    [g(17), g(20), g(19), g(14), g(13), g(12), g(11), g(10), g(9), g(8),
     g(7), g(6), g(5), g(4), g(3), g(2), g(1), g(0)]
}
fn logical_to_old(l: &[u64]) -> [u64; 22] {
    let mut o = [0u64; 22];
    let g = |i: usize| if i < l.len() { l[i] } else { 0 };
    o[17] = g(0); o[20] = g(1); o[19] = g(2); o[14] = g(3); o[13] = g(4);
    o[12] = g(5); o[11] = g(6); o[10] = g(7); o[9] = g(8); o[8] = g(9);
    o[7] = g(10); o[6] = g(11); o[5] = g(12); o[4] = g(13); o[3] = g(14);
    o[2] = g(15); o[1] = g(16); o[0] = g(17);
    o[18] = 0x23; o[21] = 0x1b;
    o
}

fn read_logical(tcb: u64, out: &mut [u64]) -> bool {
    // easyrt::safe (issue #38): full seL4 user context (frameRegisters ++
    // gpRegisters; 20 words on x86_64) via Tcb::read_registers.
    let Ok(t) = rt::safe::Tcb::from_slot_borrowed(tcb) else { return false; };
    let mut ctx = [0u64; 36];
    let n = out.len().min(18);
    match t.read_registers(&mut ctx[..n.max(20)]) {
        Ok(cnt) if cnt > 0 => {
            for i in 0..n.min(ctx.len()) { out[i] = ctx[i]; }
            true
        }
        _ => false,
    }
}

pub fn read_regs(tid: usize, out: &mut [u64]) -> Option<usize> {
    let rec = find_task(tid as u64)?;
    let mut l = [0u64; 18];
    if !read_logical(rec.tcb, &mut l) { return None; }
    let o = logical_to_old(&l);
    let n = out.len().min(o.len());
    out[..n].copy_from_slice(&o[..n]);
    Some(n)
}

pub fn write_regs(tid: usize, words: &[u64]) -> Option<usize> {
    let rec = find_task(tid as u64)?;
    let l = old_to_logical(words);
    // easyrt::safe (issue #38): write the 18-word frame context (gp regs keep
    // TLS base); Tcb::write_registers forwards to TCB_WriteRegisters.
    let t = rt::safe::Tcb::from_slot_borrowed(rec.tcb).ok()?;
    t.write_registers(&l, false).ok()?;
    Some(words.len().min(22))
}

// ---- fault endpoint IPC loop ----
fn take_reply() -> u64 {
    let s = st();
    if let Some(c) = s.reply_pool.pop() { c } else { unsafe { create_any(rt::OT_REPLY, 5).unwrap_or(0) } }
}
fn put_reply(c: u64) {
    if c != 0 { st().reply_pool.push(c); }
}

unsafe fn decode_msg(info: u64, badge: u64, mr: [u64; 4], out: &mut [u64]) -> usize {
    let label = rt::mi_label(info);
    let len = rt::mi_length(info) as usize;
    let mut w = [0u64; 32];
    let n = len.min(32);
    for i in 0..n {
        w[i] = if i < 4 { mr[i] } else { rt::ipc_buf_get(rt::IPC_W_MSG + i) };
    }
    let s = st();
    s.cur_badge = badge;
    if label == rt::FAULT_UNKNOWN_SYSCALL && n >= 19 {
        s.cur_is_fault = true;
        // easyos P0-1: keep the full SYSCALL_MSG_CTX register context so the
        // syscall path does not need TCB_ReadRegisters / TCB_WriteRegisters.
        s.fault_regs.copy_from_slice(&w[..18]);
        s.has_fault_regs = true;
        out[0] = FAULT_SYSCALL;
        out[1] = 0;
        out[2] = w[15]; // saved RIP
        out[3] = 0;
        return 4.min(out.len());
    }
    s.has_fault_regs = false;
    if label == rt::FAULT_VM && n >= 4 {
        s.cur_is_fault = true;
        out[0] = FAULT_VM;
        out[1] = w[1]; // addr
        out[2] = w[0]; // ip
        out[3] = w[3]; // fsr (x86 error code)
        return 4.min(out.len());
    }
    if label == rt::FAULT_USER_EXCEPTION && n >= 5 {
        s.cur_is_fault = true;
        out[0] = FAULT_USER;
        out[1] = w[3]; // exception vector (number)
        out[2] = w[0]; // ip
        out[3] = w[4]; // code
        return 4.min(out.len());
    }
    if label == rt::FAULT_CAP && n >= 4 {
        // A CapFault during a guest syscall happens when the guest's RDX
        // (a Linux argument) collides with a valid seL4 syscall number and
        // the kernel's capability lookup for RDI fails.  Treat it as the
        // Linux syscall that the `int 0x80` was meant to make.
        s.cur_is_fault = true;
        out[0] = FAULT_SYSCALL;
        out[1] = 0;
        out[2] = w[0]; // ip
        out[3] = 0;
        return 4.min(out.len());
    }
    s.cur_is_fault = false;
    let m = out.len().min(n);
    out[..m].copy_from_slice(&w[..m]);
    m
}

pub fn recvv(ep: u64, out: &mut [u64]) -> usize {
    let rc = take_reply();
    if rc == 0 { return usize::MAX; }
    let o = unsafe { rt::syscall_raw(rt::SYS_RECV, ep, 0, [0; 4], rc, 0) };
    st().cur_reply = rc;
    // A bound-notification signal cancels the blocking receive and returns
    // with the notification's badge (and an empty message): the timer woke us.
    if o.cap == TIMER_BADGE && rt::mi_length(o.info) == 0 {
        // The bound notification cancelled the blocking receive: the reply
        // object was unlinked by the kernel, return it to the pool so the
        // next receive takes it again.
        put_reply(rc);
        st().cur_reply = 0;
        st().timer_woke = true;
        return 0;
    }
    unsafe { decode_msg(o.info, o.cap, o.mr, out) }
}

pub fn recvv_nb(ep: u64, out: &mut [u64]) -> usize {
    let rc = take_reply();
    if rc == 0 { return 0; }
    let o = unsafe { rt::syscall_raw(rt::SYS_NB_RECV, ep, 0, [0; 4], rc, 0) };
    if o.cap == 0 {
        put_reply(rc);
        return 0;
    }
    st().cur_reply = rc;
    unsafe { decode_msg(o.info, o.cap, o.mr, out) }
}

pub fn msg_badge() -> u64 { st().cur_badge }

fn finish_reply() -> Option<u64> {
    let s = st();
    let rc = s.cur_reply;
    if rc == 0 { return None; }
    s.cur_reply = 0;
    Some(rc)
}

/// Legacy `reply(word)`: resume the faulted task (fault reply label 0) or
/// answer a normal Call (one-word reply).
pub fn reply(word: u64) -> bool {
    st().has_fault_regs = false;
    let rc = match finish_reply() { Some(c) => c, None => return false };
    let is_fault = st().cur_is_fault;
    unsafe {
        if is_fault {
            rt::reply_send(rc, rt::mi_new(0, 0, 0, 0), &[], &[]);
        } else {
            rt::reply_send(rc, rt::mi_new(0, 0, 0, 1), &[word], &[]);
        }
    }
    put_reply(rc);
    true
}

/// Legacy `save_caller()`: keep the current Reply object for a deferred reply.
pub fn save_caller() -> Option<usize> {
    // seL4: a Reply object is one-shot and reused only after the reply. Keep
    // the current Reply object for the deferred reply; a fresh Reply object is
    // taken from the pool by the next recvv(). A parked delegated syscall has
    // its registers written with TCB_WriteRegisters before the deferred
    // reply, so the captured fault context is no longer used.
    st().has_fault_regs = false;
    let rc = finish_reply()?;
    Some(rc as usize)
}

/// Legacy `reply_cap(slot, word)`: reply through a saved Reply object.
pub fn reply_cap(cap_slot: usize, _word: u64) -> bool {
    // Deferred replies resume a task whose registers were already written with
    // write_regs(); a fault reply with length 0 leaves the saved context as-is
    // (reply MR0 would be copied into RAX via SYSCALL_MSG_CTX).
    let rc = cap_slot as u64;
    if rc == 0 { return false; }
    unsafe { rt::reply_send(rc, rt::mi_new(0, 0, 0, 0), &[], &[]); }
    put_reply(rc);
    true
}

/// `reply_recv_regs(ep, word, out, regs)`: reply to the current caller and
/// block for the next fault-endpoint message in ONE `SysReplyRecv` (seL4
/// `seL4_ReplyRecv`), instead of a separate `Send` + `Recv` pair.
///
/// seL4 MCS semantics: the Reply object passed in the reply register is used
/// for the reply phase (doReplyTransfer) and then re-armed for the receive
/// phase, so the same capability stays the server's reply object across
/// messages (no per-message reply-object recycle on this hot path).
///
/// The edited guest register context is still written with
/// `TCB_WriteRegisters` for the registers the fault reply does not cover
/// (`UserException` fault replies only restore FaultIP/SP/FLAGS in seL4; the
/// full 18-word syscall context is the `UnknownSyscall` fault reply).
/// easyos P0-1: the reply MRs carry the full 18-register syscall context
/// (`SYSCALL_MSG_CTX` order) back to the faulted guest; seL4
/// `handleFaultReply` writes them into the thread's registers and restarts it
/// (label 0). This is the fault-reply path, not a normal IPC reply.
pub fn reply_recv_regs(ep: u64, word: u64, out: &mut [u64], regs: &[u64]) -> usize {
    let s = st();
    let is_fault = s.cur_is_fault;
    let has_sysctx = is_fault && s.has_fault_regs && !regs.is_empty();
    let badge = s.cur_badge;
    if is_fault && !has_sysctx && !regs.is_empty() {
        // VM / UserException fault replies only cover the arch fault context
        // (3 words on x86_64), so the edited registers still go through
        // TCB_WriteRegisters.
        let _ = write_regs(badge as usize, regs);
    }
    s.has_fault_regs = false;
    let rc = match finish_reply() { Some(c) => c, None => return usize::MAX };
    let o = if has_sysctx {
        // 18 register words: MR0..3 in registers, msg[4..18] in the IPC buffer.
        let mut w = [0u64; 18];
        old_to_sysctx(regs, &mut w);
        let info = rt::mi_new(0, 0, 0, 18);
        unsafe {
            rt::ipc_buf_set(rt::IPC_W_TAG, info);
            for i in 0..18 { rt::ipc_buf_set(rt::IPC_W_MSG + i, w[i]); }
            rt::syscall_raw(rt::SYS_REPLY_RECV, ep, info, [w[0], w[1], w[2], w[3]], rc, 0)
        }
    } else if is_fault {
        let info = rt::mi_new(0, 0, 0, 0);
        unsafe {
            rt::ipc_buf_set(rt::IPC_W_TAG, info);
            rt::syscall_raw(rt::SYS_REPLY_RECV, ep, info, [0; 4], rc, 0)
        }
    } else {
        let info = rt::mi_new(0, 0, 0, 1);
        unsafe {
            rt::ipc_buf_set(rt::IPC_W_TAG, info);
            rt::ipc_buf_set(rt::IPC_W_MSG, word);
            rt::syscall_raw(rt::SYS_REPLY_RECV, ep, info, [word, 0, 0, 0], rc, 0)
        }
    };
    // The reply object is re-armed for the next message by the receive phase.
    st().cur_reply = rc;
    unsafe { decode_msg(o.info, o.cap, o.mr, out) }
}

/// Take the register context captured from the last UnknownSyscall fault
/// (SYSCALL_MSG_CTX order). Returns None when the current event is not a
/// delegated syscall (caller falls back to TCB_ReadRegisters).
pub fn take_fault_regs() -> Option<[u64; 18]> {
    let s = st();
    if !s.has_fault_regs { return None; }
    Some(s.fault_regs)
}

/// Drop the captured fault context (after the event was handled another way).
pub fn clear_fault_regs() { st().has_fault_regs = false; }

#[cfg(target_arch = "x86_64")]
fn old_to_sysctx(old: &[u64], w: &mut [u64; 18]) {
    let g = |i: usize| if i < old.len() { old[i] } else { 0 };
    // old: 0=r15 1=r14 2=r13 3=r12 4=r11 5=r10 6=r9 7=r8 8=rbp 9=rdi 10=rsi
    //      11=rdx 12=rcx 13=rbx 14=rax 15=vector 16=err 17=rip 18=cs
    //      19=rflags 20=rsp 21=ss
    // SYSCALL_MSG_CTX: RAX,RBX,RCX,RDX,RSI,RDI,RBP,R8,R9,R10,R11,R12,R13,R14,
    //                  R15,FaultIP,SP,FLAGS
    w[0] = g(14); w[1] = g(13); w[2] = g(12); w[3] = g(11);
    w[4] = g(10); w[5] = g(9); w[6] = g(8); w[7] = g(7);
    w[8] = g(6); w[9] = g(5); w[10] = g(4); w[11] = g(3);
    w[12] = g(2); w[13] = g(1); w[14] = g(0);
    w[15] = g(17); w[16] = g(20); w[17] = g(19);
}
/// Build the old-order TrapFrame register set from a delegated syscall's
/// SYSCALL_MSG_CTX context (no TCB_ReadRegisters). Linux `syscall` leaves
/// RCX = return RIP and R11 = RFLAGS, so reconstruct those from the saved
/// FaultIP/FLAGS (the kernel entry stores 0 in RCX/R11).
#[cfg(target_arch = "x86_64")]
pub fn sysctx_to_old(fr: &[u64; 18]) -> [u64; 22] {
    let mut o = [0u64; 22];
    let g = |i: usize| if i < fr.len() { fr[i] } else { 0 };
    o[14] = g(0); o[13] = g(1); o[12] = 0; o[11] = g(3);
    o[10] = g(4); o[9] = g(5); o[8] = g(6); o[7] = g(7);
    o[6] = g(8); o[5] = g(9); o[4] = 0; o[3] = g(11);
    o[2] = g(12); o[1] = g(13); o[0] = g(14);
    o[17] = g(15); o[20] = g(16); o[19] = g(17);
    o[18] = 0x23; o[21] = 0x1b;
    o
}


// ---------------------------------------------------------------------------
// easy-abirt backend: the Linux server's implementation of the ABI-neutral
// runtime's low-level mechanism trait (Frame/VSpace mapping, untyped retype,
// capability delete, console, clock). Everything else (slot recycling, fault
// register context, timer notification) lives in easy-abirt.
// ---------------------------------------------------------------------------
struct LsrvBackend;

impl easy_abirt::GuestBackend for LsrvBackend {
    fn console_write(&self, s: &[u8]) { rt::console_write(s); }
    fn console_put(&self, c: u8) { rt::console_put(c); }
    fn clock_ns(&self) -> u64 { rt::clock::now_ns() }

    fn map_frame(&self, slot: usize) -> Option<usize> { self_map(slot as u64) }
    fn unmap_frame(&self, slot: usize) -> u64 { unmap_frame(slot) }
    fn map_shared(&self, slot: usize) -> Option<usize> { self_map(slot as u64) }

    fn cap_objid(&self, slot: usize) -> Option<u64> { Some(slot as u64) }
    fn cap_delete(&self, slot: usize) { let _ = cap_delete(slot); }
    fn untyped_create(&self, pages: u64) -> Option<usize> { untyped_create(pages) }
    fn untyped_retype_frame_sized(&self, untyped: usize, off: u64, size: u64) -> Option<usize> {
        untyped_retype_frame_sized(untyped, off, size)
    }
    fn untyped_retype_frames(&self, untyped: usize, offset: u64, count: u64) -> Option<usize> {
        untyped_retype_frames(untyped, offset, count)
    }
    fn frame_create(&self) -> Option<usize> { frame_create() }

    fn vspace_create(&self) -> Option<usize> { vspace_create() }
    fn vspace_map_rights(&self, vspace: usize, frame: usize, va: u64, rights: u8) -> bool {
        vspace_map_rights(vspace, frame, va, rights)
    }
    fn vspace_map_range(&self, vspace: usize, frames: &[usize], va: u64, rights: u8) -> u64 {
        vspace_map_range(vspace, frames, va, rights)
    }
    fn vspace_unmap_va(&self, vspace: usize, va: u64) -> bool { vspace_unmap_va(vspace, va) }
    fn vspace_unmap_range(&self, vspace: usize, va: u64, count: u64) -> u64 {
        vspace_unmap_range(vspace, va, count)
    }
    fn vspace_protect(&self, vspace: usize, va: u64, rights: u8) -> bool {
        vspace_protect(vspace, va, rights)
    }
}
static LSRV_BACKEND: LsrvBackend = LsrvBackend;
/// Register the Linux server's mechanism backend with easy-abirt.
pub fn init_abirt_backend() { easy_abirt::set_backend(&LSRV_BACKEND); }
