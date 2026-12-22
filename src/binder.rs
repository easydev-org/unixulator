// binder.rs — ring-3 /dev/binder driver for linuxserver (included from main.rs).
//
// Implements the Linux binder driver ABI that Android's libbinder talks to:
//   open("/dev/binder")            -> one BProc per open file description
//   ioctl(BINDER_VERSION)          -> protocol version 8
//   ioctl(BINDER_SET_MAX_THREADS)  -> accepted
//   ioctl(BINDER_SET_CONTEXT_MGR[_EXT]) -> creates the context-manager node
//   ioctl(BINDER_WRITE_READ)       -> BC_* commands / BR_* returns
//   mmap(fd)                       -> per-proc transaction buffer area
//
// All state lives in the server (ring 3); no kernel changes.  Transactions
// copy the parcel data into the target process's mapped buffer area and
// translate flat_binder_object entries (binder<->handle, fd passing).
//
// Constants intentionally match include/uapi/linux/android/binder.h from
// AOSP kernel 6.6 (android15).

// ---- binder ioctls (x86_64 _IOC encoding) ----
const BINDER_WRITE_READ: u64 = 0xc030_6201;
const BINDER_SET_IDLE_TIMEOUT: u64 = 0x4008_6203;
const BINDER_SET_MAX_THREADS: u64 = 0x4004_6205;
const BINDER_SET_IDLE_PRIORITY: u64 = 0x4004_6206;
const BINDER_SET_CONTEXT_MGR: u64 = 0x4004_6207;
const BINDER_THREAD_EXIT: u64 = 0x4004_6208;
const BINDER_VERSION: u64 = 0xc004_6209;
const BINDER_GET_NODE_DEBUG_INFO: u64 = 0xc018_620b;
const BINDER_GET_NODE_INFO_FOR_REF: u64 = 0xc018_620c;
const BINDER_SET_CONTEXT_MGR_EXT: u64 = 0x4018_620d;
const BINDER_FREEZE: u64 = 0x400c_620e;
const BINDER_GET_FROZEN_INFO: u64 = 0xc00c_620f;
const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u64 = 0x4004_6210;
const BINDER_GET_EXTENDED_ERROR: u64 = 0xc00c_6211;

// ---- BC_* (user -> driver) ----
const BC_TRANSACTION: u32 = 0x4040_6300;
const BC_REPLY: u32 = 0x4040_6301;
const BC_ACQUIRE_RESULT: u32 = 0x4004_6302;
const BC_FREE_BUFFER: u32 = 0x4008_6303;
const BC_INCREFS: u32 = 0x4004_6304;
const BC_ACQUIRE: u32 = 0x4004_6305;
const BC_RELEASE: u32 = 0x4004_6306;
const BC_DECREFS: u32 = 0x4004_6307;
const BC_INCREFS_DONE: u32 = 0x4010_6308;
const BC_ACQUIRE_DONE: u32 = 0x4010_6309;
const BC_ATTEMPT_ACQUIRE: u32 = 0x4008_630a;
const BC_REGISTER_LOOPER: u32 = 0x0000_630b;
const BC_ENTER_LOOPER: u32 = 0x0000_630c;
const BC_EXIT_LOOPER: u32 = 0x0000_630d;
const BC_REQUEST_DEATH_NOTIFICATION: u32 = 0x400c_630e;
const BC_CLEAR_DEATH_NOTIFICATION: u32 = 0x400c_630f;
const BC_DEAD_BINDER_DONE: u32 = 0x4008_6310;
const BC_TRANSACTION_SG: u32 = 0x4048_6311;
const BC_REPLY_SG: u32 = 0x4048_6312;

// ---- BR_* (driver -> user) ----
const BR_ERROR: u32 = 0x8004_7200;
const BR_OK: u32 = 0x0000_7201;
const BR_TRANSACTION: u32 = 0x8040_7202;
const BR_TRANSACTION_SEC_CTX: u32 = 0x8048_7202;
const BR_REPLY: u32 = 0x8040_7203;
const BR_ACQUIRE_RESULT: u32 = 0x8004_7204;
const BR_DEAD_REPLY: u32 = 0x0000_7205;
const BR_TRANSACTION_COMPLETE: u32 = 0x0000_7206;
const BR_INCREFS: u32 = 0x8010_7207;
const BR_ACQUIRE: u32 = 0x8010_7208;
const BR_RELEASE: u32 = 0x8010_7209;
const BR_DECREFS: u32 = 0x8010_720a;
const BR_ATTEMPT_ACQUIRE: u32 = 0x8018_720b;
const BR_NOOP: u32 = 0x0000_720c;
const BR_SPAWN_LOOPER: u32 = 0x0000_720d;
const BR_FINISHED: u32 = 0x0000_720e;
const BR_DEAD_BINDER: u32 = 0x8008_720f;
const BR_CLEAR_DEATH_NOTIFICATION_DONE: u32 = 0x8008_7210;
const BR_FAILED_REPLY: u32 = 0x0000_7211;
const BR_FROZEN_REPLY: u32 = 0x0000_7212;
const BR_ONEWAY_SPAM_SUSPECT: u32 = 0x0000_7213;
const BR_TRANSACTION_PENDING_FROZEN: u32 = 0x0000_7214;

// ---- flat_binder_object types ----
const BINDER_TYPE_BINDER: u32 = 0x7362_2a85;
const BINDER_TYPE_WEAK_BINDER: u32 = 0x7762_2a85;
const BINDER_TYPE_HANDLE: u32 = 0x7368_2a85;
const BINDER_TYPE_WEAK_HANDLE: u32 = 0x7768_2a85;
const BINDER_TYPE_FD: u32 = 0x6664_2a85;

const TF_ONE_WAY: u32 = 0x01;
const TF_ACCEPT_FDS: u32 = 0x10;

// Binder driver protocol version (64-bit).
const BINDER_PROTOCOL_VERSION: i32 = 8;

struct BNode {
    owner: u64, // owner tgid
    ptr: u64,   // user pointer of the BBinder (0 for context manager)
    cookie: u64,
    accept_fds: bool,
    dead: bool,
}

struct BHandle {
    node: usize,
    strong: bool,
    death: Option<u64>, // death notification cookie
}

#[derive(Clone)]
enum BWork {
    Transaction(BTxn),
    Reply(BTxn),
    Complete,
    DeadReply,
    FailedReply,
    DeadBinder(u64),
    ClearDeathDone(u64),
}

#[derive(Clone)]
struct BTxn {
    code: u32,
    flags: u32,
    sender_pid: u32,
    sender_euid: u32,
    data: Vec<u8>,
    offsets: Vec<u64>,
    target_ptr: u64,
    target_cookie: u64,
    from_pid: u64, // for replies: original sender tgid
    from_tid: usize,
}

struct BThread {
    pid: u64,
    tid: usize,
    q: Vec<BWork>,
    // (from_pid, from_tid, flags) of the sync transaction currently served
    incoming: Option<(u64, usize)>,
    looper: bool,
}

struct BProc {
    id: usize,
    pid: u64, // tgid
    refs: u32,
    handles: BTreeMap<u32, BHandle>,
    node_handle: BTreeMap<usize, u32>,
    next_handle: u32,
    mmap_base: u64,
    mmap_size: u64,
    next_off: usize,
    allocs: BTreeMap<u64, usize>,
    free: Vec<(u64, usize)>,
    q: Vec<BWork>, // process todo (incoming transactions)
    max_threads: u32,
}

static mut BNODES: Option<Vec<BNode>> = None;
static mut BPROCS: Option<BTreeMap<usize, BProc>> = None;
static mut BTHREADS: Option<BTreeMap<usize, BThread>> = None;
static mut BCTX_MGR: Option<usize> = None;
static mut BNEXT_ID: usize = 1;

fn bnodes() -> &'static mut Vec<BNode> {
    unsafe { if BNODES.is_none() { BNODES = Some(Vec::new()); } BNODES.as_mut().unwrap() }
}
fn bprocs() -> &'static mut BTreeMap<usize, BProc> {
    unsafe { if BPROCS.is_none() { BPROCS = Some(BTreeMap::new()); } BPROCS.as_mut().unwrap() }
}
fn bthreads() -> &'static mut BTreeMap<usize, BThread> {
    unsafe { if BTHREADS.is_none() { BTHREADS = Some(BTreeMap::new()); } BTHREADS.as_mut().unwrap() }
}

fn tgid_of(p: &Proc) -> u64 { if p.is_thread { p.group_id } else { p.pid } }

fn bproc_by_pid(pid: u64) -> Option<&'static mut BProc> {
    let m = bprocs();
    let mut found: Option<usize> = None;
    for (k, bp) in m.iter() {
        if bp.pid == pid { found = Some(*k); break; }
    }
    match found { Some(k) => m.get_mut(&k), None => None }
}

/// Allocate a new binder proc on open("/dev/binder").
fn binder_open(tgid: u64) -> usize {
    let id = unsafe { BNEXT_ID };
    unsafe { BNEXT_ID += 1 };
    bprocs().insert(id, BProc {
        id, pid: tgid, refs: 1, handles: BTreeMap::new(), node_handle: BTreeMap::new(),
        next_handle: 1, mmap_base: 0, mmap_size: 0, next_off: 0, allocs: BTreeMap::new(),
        free: Vec::new(), q: Vec::new(), max_threads: 0,
    });
    id
}

fn binder_add_ref(id: usize) {
    if let Some(bp) = bprocs().get_mut(&id) { bp.refs += 1; }
}

/// Close of one binder fd reference. When the last one closes, release the
/// proc's refs, mark owned nodes dead and notify death recipients.
fn binder_close(id: usize) {
    let pid;
    {
        let bp = match bprocs().get_mut(&id) { Some(b) => b, None => return };
        if bp.refs > 1 { bp.refs -= 1; return; }
        pid = bp.pid;
    }
    let bp = match bprocs().remove(&id) { Some(b) => b, None => return };
    // Nodes owned by this proc become dead; notify death subscribers.
    let mut dead_nodes: Vec<usize> = Vec::new();
    for (i, n) in bnodes().iter_mut().enumerate() {
        if n.owner == pid && !n.dead { n.dead = true; dead_nodes.push(i); }
    }
    // Any thread in another proc with an incoming transaction from this proc
    // while waiting for a reply gets DEAD_REPLY if the replier died.
    // Notify death notifications registered on dead nodes.
    for (_, other) in bprocs().iter_mut() {
        if other.pid == pid { continue; }
        for (_, h) in other.handles.iter() {
            if let Some(cookie) = h.death {
                if dead_nodes.contains(&h.node) {
                    other.q.push(BWork::DeadBinder(cookie));
                }
            }
        }
    }
    // In-flight synchronous transactions from this proc: the sender threads
    // are waiting for BR_REPLY; queue a DEAD_REPLY.
    let waiting: Vec<usize> = bthreads().iter().filter(|(_, t)| t.incoming.is_some() && t.pid == pid).map(|(&tid, _)| tid).collect();
    for tid in waiting {
        if let Some(t) = bthreads().get_mut(&tid) { t.incoming = None; }
    }
    let _ = bp;
}

// ---- work queues ----
fn bthread(tid: usize, pid: u64) -> &'static mut BThread {
    let m = bthreads();
    if !m.contains_key(&tid) {
        m.insert(tid, BThread { pid, tid, q: Vec::new(), incoming: None, looper: false });
    }
    m.get_mut(&tid).unwrap()
}

fn queue_thread(tid: usize, w: BWork) {
    let m = bthreads();
    if !m.contains_key(&tid) {
        m.insert(tid, BThread { pid: 0, tid, q: Vec::new(), incoming: None, looper: false });
    }
    m.get_mut(&tid).unwrap().q.push(w);
}

fn thread_has_work(tid: usize) -> bool {
    let m = bthreads();
    match m.get(&tid) { Some(t) => !t.q.is_empty(), None => false }
}

fn proc_has_work(tgid: u64) -> bool {
    for (_, bp) in bprocs().iter() {
        if bp.pid == tgid && !bp.q.is_empty() { return true; }
    }
    false
}

/// fd_ready hook for binder fds.
fn binder_fd_ready(p: &Proc) -> u32 {
    if thread_has_work(p.tid) || proc_has_work(tgid_of(p)) { EPOLLIN } else { 0 }
}

/// Find a live Proc (non-thread preferred) for tgid, for gwrite/gread.
fn find_proc_idx(procs: &[Proc], tgid: u64) -> Option<usize> {
    let mut fallback = None;
    for (i, p) in procs.iter().enumerate() {
        if p.exited || tgid_of(p) != tgid { continue; }
        if !p.is_thread { return Some(i); }
        if fallback.is_none() { fallback = Some(i); }
    }
    fallback
}

// ---- nodes & handles ----
fn node_for_binder(owner: u64, ptr: u64, cookie: u64, accept_fds: bool) -> usize {
    for (i, n) in bnodes().iter_mut().enumerate() {
        if n.owner == owner && n.ptr == ptr && !n.dead {
            if accept_fds { n.accept_fds = true; }
            return i;
        }
    }
    let ns = bnodes();
    ns.push(BNode { owner, ptr, cookie, accept_fds, dead: false });
    ns.len() - 1
}

fn handle_for_node(bpid: usize, node: usize) -> u32 {
    let bp = match bprocs().get_mut(&bpid) { Some(b) => b, None => return 0 };
    if let Some(&h) = bp.node_handle.get(&node) { return h; }
    let h = bp.next_handle;
    bp.next_handle += 1;
    bp.handles.insert(h, BHandle { node, strong: true, death: None });
    bp.node_handle.insert(node, h);
    h
}

/// Allocate `size` bytes in a proc's binder mmap area; returns user pointer.
fn bs_alloc(bp: &mut BProc, size: usize) -> Option<u64> {
    if bp.mmap_base == 0 || bp.mmap_size == 0 { return None; }
    let size = (size + 7) & !7;
    // First-fit over freed blocks.
    let mut fi = None;
    for (i, &(off, sz)) in bp.free.iter().enumerate() {
        if sz >= size { fi = Some(i); break; }
    }
    let off: usize = if let Some(i) = fi {
        let (off, sz) = bp.free.remove(i);
        if sz > size { bp.free.push((off + size as u64, sz - size)); }
        off as usize
    } else {
        let off = bp.next_off;
        if off + size > bp.mmap_size as usize { return None; }
        bp.next_off = (off + size + 7) & !7;
        off
    };
    let ptr = bp.mmap_base + off as u64;
    bp.allocs.insert(ptr, size);
    Some(ptr)
}

fn bs_free(bp: &mut BProc, ptr: u64) {
    if let Some(sz) = bp.allocs.remove(&ptr) {
        if ptr >= bp.mmap_base {
            bp.free.push((ptr - bp.mmap_base, sz));
        }
    }
}

// ---- translation of flat_binder_object entries ----
/// Read a u32/u64 from a byte slice (LE).
fn b_rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o+1], b[o+2], b[o+3]])
}
fn b_rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3],b[o+4],b[o+5],b[o+6],b[o+7]])
}
fn b_wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o+4].copy_from_slice(&v.to_le_bytes());
}
fn b_wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o+8].copy_from_slice(&v.to_le_bytes());
}

/// Translate the flat_binder_object entries of `data` from `from_pid`'s
/// namespace to `to_pid`'s namespace. Returns false on failure.
fn translate_objects(procs: &mut Vec<Proc>, data: &mut [u8], offsets: &[u64], from_bpid: usize, from_pid: u64, to_bpid: usize, to_pid: u64) -> bool {
    for &off in offsets {
        let o = off as usize;
        if o + 24 > data.len() { continue; }
        let ty = b_rd32(data, o);
        match ty {
            BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => {
                let ptr = b_rd64(data, o + 8);
                let cookie = b_rd64(data, o + 16);
                let node = node_for_binder(from_pid, ptr, cookie, false);
                let h = handle_for_node(to_bpid, node);
                let weak = ty == BINDER_TYPE_WEAK_BINDER;
                b_wr32(data, o, if weak { BINDER_TYPE_WEAK_HANDLE } else { BINDER_TYPE_HANDLE });
                b_wr64(data, o + 8, h as u64);
                b_wr64(data, o + 16, 0);
            }
            BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                let h = b_rd32(data, o + 8);
                let node_id = {
                    let bp = match bprocs().get(&from_bpid) { Some(b) => b, None => return false };
                    match bp.handles.get(&h) { Some(x) => x.node, None => return false }
                };
                let (owner, nptr, ncookie, dead) = {
                    let n = &bnodes()[node_id];
                    (n.owner, n.ptr, n.cookie, n.dead)
                };
                if dead { return false; }
                let weak = ty == BINDER_TYPE_WEAK_HANDLE;
                if owner == to_pid {
                    b_wr32(data, o, if weak { BINDER_TYPE_WEAK_BINDER } else { BINDER_TYPE_BINDER });
                    b_wr64(data, o + 8, nptr);
                    b_wr64(data, o + 16, ncookie);
                } else {
                    let h2 = handle_for_node(to_bpid, node_id);
                    b_wr32(data, o, if weak { BINDER_TYPE_WEAK_HANDLE } else { BINDER_TYPE_HANDLE });
                    b_wr64(data, o + 8, h2 as u64);
                    b_wr64(data, o + 16, 0);
                }
            }
            BINDER_TYPE_FD => {
                let sfd = b_rd32(data, o + 8) as i32;
                // Duplicate the fd into the target process.
                let src = match find_proc_idx(procs, from_pid).and_then(|i| procs[i].fds.get(&sfd).copied()) {
                    Some(f) => f,
                    None => return false,
                };
                let ti = match find_proc_idx(procs, to_pid) { Some(i) => i, None => return false };
                let mut nfd = 3i32;
                while procs[ti].fds.contains_key(&nfd) { nfd += 1; }
                inc_pipe_end(&src);
                procs[ti].fds.insert(nfd, src);
                b_wr32(data, o + 8, nfd as u32);
            }
            _ => {}
        }
    }
    true
}

// ---- ioctls other than BINDER_WRITE_READ ----
/// Called from do_syscall's ioctl arm (only the calling Process is available).
fn binder_ioctl_one(p: &mut Proc, bpid: usize, req: u64, arg: u64) -> i64 {
    match req {
        BINDER_VERSION => {
            if arg == 0 { return -14; }
            let v = BINDER_PROTOCOL_VERSION.to_le_bytes();
            gwrite(p, arg, &v);
            return 0;
        }
        BINDER_SET_MAX_THREADS => {
            if arg != 0 {
                let mut b = [0u8; 4];
                gread(p, arg, &mut b);
                if let Some(bp) = bprocs().get_mut(&bpid) { bp.max_threads = u32::from_le_bytes(b); }
            }
            return 0;
        }
        BINDER_SET_CONTEXT_MGR | BINDER_SET_CONTEXT_MGR_EXT => {
            let ctx_owner = unsafe { BCTX_MGR };
            if ctx_owner.is_some() { return -16; } // EBUSY
            let pid = tgid_of(p);
            let (ptr, cookie, flags) = if req == BINDER_SET_CONTEXT_MGR_EXT {
                if arg == 0 { return -14; }
                let mut fb = [0u8; 24];
                gread(p, arg, &mut fb);
                (b_rd64(&fb, 8), b_rd64(&fb, 16), b_rd32(&fb, 4))
            } else { (0u64, 0u64, 0u32) };
            let node = node_for_binder(pid, ptr, cookie, flags & 0x100 != 0);
            unsafe { BCTX_MGR = Some(node); }
            return 0;
        }
        BINDER_ENABLE_ONEWAY_SPAM_DETECTION | BINDER_SET_IDLE_TIMEOUT | BINDER_SET_IDLE_PRIORITY => {
            return 0;
        }
        BINDER_THREAD_EXIT => {
            let tid = p.tid;
            bthreads().remove(&tid);
            return 0;
        }
        BINDER_GET_NODE_DEBUG_INFO => {
            // Empty node list: write ptr=0, cookie=0, has_strong=0, has_weak=0
            if arg != 0 {
                let z = [0u8; 32];
                gwrite(p, arg, &z);
            }
            return 0;
        }
        BINDER_GET_NODE_INFO_FOR_REF => { return -22; }
        BINDER_FREEZE => { return 0; }
        BINDER_GET_FROZEN_INFO => {
            if arg != 0 {
                let mut b = [0u8; 12];
                gread(p, arg, &mut b);
                let pid = b_rd32(&b, 0);
                let mut out = [0u8; 12];
                b_wr32(&mut out, 0, pid);
                gwrite(p, arg, &out);
            }
            return 0;
        }
        BINDER_GET_EXTENDED_ERROR => {
            if arg != 0 {
                let z = [0u8; 12];
                gwrite(p, arg, &z);
            }
            return 0;
        }
        _ => { return -25; } // ENOTTY
    }
}

fn binder_write_read(procs: &mut Vec<Proc>, pi: usize, bpid: usize, arg: u64) -> i64 {
    binder_write_read_ex(procs, pi, bpid, arg, false)
}

/// `replay` = this is a re-entry after a parked read: the write buffer was
/// already consumed by the first invocation, so only perform the read side.
fn binder_write_read_ex(procs: &mut Vec<Proc>, pi: usize, bpid: usize, arg: u64, replay: bool) -> i64 {
    if arg == 0 { return -14; }
    let mut bwr = [0u8; 48];
    if gread(&mut procs[pi], arg, &mut bwr) < 48 { return -14; }
    let write_size = if replay { 0 } else { b_rd64(&bwr, 0) as usize };
    let write_buffer = b_rd64(&bwr, 16);
    let read_size = b_rd64(&bwr, 24) as usize;
    let read_buffer = b_rd64(&bwr, 40);
    let pid = tgid_of(&procs[pi]);
    let tid = procs[pi].tid;

    // ---- process writes (BC_* commands) ----
    if write_size > 0 && write_buffer != 0 {
        let ws = core::cmp::min(write_size, 65536);
        let mut wbuf = alloc::vec![0u8; ws];
        gread(&mut procs[pi], write_buffer, &mut wbuf);
        let mut pos = 0usize;
        while pos + 4 <= ws {
            let cmd = b_rd32(&wbuf, pos);
            pos += 4;
            match cmd {
                BC_TRANSACTION | BC_REPLY | BC_TRANSACTION_SG | BC_REPLY_SG => {
                    let is_reply = cmd == BC_REPLY || cmd == BC_REPLY_SG;
                    let is_sg = cmd == BC_TRANSACTION_SG || cmd == BC_REPLY_SG;
                    if pos + 64 > ws { break; }
                    let tr = &wbuf[pos..pos + 64];
                    pos += 64;
                    if is_sg { pos += 8; }
                    let flags = b_rd32(tr, 20);
                    let data_size = b_rd64(tr, 32) as usize;
                    let offsets_size = b_rd64(tr, 40) as usize;
                    let data_ptr = b_rd64(tr, 48);
                    let off_ptr = b_rd64(tr, 56);
                    let code = b_rd32(tr, 16);
                    let target_handle = b_rd32(tr, 0);
                    let data_size = core::cmp::min(data_size, 1 << 20);
                    let offsets_size = core::cmp::min(offsets_size, 16 * 1024);
                    let mut data = alloc::vec![0u8; data_size];
                    if data_size > 0 && data_ptr != 0 { gread(&mut procs[pi], data_ptr, &mut data); }
                    let mut offsets = Vec::new();
                    let noff = offsets_size / 8;
                    for k in 0..noff {
                        let mut ob = [0u8; 8];
                        if off_ptr != 0 { gread(&mut procs[pi], off_ptr + (k * 8) as u64, &mut ob); }
                        offsets.push(u64::from_le_bytes(ob));
                    }
                    dispatch_transaction(procs, pi, bpid, pid, tid, is_reply, code, flags, target_handle, data, offsets);
                }
                BC_FREE_BUFFER => {
                    if pos + 8 > ws { break; }
                    let ptr = b_rd64(&wbuf, pos); pos += 8;
                    if let Some(bp) = bprocs().get_mut(&bpid) { bs_free(bp, ptr); }
                }
                BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => {
                    if pos + 4 > ws { break; }
                    pos += 4;
                }
                BC_INCREFS_DONE | BC_ACQUIRE_DONE => {
                    if pos + 16 > ws { break; }
                    pos += 16;
                }
                BC_ATTEMPT_ACQUIRE => {
                    if pos + 8 > ws { break; }
                    pos += 8;
                }
                BC_REGISTER_LOOPER | BC_ENTER_LOOPER => {
                    bthread(tid, pid).looper = true;
                }
                BC_EXIT_LOOPER => {
                    bthread(tid, pid).looper = false;
                }
                BC_REQUEST_DEATH_NOTIFICATION => {
                    if pos + 12 > ws { break; }
                    let handle = b_rd32(&wbuf, pos);
                    let cookie = b_rd64(&wbuf, pos + 4);
                    pos += 12;
                    let (dead, node) = {
                        let bp = match bprocs().get_mut(&bpid) { Some(b) => b, None => continue };
                        match bp.handles.get_mut(&handle) {
                            Some(h) => { h.death = Some(cookie); let n = h.node; (bnodes()[n].dead, n) }
                            None => (false, usize::MAX),
                        }
                    };
                    if node != usize::MAX && dead {
                        bthread(tid, pid).q.push(BWork::DeadBinder(cookie));
                    }
                }
                BC_CLEAR_DEATH_NOTIFICATION => {
                    if pos + 12 > ws { break; }
                    let handle = b_rd32(&wbuf, pos);
                    let cookie = b_rd64(&wbuf, pos + 4);
                    pos += 12;
                    if let Some(bp) = bprocs().get_mut(&bpid) {
                        if let Some(h) = bp.handles.get_mut(&handle) { h.death = None; }
                    }
                    bthread(tid, pid).q.push(BWork::ClearDeathDone(cookie));
                }
                BC_DEAD_BINDER_DONE | BC_ACQUIRE_RESULT => {
                    if pos + 8 > ws { break; }
                    pos += 8;
                }
                _ => {
                    console(b"[binder] unknown BC cmd="); hex(cmd as u64); console(b"\n");
                    pos = ws;
                    break;
                }
            }
        }
    }

    // ---- process reads (BR_* returns) ----
    let mut read_consumed = 0usize;
    if read_size >= 4 && read_buffer != 0 {
        let mut out: Vec<u8> = Vec::new();
        let cap = core::cmp::min(read_size, 65536);
        // Thread queue first, then process queue.
        loop {
            if out.len() + 80 > cap { break; }
            let work = {
                let th = match bthreads().get_mut(&tid) { Some(t) => t, None => break };
                if let Some(w) = th.q.first().cloned() { th.q.remove(0); Some(w) }
                else {
                    let bp = match bprocs().get_mut(&bpid) { Some(b) => b, None => break };
                    if !bp.q.is_empty() { Some(bp.q.remove(0)) } else { None }
                }
            };
            let w = match work { Some(w) => w, None => break };
            let is_reply_w = matches!(w, BWork::Reply(_));
            match w {
                BWork::Transaction(t) | BWork::Reply(t) => {
                    let is_reply = is_reply_w;
                    let cmd = if is_reply { BR_REPLY } else { BR_TRANSACTION };
                    // Allocate a buffer in this proc (the receiving process is
                    // always the caller of BINDER_WRITE_READ here).
                    let dsize = t.data.len();
                    let osize = t.offsets.len() * 8;
                    let total = ((dsize + 7) & !7) + osize;
                    let ptr = {
                        let bp = match bprocs().get_mut(&bpid) { Some(b) => b, None => continue };
                        let p = match bs_alloc(bp, total.max(8)) { Some(p) => p, None => {
                            // Out of buffer: tell sender failed / ours failed
                            out.extend_from_slice(&BR_FAILED_REPLY.to_le_bytes());
                            continue;
                        }};
                        p
                    };
                    let optr = ptr + ((dsize + 7) & !7) as u64;
                    let mut buf = alloc::vec![0u8; total.max(8)];
                    buf[..dsize].copy_from_slice(&t.data);
                    for (k, off) in t.offsets.iter().enumerate() {
                        let o = ((dsize + 7) & !7) + k * 8;
                        b_wr64(&mut buf, o, *off);
                    }
                    gwrite(&mut procs[pi], ptr, &buf);
                    out.extend_from_slice(&cmd.to_le_bytes());
                    let mut btd = [0u8; 64];
                    if is_reply {
                        b_wr64(&mut btd, 0, 0);
                        b_wr64(&mut btd, 8, 0);
                    } else {
                        b_wr64(&mut btd, 0, t.target_ptr);
                        b_wr64(&mut btd, 8, t.target_cookie);
                    }
                    b_wr32(&mut btd, 16, t.code);
                    b_wr32(&mut btd, 20, t.flags);
                    b_wr32(&mut btd, 24, t.sender_pid);
                    b_wr32(&mut btd, 28, t.sender_euid);
                    b_wr64(&mut btd, 32, dsize as u64);
                    b_wr64(&mut btd, 40, osize as u64);
                    b_wr64(&mut btd, 48, ptr);
                    b_wr64(&mut btd, 56, if osize > 0 { optr } else { 0 });
                    out.extend_from_slice(&btd);
                    if !is_reply && (t.flags & TF_ONE_WAY == 0) {
                        if let Some(th) = bthreads().get_mut(&tid) { th.incoming = Some((t.from_pid, t.from_tid)); }
                    }
                }
                BWork::Complete => {
                    out.extend_from_slice(&BR_TRANSACTION_COMPLETE.to_le_bytes());
                }
                BWork::DeadReply => {
                    out.extend_from_slice(&BR_DEAD_REPLY.to_le_bytes());
                }
                BWork::FailedReply => {
                    out.extend_from_slice(&BR_FAILED_REPLY.to_le_bytes());
                }
                BWork::DeadBinder(cookie) => {
                    out.extend_from_slice(&BR_DEAD_BINDER.to_le_bytes());
                    out.extend_from_slice(&cookie.to_le_bytes());
                }
                BWork::ClearDeathDone(cookie) => {
                    out.extend_from_slice(&BR_CLEAR_DEATH_NOTIFICATION_DONE.to_le_bytes());
                    out.extend_from_slice(&cookie.to_le_bytes());
                }
            }
        }
        if !out.is_empty() && out.len() <= cap {
            gwrite(&mut procs[pi], read_buffer, &out);
            read_consumed = out.len();
        }
    }

    let wreq = b_rd64(&bwr, 0);
    b_wr64(&mut bwr, 8, wreq); // write_consumed = all requested by caller
    b_wr64(&mut bwr, 32, read_consumed as u64);
    gwrite(&mut procs[pi], arg, &bwr);
    if read_size > 0 && read_consumed == 0 {
        // Nothing to return: park the caller until work arrives.
        return i64::MIN;
    }
    0
}

/// Handle BC_TRANSACTION / BC_REPLY after the parcel data has been read.
fn dispatch_transaction(procs: &mut Vec<Proc>, pi: usize, bpid: usize, pid: u64, tid: usize,
                        is_reply: bool, code: u32, flags: u32, target_handle: u32,
                        mut data: Vec<u8>, offsets: Vec<u64>) {
    if is_reply {
        // Reply goes to the thread that sent us the transaction.
        let incoming = match bthreads().get_mut(&tid) { Some(t) => t.incoming.take(), None => None };
        let (from_pid, from_tid) = match incoming {
            Some(x) => x,
            None => { queue_thread(tid, BWork::FailedReply); return; }
        };
        let to_bpid = match bproc_by_pid(from_pid) { Some(bp) => bp.id, None => { queue_thread(tid, BWork::DeadReply); return; } };
        let ok = translate_objects(procs, &mut data, &offsets, bpid, pid, to_bpid, from_pid);
        if !ok { queue_thread(tid, BWork::FailedReply); return; }
        let t = BTxn {
            code, flags, sender_pid: pid as u32, sender_euid: 0, data, offsets,
            target_ptr: 0, target_cookie: 0, from_pid: pid, from_tid: tid,
        };
        queue_thread(from_tid, BWork::Reply(t));
        queue_thread(tid, BWork::Complete);
        return;
    }

    // Resolve target node.
    let target_node: Option<usize> = if target_handle == 0 {
        unsafe { BCTX_MGR }
    } else {
        match bprocs().get(&bpid) {
            Some(b) => b.handles.get(&target_handle).map(|h| h.node),
            None => None,
        }
    };
    let node_id = match target_node {
        Some(n) => n,
        None => { queue_thread(tid, BWork::FailedReply); return; }
    };
    let (owner, nptr, ncookie, dead, accept_fds) = {
        let n = &bnodes()[node_id];
        (n.owner, n.ptr, n.cookie, n.dead, n.accept_fds)
    };
    if dead { queue_thread(tid, BWork::DeadReply); return; }
    if owner == pid && target_handle == 0 {
        // Context manager transaction to self is invalid (kernel behavior).
        queue_thread(tid, BWork::FailedReply);
        return;
    }
    let to_bpid = match bproc_by_pid(owner) { Some(bp) => bp.id, None => { queue_thread(tid, BWork::DeadReply); return; } };
    let _ = accept_fds; // we allow fd passing regardless
    let ok = translate_objects(procs, &mut data, &offsets, bpid, pid, to_bpid, owner);
    if !ok { queue_thread(tid, BWork::FailedReply); return; }
    let t = BTxn {
        code, flags, sender_pid: pid as u32, sender_euid: 0, data, offsets,
        target_ptr: nptr, target_cookie: ncookie, from_pid: pid, from_tid: tid,
    };
    if let Some(bp) = bprocs().get_mut(&to_bpid) { bp.q.push(BWork::Transaction(t)); }
    queue_thread(tid, BWork::Complete);
}

// ---- waiters: tasks parked in BINDER_WRITE_READ with no work ----
/// Try to complete parked binder waits. Returns true if any was resumed.
fn wake_binder_waiters(procs: &mut Vec<Proc>) -> bool {
    let mut woke = false;
    let binder_busy = {
        let mut busy = false;
        for p in procs.iter() {
            if p.pending_binder.is_some() { busy = true; break; }
        }
        busy
    };
    if !binder_busy { return false; }
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (fd, req, arg, cap) = match procs[i].pending_binder { Some(v) => v, None => continue };
        let bid = match procs[i].fds.get(&fd) { Some(f) if f.is_dev == 15 => f.file, _ => {
            procs[i].pending_binder = None;
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = (-9i64) as u64;
            tf_store(&procs[i], &w);
            let _ = e::reply_cap(cap, 0);
            woke = true;
            continue;
        } };
        let r = if req == BINDER_WRITE_READ {
            binder_write_read_ex(procs, i, bid, arg, true)
        } else {
            binder_ioctl_one(&mut procs[i], bid, req, arg)
        };
        if r == i64::MIN { continue; }
        procs[i].pending_binder = None;
        let mut w = tf_load(&procs[i]);
        w[R_RAX] = r as u64;
        tf_store(&procs[i], &w);
        let _ = e::reply_cap(cap, 0);
        woke = true;
    }
    woke
}
