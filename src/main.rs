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
use crate::abi as e;

mod abi;
use ux_abi_layout as abi_layout;
use ux_hostsys as hostsys;
mod drm_virt;
pub use drm_virt::{DRM_DEV_CARD, DRM_DEV_RENDER, drm_ioctl};
mod service;
pub use easy_abirt::mem::*;
use easy_abirt::mem;



// Lightweight performance counters (enabled by LSRV_STATS env from the zone):
// every 1024 syscalls (and once per 10 s) print the event counts so a slow
// guest component can be diagnosed from the serial log.
static mut STAT_ON: bool = false;
static mut SOCKDBG: bool = false;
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
static mut ST_EXEC_NS: [u64; 5] = [0; 5]; // 0 total, 1 clear_mem, 2 elf_head, 3 load_elf, 4 stack
static mut ST_EXEC_N: u64 = 0;
static mut ST_EXEC_SW: [u64; 4] = [0; 4]; // 0 switched, 1 no-vspace, 2 replace-fail, 3 ineligible
static mut ST_EXEC_SUB: [u64; 5] = [0; 5]; // 0 vspace_create, 1 detach, 2 replace, 3 cap_delete, 4 fallback
static mut ST_CD_VS: u64 = 0;
static mut ST_CD_DUP: u64 = 0;
static mut ST_CD_N: u64 = 0;
pub fn stats_enabled_pub() -> bool { stats_enabled() }
pub fn mono_ns_pub() -> u64 { mono_ns() }
pub fn stats_capdel_add(vs_ns: u64, dup_ns: u64, nk: u64) {
    unsafe { ST_CD_VS += vs_ns; ST_CD_DUP += dup_ns; ST_CD_N += nk; }
}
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
            if p.pending_select.is_some() { console(b" select"); }
            if let Some((fds_ptr, nfds, to, dl, _)) = p.pending_poll {
                console(b" poll to="); putn(to as u64);
                console(b" fds=");
                let mut out = alloc::vec![0u8; nfds * 8];
                for k in 0..nfds { let o = k*8; let mut b=[0u8;8]; let a=fds_ptr+(k as u64)*8; let pg=a&!0xfff; if let Some(pgx)=p.pages.get(&pg) { frame_read(pgx.slot,(a&0xfff) as usize,&mut b); out[o..o+8].copy_from_slice(&b); } }
                for k in 0..nfds {
                    let o = k * 8;
                    let fd = i32::from_le_bytes([out[o],out[o+1],out[o+2],out[o+3]]);
                    let ev = u16::from_le_bytes([out[o+4],out[o+5]]);
                    let di = p.fds.get(fd).map(|f| f.is_dev).unwrap_or(255);
                    let fi = p.fds.get(fd).map(|f| f.file).unwrap_or(0);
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
            if sleep_parked(p.tid) { console(b" sleep"); }
            if let Some((pfd, _, _, _, _)) = p.pending_poll { let _ = pfd; }
            if p.pending_pipe.is_none() && p.pending_epoll.is_none() && p.pending_poll.is_none() && p.pending_select.is_none() && !sleep_parked(p.tid) && p.futex_wait.is_none() {
                // dump all fds of this proc when it is parked on none of the known wait kinds
                console(b" fds:"); for (fd, f) in p.fds.iter() {
                    console(b" "); putn(fd as u64); console(b":d"); putn(f.is_dev as u64); console(b":f"); putn(f.file as u64);
                    if f.is_dev == 8 { if let Some(Some(ep)) = epolls().get(f.file) { console(b"[ep:"); for &(efd, _, _) in ep.fds.iter() { putn(efd as u64); console(b","); } console(b"]"); } }
                }
            }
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
                    if let Backing::File { idx, vaddr, off, .. } = vma.backing {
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
                    if let Backing::File { idx, vaddr, off, .. } = vma.backing {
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
                        if let Backing::File { idx, vaddr, off, .. } = vma.backing {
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
                    if let Backing::File { idx, vaddr, off, .. } = vma.backing {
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
                    let epid = p.fds.get(epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
                    if let Some(id) = epid {
                        if let Some(Some(e)) = epolls().get(id) {
                            console(b" watch=");
                            for &(fd, ev, _) in e.fds.iter() {
                                let di = p.fds.get(fd).map(|f| f.is_dev).unwrap_or(255);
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
        console(b" exec_n="); putn(ST_EXEC_N);
        console(b" exec_ms="); putn(ST_EXEC_NS[0]/1_000_000);
        console(b" exec_clr="); putn(ST_EXEC_NS[1]/1_000_000);
        console(b" exec_head="); putn(ST_EXEC_NS[2]/1_000_000);
        console(b" exec_ld="); putn(ST_EXEC_NS[3]/1_000_000);
        console(b" exec_stk="); putn(ST_EXEC_NS[4]/1_000_000);
        console(b" exec_sw="); putn(ST_EXEC_SW[0]);
        console(b" exec_novs="); putn(ST_EXEC_SW[1]);
        console(b" exec_repfail="); putn(ST_EXEC_SW[2]);
        console(b" exec_inel="); putn(ST_EXEC_SW[3]);
        console(b" sub_vs="); putn(ST_EXEC_SUB[0]/1_000_000);
        console(b" sub_det="); putn(ST_EXEC_SUB[1]/1_000_000);
        console(b" sub_rep="); putn(ST_EXEC_SUB[2]/1_000_000);
        console(b" sub_del="); putn(ST_EXEC_SUB[3]/1_000_000);
        console(b" cd_vs="); putn(ST_CD_VS/1_000_000);
        console(b" cd_dup="); putn(ST_CD_DUP/1_000_000);
        console(b" cd_n="); putn(ST_CD_N);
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
const EASYINFO_VA: u64 = 0x7f00_0000_8000;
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
/// Refresh the credentials fields of the EASYINFO fast-path page (fastlib
/// answers getuid/geteuid/... from it, so setuid must update it).
fn info_page_update_creds(p: &mut Proc) {
    #[cfg(target_os = "linux")]
    { let _ = p; return; }
    #[allow(unreachable_code)]
    {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&(p.uid as u64).to_le_bytes());
        b[8..16].copy_from_slice(&(p.gid as u64).to_le_bytes());
        b[16..24].copy_from_slice(&(p.euid as u64).to_le_bytes());
        b[24..32].copy_from_slice(&(p.egid as u64).to_le_bytes());
        gwrite(p, EASYINFO_VA + 3 * 8, &b);
    }
}

fn map_info_page(p: &mut Proc) -> bool {
    #[cfg(target_os = "linux")]
    { let _ = p; return false; }
    #[allow(unreachable_code)]
    {
        if map_fresh_page(p, EASYINFO_VA, P_READ | P_USER).is_none() { return false; }
        push_vma(p, Vma { start: EASYINFO_VA, end: EASYINFO_VA + 0x1000, rights: P_READ | P_USER, backing: Backing::Anon, flags: 0, committed: true });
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
        info[10] = e::counter_hz();   // Design D: TSC/counter Hz for guest vDSO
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
        p.pages.insert(VDSO_BASE + i as u64 * 0x1000, Page { slot: slots[i], objid: 0, cow: false, fb: false, shm: false, fcache: false , patched: false });
    }
    // Register a VMA so fork()/mprotect()/munmap() know the vDSO's rights
    // (without it fork would derive read-only rights from a missing VMA and
    // the child's first vDSO call would #PF -> SIGSEGV).
    push_vma(p, Vma { start: VDSO_BASE, end: VDSO_BASE + VDSO_PAGES * 0x1000, rights: rwx, backing: Backing::Anon, flags: 0, committed: true });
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





// ---- Linux stat layout helper (x86_64) ----
fn stat_mode(out: &mut [u8; 144], mode: u32, size: u64, ino: u64) {
    // Linux x86_64 struct stat layout (shared writer in `ux_unix::layout`).
    let _ = ux_unix::layout::write_stat(out, &ux_unix::layout::LINUX_X86_64_STAT, mode, size, ino);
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


/// POSIX record locks (fcntl F_SETLK/F_GETLK/F_OFD_*) and BSD flock(2).
///
/// One table for the whole server, keyed by a lock identity: the inode of the
/// file for OFD/POSIX locks, or the open-file-description (fd slot) for flock.
/// Linux semantics: same-process locks never conflict (the caller's own lock
/// is replaced), a conflicting lock owned by another process blocks F_SETLKW /
/// flock (we park the caller) or makes F_SETLK / LOCK_NB return EAGAIN.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LockKind { Read, Write }
#[derive(Clone)]
struct LockEntry {
    owner_pid: u64,      // process that owns the lock (for conflict checks)
    owner_ident: u64,    // unique per lock owner (pid or fd slot) so a re-lock replaces
    kind: LockKind,
    start: u64,          // byte range start
    len: u64,            // 0 = to EOF
    ofd: bool,           // true = OFD lock (released on last close), false = POSIX
    flock: bool,         // true = flock(2) entry
}
static mut LOCKS: Option<Vec<(u64, LockEntry)>> = None;
fn lock_table() -> &'static mut Vec<(u64, LockEntry)> {
    unsafe { if LOCKS.is_none() { LOCKS = Some(Vec::new()); } LOCKS.as_mut().unwrap() }
}
/// Lock identity for a file-backed fd: the VFS node index (or device id).
fn fd_lock_key(f: &Fd) -> u64 {
    if f.is_dev == 0 { (f.file as u64) << 4 | 1 } else { (f.is_dev as u64) << 40 | (f.file as u64) << 4 | 2 }
}
/// Stable per-open-file-description id (same for dup'd fds and fork copies, a
/// new one on every open). Used for flock ownership (Linux: flock is tied to
/// the open file description, not the fd number or pid) and OFD locks.
static mut OFD_NEXT: u64 = 1;
fn proc_open_key(p: &Proc, fd: i32) -> Option<u64> {
    p.open_key.get(&fd).copied()
}
/// Ensure `fd` has an open-file-description key (allocate on first use).
fn ensure_open_key(p: &mut Proc, fd: i32) -> u64 {
    if let Some(&k) = p.open_key.get(&fd) { return k; }
    let k = new_open_key();
    p.open_key.insert(fd, k);
    k
}
fn new_open_key() -> u64 {
    unsafe { let k = OFD_NEXT; OFD_NEXT += 1; k }
}
/// True when [start,end) overlaps a lock of the same owner identity.
fn same_owner_overlap(key: u64, ident: u64, flock: bool, start: u64, end: u64) -> bool {
    lock_table().iter().any(|(k, e)| *k == key && e.flock == flock && e.owner_ident == ident
        && e.start < end && start < (if e.len == 0 { u64::MAX } else { e.start.saturating_add(e.len) }))
}
fn drop_owner_range(key: u64, ident: u64, flock: bool, start: u64, end: u64) {
    lock_table().retain(|(k, e)| !(*k == key && e.flock == flock && e.owner_ident == ident
        && e.start < end && start < (if e.len == 0 { u64::MAX } else { e.start.saturating_add(e.len) })));
}
/// Remove the byte range [start,end) from this owner's locks, splitting any
/// overlapping lock into left/right pieces (Linux POSIX lock semantics: a new
/// lock or an unlock only replaces the overlapping part, not the whole lock).
fn trim_owner_locks(key: u64, ident: u64, flock: bool, start: u64, end: u64) {
    let t = lock_table();
    let mut out: Vec<(u64, LockEntry)> = Vec::new();
    for (k, e) in t.drain(..) {
        if k != key || e.flock != flock || e.owner_ident != ident { out.push((k, e)); continue; }
        let e_start = e.start;
        let e_end = if e.len == 0 { u64::MAX } else { e.start.saturating_add(e.len) };
        if e_start >= end || start >= e_end { out.push((k, e)); continue; }
        if e_start < start {
            let mut left = e.clone(); left.start = e_start; left.len = start - e_start;
            out.push((k, left));
        }
        if end < e_end {
            let mut right = e.clone(); right.start = end;
            right.len = if e_end == u64::MAX { 0 } else { e_end - end };
            out.push((k, right));
        }
    }
    *t = out;
}
/// True when a lock held by another owner conflicts with [start, end) and kind.
fn lock_conflicts(caller_pid: u64, caller_ident: u64, key: u64, kind: LockKind, start: u64, end: u64, flock: bool) -> Option<(u64, LockEntry)> {
    for (k, e) in lock_table().iter() {
        if *k != key || e.flock != flock { continue; }
        if e.owner_ident == caller_ident || e.owner_pid == caller_pid { continue; }
        let e_end = if e.len == 0 { u64::MAX } else { e.start.saturating_add(e.len) };
        if e.start < end && start < e_end {
            if kind == LockKind::Write || e.kind == LockKind::Write {
                return Some((*k, e.clone()));
            }
        }
    }
    None
}
fn lock_put(key: u64, e: LockEntry) {
    let t = lock_table();
    t.retain(|(k, x)| !(*k == key && x.owner_ident == e.owner_ident && x.flock == e.flock && x.start == e.start && x.len == e.len));
    t.push((key, e));
}
/// Release all locks owned by a process (process exit) or one lock identity.
fn lock_release_owner(pid: u64, ident: Option<u64>) {
    let t = lock_table();
    t.retain(|(_, e)| !(e.owner_pid == pid && ident.map_or(true, |i| e.owner_ident == i)));
}

/// inotify watches/events (P0.2). An inotify fd (is_dev==17) maps to an
/// InotifyInst; each instance has a watch list (wd -> path + mask) and a
/// queue of raw `inotify_event` records. VFS mutation points call
/// inotify_emit() which matches path prefixes and appends events, making the
/// fd readable (fd_ready checks the queue).
#[derive(Clone)]
struct InotifyWatch { wd: i32, path: Vec<u8>, mask: u32 }
struct InotifyInst { watches: Vec<InotifyWatch>, events: Vec<u8>, next_wd: i32 }
static mut INOTIFYS: Option<Vec<Option<InotifyInst>>> = None;
fn inotifys() -> &'static mut Vec<Option<InotifyInst>> {
    unsafe { if INOTIFYS.is_none() { INOTIFYS = Some(Vec::new()); } INOTIFYS.as_mut().unwrap() }
}
fn inotify_new() -> usize {
    let t = inotifys();
    let id = t.len();
    t.push(Some(InotifyInst { watches: Vec::new(), events: Vec::new(), next_wd: 1 }));
    id
}
/// Append one `struct inotify_event` (16-byte header + NUL-terminated name,
/// padded to 4 bytes) to every watch whose path is `dir` (for the entry
/// `name`) or whose path is the file itself (name empty).
/// Mask bits: IN_ACCESS=1 IN_MODIFY=2 IN_ATTRIB=4 IN_CLOSE_WRITE=8
/// IN_CLOSE_NOWRITE=0x10 IN_OPEN=0x20 IN_MOVED_FROM=0x40 IN_MOVED_TO=0x80
/// IN_CREATE=0x100 IN_DELETE=0x200 IN_DELETE_SELF=0x400 IN_MOVE_SELF=0x800
/// IN_IGNORED=0x8000 IN_ISDIR=0x40000000.
fn inotify_emit(ev_path: &[u8], mask: u32, _name: &[u8], is_dir: bool) {
    let (par, base) = split_parent(ev_path);
    let t = inotifys();
    let mut any = false;
    for inst in t.iter_mut() {
        let Some(inst) = inst.as_mut() else { continue };
        // collect (wd, ev_name) matches first to avoid borrow issues
        let mut matches: Vec<(i32, Vec<u8>)> = Vec::new();
        for w in inst.watches.iter() {
            if w.mask & mask == 0 { continue; }
            let ev_name: Vec<u8> = if w.path == ev_path { Vec::new() }
                else if w.path == par { base.clone() }
                else { continue };
            matches.push((w.wd, ev_name));
        }
        for (wd, ev_name) in matches {
            // Linux inotify_event.len includes the NUL and the padding to a
            // 4-byte boundary (round_event_name_len): readers advance by
            // sizeof(header) + len, so len must be the padded size.
            let name_len = if ev_name.is_empty() { 0 } else { (ev_name.len() + 1 + 3) & !3 };
            let mut rec = Vec::with_capacity(16 + name_len);
            rec.extend_from_slice(&wd.to_le_bytes());
            rec.extend_from_slice(&(mask | if is_dir { 0x4000_0000 } else { 0 }).to_le_bytes());
            rec.extend_from_slice(&0u32.to_le_bytes());
            rec.extend_from_slice(&(name_len as u32).to_le_bytes());
            rec.extend_from_slice(&ev_name);
            if !ev_name.is_empty() { rec.push(0); while rec.len() % 4 != 0 { rec.push(0); } }
            inst.events.extend_from_slice(&rec);
            any = true;
        }
    }
    if any { mark_io_dirty(); }
}
/// Emit an event for `path` (basename in the parent-dir watch, empty for a
/// watch on the file itself).
fn inotify_path(path: &[u8], mask: u32, is_dir: bool) {
    inotify_emit(path, mask, b"", is_dir);
}
/// Parent directory of an absolute path (path_parent in vfs_mod returns &[u8]).
fn path_parent_dir(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&c| c == b'/') {
        Some(0) => b"/",
        Some(i) => &path[..i],
        None => b"/",
    }
}
/// Split an absolute path into (parent_dir, basename).
fn split_parent(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match path.iter().rposition(|&c| c == b'/') {
        Some(0) => (b"/".to_vec(), path[1..].to_vec()),
        Some(i) => (path[..i].to_vec(), path[i + 1..].to_vec()),
        None => (b"/".to_vec(), path.to_vec()),
    }
}
/// inotify mask filter for a watch (IN_ALL_EVENTS = 0xfff, IN_ONLYDIR=0x1000000 etc.)
fn inotify_watch_match(wmask: u32, evmask: u32) -> bool {
    if wmask & 0x4000_0000 != 0 { return true; } // IN_ALL_EVENTS alias used by some callers
    (wmask & evmask) != 0 || (evmask & 0x8000 != 0) // IN_IGNORED always delivered
}

/// PTY / devpts (P0.10): master (/dev/ptmx) and slave (/dev/pts/N) ends of a
/// pseudo-terminal. Each pty has two byte queues (slave->master "out" and
/// master->slave "in"), a termios block and a winsize. is_dev 20 = master,
/// 21 = slave; Fd.file = pty id.
#[derive(Clone)]
struct Pty {
    out_q: Vec<u8>,      // written by slave, read by master
    in_q: Vec<u8>,       // written by master, read by slave
    termios: [u8; 44],
    winsize: [u8; 8],    // rows, cols, xpixel, ypixel (u16 each)
    locked: bool,        // TIOCSPTLCK: slave cannot be opened until 0
    master_open: bool,
    slave_open: bool,
    master_refs: u32,    // open file descriptions referencing the master
    slave_refs: u32,     // open file descriptions referencing the slave
}
static mut PTYS: Option<Vec<Option<Pty>>> = None;
fn ptys() -> &'static mut Vec<Option<Pty>> {
    unsafe { if PTYS.is_none() { PTYS = Some(Vec::new()); } PTYS.as_mut().unwrap() }
}
fn pty_new() -> usize {
    let t = ptys();
    let id = t.len();
    // Default termios (kernel termios2 layout, 44 bytes):
    //   [0..16] iflag/oflag/cflag/lflag, [16] c_line, [17..36] c_cc[19],
    //   [36..40] ispeed, [40..44] ospeed.  TCGETS writes the first 36 bytes
    //   (struct termios, NCCS=19), TCGETS2 writes 44 bytes.
    let mut termios = [0u8; 44];
    termios[0..4].copy_from_slice(&0o0000020u32.to_le_bytes()); // c_iflag
    termios[4..8].copy_from_slice(&0o0000005u32.to_le_bytes()); // c_oflag
    termios[8..12].copy_from_slice(&0o0000057u32.to_le_bytes()); // c_cflag
    termios[12..16].copy_from_slice(&0o0000053u32.to_le_bytes()); // c_lflag (ISIG|ICANON|ECHO)
    termios[17] = 3;  // VINTR
    termios[18] = 28; // VQUIT
    termios[19] = 127; // VERASE
    termios[20] = 21; // VKILL
    termios[21] = 4;  // VEOF
    termios[22] = 0;  // VTIME
    termios[23] = 1;  // VMIN
    termios[24] = 19; // VSUSP
    termios[25] = 0;  // VSTART
    termios[26] = 0;  // VSTOP
    termios[36..40].copy_from_slice(&0x0fu32.to_le_bytes()); // ispeed B38400
    termios[40..44].copy_from_slice(&0x0fu32.to_le_bytes()); // ospeed B38400
    let mut winsize = [0u8; 8];
    winsize[0..2].copy_from_slice(&24u16.to_le_bytes());
    winsize[2..4].copy_from_slice(&80u16.to_le_bytes());
    t.push(Some(Pty { out_q: Vec::new(), in_q: Vec::new(), termios, winsize, locked: false, master_open: true, slave_open: false, master_refs: 1, slave_refs: 0 }));
    id
}

/// POSIX timers (P0.6): timer_create/settime/gettime/getoverrun/delete.
#[derive(Clone, Copy)]
struct PosixTimer { id: i32, owner_pid: u64, signo: i32, value: u64, next_ms: u64, interval_ms: u64, overrun: u32, armed: bool }
static mut PTIMERS: Option<Vec<Option<PosixTimer>>> = None;
fn ptimers() -> &'static mut Vec<Option<PosixTimer>> {
    unsafe { if PTIMERS.is_none() { PTIMERS = Some(Vec::new()); } PTIMERS.as_mut().unwrap() }
}
fn ptimer_alloc(owner: u64, signo: i32, value: u64) -> i32 {
    let t = ptimers();
    let id = t.len() as i32;
    t.push(Some(PosixTimer { id, owner_pid: owner, signo, value, next_ms: 0, interval_ms: 0, overrun: 0, armed: false }));
    id
}
fn ptimer_next_deadline() -> Option<u64> {
    let mut best: Option<u64> = None;
    for t in ptimers().iter().flatten() {
        if t.armed && t.next_ms != 0 { best = Some(match best { Some(b) => b.min(t.next_ms), None => t.next_ms }); }
    }
    best
}
fn ptimer_fire(procs: &mut Vec<Proc>, now: u64) -> bool {
    let mut fired = false;
    let mut hits: Vec<(u64, i32)> = Vec::new();
    for t in ptimers().iter_mut().flatten() {
        if t.armed && t.next_ms != 0 && now >= t.next_ms {
            hits.push((t.owner_pid, t.signo));
            if t.interval_ms != 0 { t.next_ms = now.saturating_add(t.interval_ms); t.overrun = t.overrun.saturating_add(1); }
            else { t.armed = false; t.next_ms = 0; }
            fired = true;
        }
    }
    for (pid, sig) in hits {
        if let Some(p) = procs.iter_mut().find(|p| p.pid == pid && !p.exited) {
            if sig > 0 { p.sig.pending.push(sig as u32); }
        }
    }
    if fired { mark_io_dirty(); }
    fired
}

/// Mount table + mount namespace (P1.1).
/// Each process has a mnt_ns: an ordered list of mount entries; the root
/// entry ("/" -> kind Root) is implicit. A path is translated by the longest
/// matching mountpoint prefix: `/mnt/data/x` under a bind mount of `/src` maps
/// to `/src/x` in the real VFS. Mounts are copied on unshare(CLONE_NEWNS).
#[derive(Clone)]
pub struct MountEnt {
    pub mountpoint: Vec<u8>,
    pub source: Vec<u8>,   // real VFS path (bind source) or "/" for tmpfs/proc/sysfs
    pub fstype: u8,        // 0 bind, 1 tmpfs, 2 proc, 3 sysfs, 4 devpts, 5 overlay
    pub flags: u64,        // MS_RDONLY=1 etc.
    pub lowers: Vec<Vec<u8>>,  // overlay: lowerdir list (top first), real VFS paths
    pub upper: Vec<u8>,        // overlay: upperdir (writable), real VFS path
}
#[derive(Clone)]
pub struct MntNs {
    pub mounts: Vec<MountEnt>,
    pub root: Vec<u8>,     // pivot_root changes this ("/" by default)
}
impl MntNs {
    pub fn new() -> Self { MntNs { mounts: Vec::new(), root: b"/".to_vec() } }
}
/// Translate a normalized absolute path through the mount table: returns the
/// real VFS path. Longest mountpoint prefix wins; a bind mount maps the
/// remainder onto `source`; tmpfs/proc/sysfs keep their path (synthesized).
pub fn mnt_translate(ns: &MntNs, path: &[u8]) -> Vec<u8> {
    let mut best: Option<&MountEnt> = None;
    for m in ns.mounts.iter() {
        let mp = &m.mountpoint;
        let is_prefix = path == mp.as_slice() || (path.len() > mp.len() && path.starts_with(mp) && path[mp.len()] == b'/');
        if is_prefix {
            if best.map_or(true, |b| mp.len() > b.mountpoint.len()) { best = Some(m); }
        }
    }
    match best {
        Some(m) if m.fstype == 0 => {
            let rest = &path[m.mountpoint.len()..];
            if rest.is_empty() { m.source.clone() }
            else { let mut out = m.source.clone(); if out == b"/" { out.clear(); } out.extend_from_slice(rest); out }
        }
        Some(m) if m.fstype == 5 => {
            // overlay: map into the upperdir (writes go there); reads that miss
            // the upper fall back to the lowerdirs (see mnt_overlay_lower).
            let rest = &path[m.mountpoint.len()..];
            if m.upper.is_empty() { path.to_vec() }
            else { let mut out = m.upper.clone(); if out == b"/" { out.clear(); } out.extend_from_slice(rest); out }
        }
        _ => path.to_vec(),
    }
}
/// For a visible path under an overlay mount, return the candidate lower
/// paths (top-first) for the same remainder, or empty if not an overlay.
pub fn mnt_overlay_lower(ns: &MntNs, path: &[u8]) -> Vec<Vec<u8>> {
    let mut best: Option<&MountEnt> = None;
    for m in ns.mounts.iter() {
        if m.fstype != 5 { continue; }
        let mp = &m.mountpoint;
        let is_prefix = path == mp.as_slice() || (path.len() > mp.len() && path.starts_with(mp) && path[mp.len()] == b'/');
        if is_prefix && best.map_or(true, |b| mp.len() > b.mountpoint.len()) { best = Some(m); }
    }
    let mut out = Vec::new();
    if let Some(m) = best {
        let rest = &path[m.mountpoint.len()..];
        for l in m.lowers.iter() {
            let mut p = l.clone(); if p == b"/" { p.clear(); } p.extend_from_slice(rest); out.push(p);
        }
    }
    out
}
/// True when `visible` is inside an overlay mount.
pub fn mnt_is_overlay(ns: &MntNs, path: &[u8]) -> bool {
    ns.mounts.iter().any(|m| { if m.fstype != 5 { return false; } let mp = &m.mountpoint; path == mp.as_slice() || (path.len() > mp.len() && path.starts_with(mp) && path[mp.len()] == b'/') })
}
/// Reverse translate a real VFS path to the process-visible path (for
/// readdir/getcwd and /proc/self/mountinfo). Longest matching bind source.
pub fn mnt_untranslate(ns: &MntNs, real: &[u8]) -> Vec<u8> {
    let mut best: Option<&MountEnt> = None;
    for m in ns.mounts.iter() {
        if m.fstype != 0 { continue; }
        let s = &m.source;
        let is_prefix = real == s.as_slice() || (real.len() > s.len() && real.starts_with(s) && real[s.len()] == b'/');
        if is_prefix && best.map_or(true, |b| s.len() > b.source.len()) { best = Some(m); }
    }
    match best {
        Some(m) => {
            let rest = &real[m.source.len()..];
            if rest.is_empty() { m.mountpoint.clone() }
            else { let mut out = m.mountpoint.clone(); if out == b"/" { out.clear(); } out.extend_from_slice(rest); out }
        }
        None => real.to_vec(),
    }
}
/// A process's mount namespace (shared across CLONE_VM threads and fork).
type MntNsRef = Shared<MntNs>;

/// PID namespace (P1.3): maps global pids to namespace-local pids. The root
/// namespace (id 0) is the identity mapping. unshare(CLONE_NEWPID) makes the
/// calling process's *children* enter a new namespace whose first process has
/// pid 1. `ns_pid` returns the visible pid in `ns_id`.
#[derive(Clone)]
pub struct PidNs {
    pub id: u32,
    /// global pid -> ns-local pid for pids created in this namespace
    pub map: BTreeMap<u64, u64>,
    pub next_local: u64,
    /// parent namespace id (for NSpid: nested levels)
    pub parent: u32,
}
static mut PID_NS: Option<Vec<PidNs>> = None;
fn pid_ns_table() -> &'static mut Vec<PidNs> {
    unsafe {
        if PID_NS.is_none() { PID_NS = Some(alloc::vec![PidNs { id: 0, map: BTreeMap::new(), next_local: 1, parent: 0 }]); }
        PID_NS.as_mut().unwrap()
    }
}
fn pid_ns_new(parent: u32) -> u32 {
    let t = pid_ns_table();
    let id = t.len() as u32;
    t.push(PidNs { id, map: BTreeMap::new(), next_local: 1, parent });
    id
}
/// Register a new global pid in namespace `ns` and return its local pid.
fn pid_ns_alloc(ns: u32, global: u64) -> u64 {
    let t = pid_ns_table();
    if ns as usize >= t.len() { return global; }
    let n = &mut t[ns as usize];
    let local = n.next_local; n.next_local += 1;
    n.map.insert(global, local);
    local
}
/// Visible pid of `global` in namespace `ns` (walks up parent namespaces).
fn pid_ns_visible(ns: u32, global: u64) -> u64 {
    let t = pid_ns_table();
    let mut cur = ns;
    let mut last = global;
    while (cur as usize) < t.len() {
        if let Some(&l) = t[cur as usize].map.get(&global) { last = l; }
        if t[cur as usize].parent == cur { break; }
        cur = t[cur as usize].parent;
        if cur == 0 { break; }
    }
    last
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
    /// Shared across CLONE_VM threads (same address space): a thread that
    /// grows the heap / mmaps must be seen by the leader and siblings.
    brk_cur: Shared<u64>,
    mmap_next: Shared<u64>,
    fs_base: u64,
    fds: Shared<ux_unix::fd::FdTable<Fd>>,
    closed012: u8,             // bitmask: fd 0/1/2 explicitly closed (absent != closed)
    exited: bool,
    exit_code: i32,
    parent_pid: u64,
    /// pending exec/fork state
    argv0: Vec<u8>,
    /// blocked in wait4/waitid: (want_pid, status_ptr/infop)
    wait_for: Option<(i64, u64)>,
    /// true when the blocked wait is waitid(247) (siginfo_t instead of status)
    wait_id: bool,
    /// saved one-shot Reply capability (TCB_SaveCaller) for a task parked on
    /// its wait4 fault message until a child exits
    wait_reply: Option<usize>,
    /// guest VA where the vDSO image is mapped (0 = none)
    vdso_base: u64,
    /// current working directory (absolute, normalized)
    cwd: Vec<u8>,
    /// per-fd open-file-description identity (flock/OFD locks): fd -> key
    open_key: BTreeMap<i32, u64>,
    /// mount namespace (P1.1)
    mnt_ns: MntNsRef,
    /// namespace flags set by unshare (CLONE_NEW* bits)
    ns_flags: u64,
    /// seccomp mode (0 disabled, 2 filter) + installed filter count
    seccomp_mode: u32,
    seccomp_filters: u32,
    /// capabilities: permitted/effective/inheritable/bounding (u64 bitmask)
    cap_permitted: u64,
    cap_effective: u64,
    /// blocked signal mask (rt_sigprocmask); blocked signals stay pending for signalfd
    sig_mask: u64,
    /// pid namespace id (P1.3)
    pid_ns: u32,
    /// network namespace id (P1.6): AF_UNIX listeners are scoped per netns
    net_ns: u32,
    /// set by unshare(CLONE_NEWNET): next forked child enters this new netns
    pending_net_ns: u32,
    /// set by unshare(CLONE_NEWPID): the next forked child enters this new ns
    pending_pid_ns: u32,
    /// UTS namespace: hostname / domainname (shared across threads)
    uts: Shared<(Vec<u8>, Vec<u8>)>,
    /// fds written to since open (IN_CLOSE_WRITE on close)
    fd_written: alloc::collections::BTreeSet<i32>,
    /// blocked syscall on a pipe: (fd, guest buf/ptr, len) + saved Reply cap
    pending_pipe: Option<(i32, u64, usize, bool)>, // (fd, ptr, len, is_write)
    pending_pipe_nr: u64,                          // syscall nr for re-dispatch (recvmsg/sendmsg)
    pending_pipe_args: [u64; 6],
    pending_pipe_reply: Option<usize>,
    /// parked in epoll_wait: (epfd, events_ptr, maxevents, timeout_ms, deadline_ms, saved Reply cap)
    pending_epoll: Option<(i32, u64, usize, i32, u64, usize)>,
    /// task parked in poll/ppoll: (fds_ptr, nfds, timeout_ms, deadline_ms, saved Reply cap)
    pending_poll: Option<(u64, usize, i64, u64, usize)>,
    /// parked in select/pselect6: (nfds, readfds_ptr, writefds_ptr, exceptfds_ptr, deadline_ms, saved Reply cap)
    pending_select: Option<(usize, u64, u64, u64, u64, usize)>,
    /// blocked in futex(FUTEX_WAIT): (uaddr, expected, saved Reply cap)
    futex_wait: Option<(u64, u32, usize)>,
    /// blocked in flock/fcntl lock: (fd, kind, saved Reply cap)
    flock_wait: Option<(i32, u32, usize)>,
    /// POSIX signal state (pending set, handler table, restorer, saved frame),
    /// shared Unix semantics in `ux_unix::signal`.
    sig: ux_unix::signal::SignalState,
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
    /// POSIX credentials (default root=0). setuid/setgid/setresuid track them so
    /// privilege-dropping programs (Wayfire refuses to run as root) work.
    uid: u32, euid: u32, gid: u32, egid: u32,
}

impl Proc {
    fn page_slot(&self, va: u64) -> Option<usize> {
        self.pages.get(&(va & !0xfff)).map(|p| p.slot)
    }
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
    /// displayd arena: N x 2 MiB Frames mapped contiguously at arena_va
    /// (empty = legacy per-page SharedPages path)
    arena_slots: Vec<usize>,
    arena_va: usize,
    arena_len: usize,
    buf: u8,
    pages: Vec<usize>, // legacy SharedPage cap slots (fallback path)
    map: BTreeMap<usize, usize>, // legacy page index -> server VA
    present: Vec<u8>, // last bytes written via write()/pwrite() (shadow for readback)
}
static mut FB_DEV: Option<FbDev> = None;
fn fb_dev() -> Option<&'static mut FbDev> { unsafe { FB_DEV.as_mut() } }
/// Server VA of a framebuffer shared page, mapped once and cached. Avoids a
/// PAGE_MAP invoke on every /dev/fb0 read/write and avoids re-triggering the
/// FRAME_MAP/PAGE_MAP VA-window collision on each access.
fn fb_page_va(page: usize) -> Option<usize> {
    let f = fb_dev()?;
    if !f.arena_slots.is_empty() {
        if page * 0x1000 >= f.arena_len { return None; }
        return Some(f.arena_va + page * 0x1000);
    }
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

// ---- Backing::External tag encoding (easy-abirt generic backing) ----
// Shared-memory object pages: tag = EXT_TAG_SHARED_MEM (1) | id << 8.
// DRM dumb buffers:          tag = EXT_TAG_SERVER_BASE + handle.
// /dev/fb0 shared pages:     tag = FB_TAG (EXT_TAG_SERVER_BASE + 0xffff_ffff).
const EXT_TAG_SHARED_MEM: u64 = easy_abirt::mem::EXT_TAG_SHARED_MEM;
const EXT_TAG_SERVER_BASE: u64 = easy_abirt::mem::EXT_TAG_SERVER_BASE;
const FB_TAG: u64 = EXT_TAG_SERVER_BASE + 0xffff_ffff;
#[inline]
fn shm_tag(id: usize) -> u64 { EXT_TAG_SHARED_MEM | ((id as u64) << 8) }
#[inline]
fn shm_tag_of(b: &Backing) -> Option<usize> {
    if let Backing::External { tag } = b {
        if *tag & 0xff == EXT_TAG_SHARED_MEM && *tag != FB_TAG { return Some((*tag >> 8) as usize); }
    }
    None
}
#[inline]
fn drm_tag(handle: u32) -> u64 { EXT_TAG_SERVER_BASE + handle as u64 }
#[inline]
fn drm_tag_of(b: &Backing) -> Option<u32> {
    if let Backing::External { tag } = b {
        if *tag >= EXT_TAG_SERVER_BASE && *tag < FB_TAG { return Some((*tag - EXT_TAG_SERVER_BASE) as u32); }
    }
    None
}

fn fb_init(env: &[Vec<u8>]) {
    let mut w = 64u32; let mut h = 48u32;
    for e in env {
        if let Some(r) = e.strip_prefix(b"FB0_W=") { w = parse_u32(r).unwrap_or(w); }
        if let Some(r) = e.strip_prefix(b"FB0_H=") { h = parse_u32(r).unwrap_or(h); }
    }
    // Preferred: coreland displayd owns the framebuffer arena; acquire a
    // scanout buffer and map the arena Frame into our VSpace (zero copy).
    if e::display_init() {
        if let Some((dw, dh)) = e::fb_geometry() {
            if let Some((slots, va, len, buf)) = e::fb_arena() {
                unsafe {
                    FB_DEV = Some(FbDev {
                        w: dw, h: dh,
                        arena_slots: slots.iter().map(|&s| s as usize).collect(),
                        arena_va: va as usize, arena_len: len as usize, buf,
                        pages: Vec::new(), map: BTreeMap::new(), present: Vec::new(),
                    });
                }
                return;
            }
        }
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
    unsafe { FB_DEV = Some(FbDev { w, h, arena_slots: Vec::new(), arena_va: 0, arena_len: 0, buf: 0, pages, map: BTreeMap::new(), present: Vec::new() }); }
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

// virtio-input backend: one coreland virtio-input endpoint (IF_INPUT). Events
// arrive as one word (type<<56 | code<<32 | value low 24) and are routed to
// the keyboard (dev 0) or mouse (dev 1) queue by event type.
static mut INPUT_LIVE: bool = false;
static mut IN_Q: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
static mut IN_LAST_DEV: u8 = 0;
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
            return;
        }
    }
    if e::has_input() { unsafe { INPUT_LIVE = true; } }
}
fn input_head_tail(dev: u8) -> Option<(u32, u32)> {
    unsafe {
        if INPUT_LIVE {
            let n = IN_Q[(dev & 1) as usize].len() as u32;
            return Some((n, 0));
        }
    }
    let ip = match unsafe { INPUT_PAGE.as_ref() } { Some(x) => x, None => return None };
    let (ho, to) = if dev == 0 { (8usize, 12usize) } else { (16usize, 20usize) };
    unsafe {
        let h = core::ptr::read_volatile((ip.va + ho) as *const u32);
        let t = core::ptr::read_volatile((ip.va + to) as *const u32);
        Some((h, t))
    }
}
/// Poll virtio-input and queue events for the keyboard/mouse queues.
fn input_pump() {
    unsafe {
        if !INPUT_LIVE { return; }
        for _ in 0..32 {
            let w = match e::input_poll() { Some(w) => w, None => break };
            let ty = ((w >> 56) & 0xff) as u16;
            let code = ((w >> 32) & 0xffff) as u16;
            let val = ((w as i32) << 8) >> 8;
            let dev = match ty {
                2 | 3 => 1u8, // EV_REL / EV_ABS -> mouse
                0 => IN_LAST_DEV, // EV_SYN follows its device
                _ => 0u8, // EV_KEY / EV_LED / EV_REP -> keyboard
            };
            IN_LAST_DEV = dev;
            let ns = mono_ns();
            let sec = ns / 1_000_000_000;
            let usec = (ns % 1_000_000_000) / 1000;
            let mut rec = [0u8; INPUT_REC];
            rec[0..8].copy_from_slice(&sec.to_le_bytes());
            rec[8..16].copy_from_slice(&usec.to_le_bytes());
            rec[16..18].copy_from_slice(&ty.to_le_bytes());
            rec[18..20].copy_from_slice(&code.to_le_bytes());
            rec[20..24].copy_from_slice(&val.to_le_bytes());
            let q = &mut IN_Q[dev as usize];
            if q.len() >= 256 { q.drain(..INPUT_REC); }
            q.extend_from_slice(&rec);
        }
    }
}
/// Read up to `max_recs` input_event records for `dev` (0 kbd, 1 mouse) from
/// the shared ring into `out`. Returns number of records copied.
fn input_read_recs(dev: u8, max_recs: usize) -> Vec<u8> {
    let mut out = Vec::new();
    unsafe {
        if INPUT_LIVE {
            input_pump();
            let q = &mut IN_Q[(dev & 1) as usize];
            let n = core::cmp::min(max_recs, q.len() / INPUT_REC);
            out.extend_from_slice(&q[..n * INPUT_REC]);
            q.drain(..n * INPUT_REC);
            return out;
        }
    }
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
/// Map the fb SharedPages into the process VSpace at `va`.
/// displayd arena frames are 2 MiB Frames: they can only be mapped whole, so
/// the guest mapping is 2 MiB aligned and rounded up to whole frames (zero
/// copy, shared with the displayed arena). The legacy SharedPage path maps
/// 4 KiB pages.
fn fb_map_proc(p: &mut Proc, va: u64, len: usize, rights: u8) -> bool {
    let f = match fb_dev() { Some(f) => f, None => return false };
    if !f.arena_slots.is_empty() {
        if va & 0x1f_ffff != 0 { return false; }
        let nframes = core::cmp::min((len + 0x1f_ffff) / 0x20_0000, f.arena_slots.len());
        if nframes == 0 { return false; }
        for i in 0..nframes {
            let slot = f.arena_slots[i];
            let gva = va + (i as u64) * 0x20_0000;
            if !e::vspace_map_rights(p.vspace, slot, gva, rights) {
                for k in 0..i as u64 {
                    let _ = e::vspace_unmap_va(p.vspace, va + k * 0x20_0000);
                    p.huge.remove(&(va + k * 0x20_0000));
                }
                return false;
            }
            p.huge.insert(gva, HugePage { slot, objid: 0, rights, shared: true });
        }
        return true;
    }
    let total_pages = f.pages.len();
    let n = core::cmp::min(len / 0x1000, total_pages);
    if n == 0 { return false; }
    for i in 0..n {
        let slot = f.pages[i];
        let gva = va + (i as u64) * 0x1000;
        if !e::vspace_map_rights(p.vspace, slot, gva, rights) {
            let _ = e::vspace_unmap_range(p.vspace, va, i as u64);
            return false;
        }
        p.pages.insert(gva, Page { slot, objid: 0, cow: false, fb: true, shm: false, fcache: false , patched: false });
    }
    true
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
    let mut seed: u64 = 0x9e3779b97f4a7c15 ^ sp ^ mono_ms();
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
/// (parent_pid, child_pid, exit_code) for signalfd SIGCHLD records (ssi_pid/ssi_status/ssi_code).
static mut SIGCHLD_INFO: Option<Vec<(u64, u64, i32)>> = None;
fn sigchld_info() -> &'static mut Vec<(u64, u64, i32)> {
    unsafe { if SIGCHLD_INFO.is_none() { SIGCHLD_INFO = Some(Vec::new()); } SIGCHLD_INFO.as_mut().unwrap() }
}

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
/// Read only the ELF header + program header table of an executable, not the
/// whole file: segments are mapped lazily from the VFS (Backing::File) and
/// read on demand, so materialising a 2 MiB+ binary (libc, ld.so, every exec)
/// just to parse two headers is pure wasted I/O. `None` = INIT_GUEST_ELF.
fn elf_head(idx: Option<usize>) -> Vec<u8> {
    let Some(i) = idx else { return INIT_GUEST_ELF.to_vec(); };
    let v = vfs();
    let sz = v.size_of(i);
    let mut h = match v.read_at(i, 0, 64) { Ok(c) => c, Err(_) => Vec::new() };
    if h.len() < 64 || &h[0..4] != b"\x7fELF" || h[4] != 2 { return h; }
    let phoff = rd64(&h, 32) as usize;
    let phent = rd16(&h, 54) as usize;
    let phnum = rd16(&h, 56) as usize;
    let need = phoff.saturating_add(phent.saturating_mul(phnum));
    if need > h.len() && need <= (1 << 20) && (need as u64) <= sz {
        if let Ok(rest) = v.read_at(i, 64, need - 64) { h.extend_from_slice(&rest); }
    }
    h
}

/// PT_INTERP path from an ELF head; reads the .interp string from the VFS when
/// it lies beyond the header bytes we already read.
fn elf_interp_head(head: &[u8], idx: Option<usize>) -> Vec<u8> {
    if head.len() < 64 || &head[0..4] != b"\x7fELF" || head[4] != 2 { return Vec::new(); }
    let phoff = rd64(head, 32) as usize;
    let phent = rd16(head, 54) as usize;
    let phnum = rd16(head, 56) as usize;
    for i in 0..phnum {
        let o = phoff + i * phent;
        if o + 56 > head.len() { break; }
        if rd32(head, o) == 3 {
            let off = rd64(head, o + 8) as usize;
            let sz = rd64(head, o + 32) as usize;
            let bytes: Vec<u8> = match idx {
                Some(ix) => vfs_read_node(ix, off as u64, sz).unwrap_or_default(),
                None => INIT_GUEST_ELF.get(off..off.saturating_add(sz)).unwrap_or(&[]).to_vec(),
            };
            let mut out = Vec::new();
            for &c in bytes.iter() { if c == 0 { break; } out.push(c); }
            return out;
        }
    }
    Vec::new()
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
    let mut elf: Vec<u8> = elf_head(which);
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    let mut used_ldso = false;
    let mut ld_idx: Option<usize> = None;
    let interp = elf_interp_head(&elf, which);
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
            av.push(b"--library-path".to_vec());
            av.push(b"/lib/x86_64-linux-gnu".to_vec());
            av.push(path.to_vec());
            let mut it = args.iter();
            let _ = it.next(); // skip argv[0]
            for a in it { av.push(a.clone()); }
            args = av;
            elf = elf_head(Some(i));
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
        brk_base: 0, brk_cur: Shared::new(0), mmap_next: Shared::new(0x7000_0000_0000), fs_base: 0,
        fds: Shared::new(ux_unix::fd::FdTable::new()), closed012: 0, exited: false, exit_code: 0, parent_pid: 0,
        argv0: if argv.is_empty() { path.to_vec() } else { argv[0].clone() },
        wait_for: None, wait_id: false, wait_reply: None, vdso_base: 0, cwd: b"/".to_vec(), open_key: BTreeMap::new(), mnt_ns: Shared::new(MntNs::new()), ns_flags: 0, seccomp_mode: 0, seccomp_filters: 0, cap_permitted: 0x0000_01ff_ffff_ffff, cap_effective: 0x0000_01ff_ffff_ffff, sig_mask: 0, pid_ns: 0, pending_pid_ns: 0, net_ns: 0, pending_net_ns: 0, uts: Shared::new((b"easyos".to_vec(), b"(none)".to_vec())), fd_written: alloc::collections::BTreeSet::new(),
        pending_pipe: None, pending_pipe_reply: None, pending_pipe_nr: 0, pending_pipe_args: [0; 6],
        pending_epoll: None, pending_poll: None, pending_select: None,
        futex_wait: None, flock_wait: None, sig: ux_unix::signal::SignalState::new(),
        threads: Vec::new(), is_thread: false, group_id: 0,
        itimer_next: 0, itimer_interval: 0, clear_child_tid: 0, first_sys_ms: 0, last_sys_ms: 0,
        uid: 0, euid: 0, gid: 0, egid: 0,
    };
    if used_ldso { elf_idx = ld_idx; }
    // stdin/stdout/stderr fds: console handled specially (fd 0/1/2 not in map)
    let loaded = load_elf_into(&mut p, &elf, elf_idx, None)?;
    p.brk_base = loaded.brk_end;
    *p.brk_cur = loaded.brk_end;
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
    let envp = default_env(&elf);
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
/// Allocate a dummy counted eventfd object for DRM syncobj/prime placeholder fds.
pub fn drm_new_eventfd() -> usize {
    let v = eventfds();
    v.push(Some(EventFd { count: 0, semaphore: false }));
    v.len() - 1
}
mod vfs_mod;
pub use vfs_mod::Lower;
use vfs_mod::*;

/// Fill an x86_64 `struct stat` for a DRM char device fd (st_mode = S_IFCHR,
/// st_rdev = makedev(226, minor)); libdrm checks S_ISCHR + major/minor.
fn drm_fstat(st: &mut [u8; 144], is_render: bool) {
    stat_mode(st, 0o020666, 0, 800);
    let rdev: u64 = if is_render { (226u64 << 8) | 128 } else { 226u64 << 8 };
    st[40..48].copy_from_slice(&rdev.to_le_bytes());
}
#[derive(Clone)]
struct TimerFd { next_ns: u64, interval_ns: u64, armed: bool, clockid: i32 }
/// Timer objects keyed by a reusable dense id (`easy_abirt::HandleTable`):
/// timerfd_create allocates, timerfd read/settime look up, close releases.
static mut TIMERFDS: Option<easy_abirt::HandleTable<TimerFd>> = None;
fn timerfds() -> &'static mut easy_abirt::HandleTable<TimerFd> {
    unsafe { if TIMERFDS.is_none() { TIMERFDS = Some(easy_abirt::HandleTable::new()); } TIMERFDS.as_mut().unwrap() }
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
        if let Some(tf) = timerfds().get(f.file as u64) {
            if tf.armed && mono_ns() >= tf.next_ns { return EPOLLIN; }
        }
    } else if f.is_dev == 13 {
        if let Some(Some(sf)) = signalfds().get(f.file) {
            if !p.sig.pending.is_empty() && p.sig.pending.iter().any(|&s| (sf.mask >> ((s.wrapping_sub(1)) & 63)) & 1 != 0) { return EPOLLIN; }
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
    seals: u32,                  // F_SEAL_* bits (memfd seals)
    allow_sealing: bool,         // MFD_ALLOW_SEALING was passed
}
static mut SHM_FILES: Option<Vec<Option<ShmFile>>> = None;
pub fn shm_files() -> &'static mut Vec<Option<ShmFile>> {
    unsafe { if SHM_FILES.is_none() { SHM_FILES = Some(Vec::new()); } SHM_FILES.as_mut().unwrap() }
}
pub fn shm_create(size: usize, path: Option<Vec<u8>>) -> Option<usize> {
    let sf = shm_files();
    let id = sf.len();
    sf.push(Some(ShmFile { size, pages: BTreeMap::new(), path, refs: 0, seals: 0, allow_sealing: false }));
    Some(id)
}
fn shm_find_path(path: &[u8]) -> Option<usize> {
    for (i, f) in shm_files().iter().enumerate() {
        if let Some(s) = f { if s.path.as_deref() == Some(path) { return Some(i); } }
    }
    None
}
/// Drop one reference to shm object `id` (an fd or a mapped page). When the
/// last reference goes away, recycle all of its Frames and retire the object.
fn shm_release(id: usize) {
    let sf = shm_files();
    if id >= sf.len() { return; }
    let mut free_now = false;
    if let Some(Some(f)) = sf.get_mut(id) {
        if f.refs > 1 { f.refs -= 1; return; }
        f.refs = 0;
        free_now = true;
    }
    if free_now {
        node_shm_map().retain(|_, &mut v| v != id);
        if let Some(f) = sf.get_mut(id).and_then(|x| x.take()) {
            for (_pg, slot) in f.pages.into_iter() { free_frame(slot, 0); }
        }
    }
}
/// Get (allocating if needed) the shared Frame slot backing page `idx` of shm
/// object `id`. The frame is owned by the shm object until `shm_release` drops
/// its last reference.
fn shm_page_slot(id: usize, idx: u64) -> Option<usize> {
    let sf = shm_files();
    if id >= sf.len() { return None; }
    let f = sf[id].as_mut()?;
    if let Some(&slot) = f.pages.get(&idx) { return Some(slot); }
    let (slot, _objid) = alloc_frame_zeroed()?;
    f.pages.insert(idx, slot);
    Some(slot)
}

/// Regular VFS files mapped MAP_SHARED (Chromium creates shared memory as
/// /tmp/.org.chromium.Chromium.XXXXXX + ftruncate + mmap(MAP_SHARED), then
/// unlinks and passes the fd): keyed by VFS node index, backed by a ShmFile.
static mut NODE_SHM: Option<BTreeMap<usize, usize>> = None;
fn node_shm_map() -> &'static mut BTreeMap<usize, usize> {
    unsafe { if NODE_SHM.is_none() { NODE_SHM = Some(BTreeMap::new()); } NODE_SHM.as_mut().unwrap() }
}
fn node_shm_lookup(node: usize) -> Option<usize> {
    let id = *node_shm_map().get(&node)?;
    if shm_files().get(id).and_then(|x| x.as_ref()).is_some() { Some(id) } else { None }
}
fn node_for_shm(id: usize) -> Option<usize> {
    node_shm_map().iter().find(|(_, &v)| v == id).map(|(&k, _)| k)
}
/// Get (or create) the shared backing for VFS node `node` mapped MAP_SHARED.
fn node_shm_get(node: usize) -> Option<usize> {
    if let Some(id) = node_shm_lookup(node) { return Some(id); }
    node_shm_map().remove(&node);
    let size = { let v = vfs(); if node >= v.nodes.len() { return None; } v.size_of(node) as usize };
    let data = { let v = vfs(); let i = v.upper_materialised(node).ok()?; v.nodes[i].data.clone() };
    let id = shm_create(size, None)?;
    let mut off = 0usize;
    while off < data.len() {
        let pg = (off / 4096) as u64;
        let poff = off % 4096;
        let n = core::cmp::min(data.len() - off, 4096 - poff);
        let slot = shm_page_slot(id, pg)?;
        frame_write(slot, poff, &data[off..off + n]);
        off += n;
    }
    node_shm_map().insert(node, id);
    Some(id)
}
/// Read `out.len()` bytes at byte offset `off` from shm object `id`.
fn shm_read_at(id: usize, off: usize, out: &mut [u8]) -> usize {
    let size = match shm_files().get(id).and_then(|x| x.as_ref()) { Some(sf) => sf.size, None => return 0 };
    if off >= size { return 0; }
    let want = core::cmp::min(out.len(), size - off);
    let mut done = 0usize;
    while done < want {
        let o = off + done; let pg = (o / 4096) as u64; let poff = o % 4096;
        let n = core::cmp::min(want - done, 4096 - poff);
        if let Some(&slot) = shm_files().get(id).and_then(|x| x.as_ref()).and_then(|sf| sf.pages.get(&pg)) {
            frame_read(slot, poff, &mut out[done..done + n]);
        } else {
            for b in out[done..done + n].iter_mut() { *b = 0; }
        }
        done += n;
    }
    want
}
/// Write `data` at byte offset `off` into shm object `id` (allocating pages).
fn shm_write_at(id: usize, off: usize, data: &[u8]) -> usize {
    if shm_files().get(id).and_then(|x| x.as_ref()).is_none() { return 0; }
    let end = off + data.len();
    if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { if end > sf.size { sf.size = end; } }
    let mut done = 0usize;
    while done < data.len() {
        let o = off + done; let pg = (o / 4096) as u64; let poff = o % 4096;
        let n = core::cmp::min(data.len() - done, 4096 - poff);
        if let Some(slot) = shm_page_slot(id, pg) { frame_write(slot, poff, &data[done..done + n]); } else { break; }
        done += n;
    }
    done
}

/// SysV shared-memory key -> SHM_FILES id (shmget(2) objects).
static mut SYSV_SHM: Option<Vec<(i64, usize)>> = None;
fn sysv_shm_keys() -> &'static mut Vec<(i64, usize)> {
    unsafe { if SYSV_SHM.is_none() { SYSV_SHM = Some(Vec::new()); } SYSV_SHM.as_mut().unwrap() }
}
/// Create (or find) a SysV shm segment. `key == 0` (IPC_PRIVATE) always creates.
fn sysv_shm_get(key: i64, size: usize, flags: u64) -> i64 {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_EXCL: u64 = 0o2000;
    if key != 0 {
        if let Some(&(_, id)) = sysv_shm_keys().iter().find(|&&(k, _)| k == key) {
            if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 { return -17; } // EEXIST
            return (id + 1) as i64;
        }
    }
    if flags & IPC_CREAT == 0 && key != 0 { return -2; }
    let want = if size == 0 { 4096 } else { (size + 0xfff) & !0xfff };
    let id = match shm_create(want, None) { Some(i) => i, None => return -12 };
    if key != 0 { sysv_shm_keys().push((key, id)); }
    (id + 1) as i64
}
/// Kernel-internal shmid encoding: SHM_FILES id + 1 (never 0).
static mut SHM_OPEN_LAST: usize = usize::MAX;
struct Epoll { fds: Vec<(i32, u32, u64)> } // (fd, events, data)
static mut EPOLLS: Option<Vec<Option<Epoll>>> = None;
fn epolls() -> &'static mut Vec<Option<Epoll>> {
    unsafe { if EPOLLS.is_none() { EPOLLS = Some(Vec::new()); } EPOLLS.as_mut().unwrap() }
}
use abi_layout::{EPOLLIN, EPOLLOUT, EPOLLHUP, EPOLLERR};
fn fd_ready(p: &Proc, fd: i32, want: u32) -> u32 {
    if fd < 0 { return 0; }
    let mut rev = 0u32;
    if let Some(f) = p.fds.get(fd).cloned() {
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
            input_pump();
            if let Some((h, t)) = input_head_tail(dev) { if h != t { rev = EPOLLIN; } }
        } else if f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13 {
            rev = fd_ready_extra(p, &f);
        } else if f.is_dev == 8 {
            // nested epoll: ready when any fd registered in the inner epoll is
            // ready. Python's asyncio selector watches wlroots' wl_event_loop fd
            // (an epoll fd) this way.
            if epoll_any_ready(p, f.file, 0) { rev = EPOLLIN; }
        } else if f.is_dev == 16 {
            if f.file != 0 {
                let st = net_sock_state(f.file as u64);
                if st == 1 { rev = EPOLLOUT; }
                if st == 0 { rev |= EPOLLHUP; }
            }
        } else if f.is_dev == 20 || f.is_dev == 21 { // PTY
            if let Some(pt) = ptys().get(f.file).and_then(|x| x.as_ref()) {
                let is_master = f.is_dev == 20;
                let q = if is_master { &pt.out_q } else { &pt.in_q };
                let peer_open = if is_master { pt.slave_open } else { pt.master_open };
                if !q.is_empty() || !peer_open { rev |= EPOLLIN; }
                if peer_open { rev |= EPOLLOUT; }
                if !peer_open { rev |= EPOLLHUP; }
            }
        } else if f.is_dev == 19 { // UDP: readable when datagrams queued, always writable
            rev = EPOLLOUT;
            if udp_socks().get(f.file).and_then(|x| x.as_ref()).map(|u| !u.rx.is_empty()).unwrap_or(false) { rev |= EPOLLIN; }
        } else if f.is_dev == 17 { // inotify: readable when events are queued
            if inotifys().get(f.file).and_then(|x| x.as_ref()).map(|i| !i.events.is_empty()).unwrap_or(false) { rev = EPOLLIN; }
        }
        else if f.is_dev == DRM_DEV_CARD || f.is_dev == DRM_DEV_RENDER { rev = 0; } // DRM fds have no poll readiness of their own
        else if f.is_dev == 15 { rev = EPOLLOUT; if netlinks().get(f.file).and_then(|x| x.as_ref()).map(|n| !n.rx.is_empty()).unwrap_or(false) { rev |= EPOLLIN; } }
        else if f.is_dev == 14 { rev = EPOLLIN | EPOLLOUT; }
        else if f.is_dev == 1 { rev = EPOLLIN | EPOLLOUT; }
        else if f.is_dev == 2 || f.is_dev == 3 || f.is_dev == 22 { rev = EPOLLIN; }
        else if f.is_dev == 23 { rev = EPOLLIN | EPOLLOUT; }
        else if f.is_dev == 0 { rev = 0; } // regular VFS file: epoll never watches it
        else { rev = EPOLLIN | EPOLLOUT; }
    } else if fd <= 2 { rev = EPOLLOUT; if fd == 0 { rev |= EPOLLIN; } }
    rev & (want | EPOLLERR | EPOLLHUP)
}
/// True if any fd registered in epoll `id` is currently ready.
fn epoll_any_ready(p: &Proc, id: usize, depth: u32) -> bool {
    if depth > 4 { return false; }
    let es = epolls();
    let Some(Some(ep)) = es.get(id) else { return false; };
    for &(fd, want, _) in ep.fds.iter() {
        // Only the events registered on the inner epoll count (plus ERR/HUP
        // which fd_ready always reports).  OR'ing EPOLLIN|EPOLLOUT here made
        // a writable pipe write end / netlink socket (always EPOLLOUT) mark a
        // nested epoll as EPOLLIN-ready forever, which starved GLib's wl
        // source (priority 1) behind a priority-0 source in cinnamon.
        let r = fd_ready_inner(p, fd, want, depth + 1);
        if r != 0 { return true; }
        let _ = r;
    }
    false
}
/// fd_ready with recursion depth for nested epolls.
fn fd_ready_inner(p: &Proc, fd: i32, want: u32, depth: u32) -> u32 {
    if fd < 0 { return 0; }
    if let Some(f) = p.fds.get(fd).cloned() {
        if f.is_dev == 8 {
            let r = if epoll_any_ready(p, f.file, depth) { EPOLLIN } else { 0 };
            return r & (want | EPOLLERR | EPOLLHUP);
        }
    }
    fd_ready(p, fd, want)
}

// ---- pipes (Phase 4) ----
// Pipe rings live in the server; readers/writers block via saved Reply caps and
// are re-tried whenever bytes arrive or an end closes.
struct Pipe {
    buf: Vec<u8>,
    readers: u32,
    writers: u32,
}
/// Waiters parked in nanosleep/clock_nanosleep, managed by easy-abirt's
/// generic `WaitQueue` (tid -> saved Reply token + absolute deadline in ms).
static mut SLEEP_WAITERS: Option<easy_abirt::WaitQueue> = None;
fn sleep_waiters() -> &'static mut easy_abirt::WaitQueue {
    unsafe { if SLEEP_WAITERS.is_none() { SLEEP_WAITERS = Some(easy_abirt::WaitQueue::new()); } SLEEP_WAITERS.as_mut().unwrap() }
}
#[inline]
fn sleep_parked(tid: usize) -> bool { sleep_waiters().contains(tid as u64) }

static mut PIPES: Option<Vec<Pipe>> = None;
fn pipes() -> &'static mut Vec<Pipe> {
    unsafe { if PIPES.is_none() { PIPES = Some(Vec::new()); } PIPES.as_mut().unwrap() }
}
const PIPE_CAP: usize = 65536;

fn pipe_make(p: &mut Proc) -> (i32, i32) {
    let id = pipes().len();
    pipes().push(Pipe { buf: Vec::new(), readers: 1, writers: 1 });
    let mut rfd = 3i32; while p.fds.get(rfd).is_some() { rfd += 1; }
    let mut wfd = rfd + 1; while p.fds.get(wfd).is_some() { wfd += 1; }
    fd_put(&mut p.fds, rfd, Fd { file: id, pos: 0, is_dir: false, is_dev: 4, flags: 0 });
    fd_put(&mut p.fds, wfd, Fd { file: id, pos: 0, is_dir: false, is_dev: 5, flags: 1 });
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
    rx_fds_at: Vec<(usize, Vec<Fd>)>, // (rx end offset of the message, fds attached to it)
    ns: u32,                    // network namespace id (P1.6)
    rd_shut: bool,              // shutdown(SHUT_RD): reads return EOF
    wr_shut: bool,              // shutdown(SHUT_WR): writes fail EPIPE, peer reads EOF
    passcred: bool,             // SO_PASSCRED: recvmsg includes SCM_CREDENTIALS
    rx_pids: Vec<(usize, u64)>, // (rx end offset, sender pid) for SCM_CREDENTIALS
}
static mut UNIX_SOCKS: Option<Vec<Option<UnixSock>>> = None;
fn unix_socks() -> &'static mut Vec<Option<UnixSock>> {
    unsafe { if UNIX_SOCKS.is_none() { UNIX_SOCKS = Some(Vec::new()); } UNIX_SOCKS.as_mut().unwrap() }
}
fn unix_new(kind: u8) -> usize {
    let us = unix_socks();
    us.push(Some(UnixSock { kind, refs: 1, listening: false, path: Vec::new(), peer: usize::MAX, rx: Vec::new(), tx: Vec::new(), closed_peer: false, backlog: Vec::new(), listener: usize::MAX, bound_path: Vec::new(), pending: Vec::new(), rx_fds: Vec::new(), rx_fds_at: Vec::new(), ns: 0, rd_shut: false, wr_shut: false, passcred: false, rx_pids: Vec::new() }));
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
fn unix_find_listener_ns(path: &[u8], ns: u32) -> Option<usize> {
    for (i, s) in unix_socks().iter().enumerate() {
        if let Some(u) = s { if u.kind == 0 && u.listening && u.path == path && u.ns == ns { return Some(i); } }
    }
    None
}
fn unix_find_listener(path: &[u8]) -> Option<usize> { unix_find_listener_ns(path, 0) }
/// Add a connected fd to `p` with lowest free fd >= 3.
fn add_sock_fd(p: &mut Proc, sid: usize, flags: u32) -> i32 {
    let mut fd = 3i32; while p.fds.get(fd).is_some() { fd += 1; }
    fd_put(&mut p.fds, fd, Fd { file: sid, pos: 0, is_dir: false, is_dev: 7, flags: flags | 2 });
    fd
}
fn unix_sock_fd(p: &Proc, fd: i32) -> Option<(usize, Fd)> {
    let f = p.fds.get(fd).cloned()?;
    if f.is_dev == 7 { Some((f.file, f)) } else { None }
}
fn sock_close(sid: usize) {
    if stats_enabled() { let r = unix_socks().get(sid).and_then(|x| x.as_ref()).map(|u| u.refs).unwrap_or(0); console(b"[lsrv] sock_close sid="); putn(sid as u64); console(b" refs="); putn(r as u64); console(b"\n"); }
    mark_io_dirty();
    let us = unix_socks();
    if sid >= us.len() { return; }
    if let Some(Some(u)) = us.get_mut(sid) {
        if u.refs > 1 { u.refs -= 1; return; }
    }
    let u = match us[sid].take() { Some(x) => x, None => return };
    for f in u.rx_fds.iter() { close_fd_entry(f); }
    for (_, v) in u.rx_fds_at.iter() { for f in v.iter() { close_fd_entry(f); } }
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
        if !u.rx.is_empty() || u.rd_shut { rev |= 1; }
        if u.closed_peer || u.rd_shut { rev |= 1 | 0x10; }
        if !u.wr_shut && u.tx.len() < SOCK_CAP { rev |= 4; }
    }
    let _ = is_listen_or_conn;
    rev & (want | 8 | 0x10)
}

/// Release a pipe end held by an fd (refcount) on close / process exit.
fn close_fd(p: &mut Proc, fd: i32) -> bool {
    let f = match p.fds.get(fd).cloned() { Some(f) => f, None => return false };
    // IN_CLOSE_WRITE / IN_CLOSE_NOWRITE for regular files (before the node is
    // dropped from the table).
    if f.is_dev == 0 {
        let path = { let v = vfs(); if f.file < v.nodes.len() { v.nodes[f.file].path.clone() } else { Vec::new() } };
        if !path.is_empty() {
            let wrote = p.fd_written.remove(&fd);
            inotify_path(&path, if wrote { 0x8 } else { 0x10 }, false);
        }
    }
    let f = match p.fds.close(fd) { Some(f) => f, None => return false };
    close_fd_entry(&f);
    p.open_key.remove(&fd);
    true
}
fn close_fd_entry(f: &Fd) {
    if f.is_dev == 7 || fd_pipe_end(f).is_some() { mark_io_dirty(); }
    if f.is_dev == 20 || f.is_dev == 21 {
        let id = f.file;
        let mut freed = false;
        if let Some(pt) = ptys().get_mut(id).and_then(|x| x.as_mut()) {
            if f.is_dev == 20 {
                pt.master_refs = pt.master_refs.saturating_sub(1);
                if pt.master_refs == 0 { pt.master_open = false; }
            } else {
                pt.slave_refs = pt.slave_refs.saturating_sub(1);
                if pt.slave_refs == 0 { pt.slave_open = false; }
            }
            if pt.master_refs == 0 && pt.slave_refs == 0 { freed = true; }
        }
        if freed { if let Some(slot) = ptys().get_mut(id) { *slot = None; } }
        mark_io_dirty();
        return;
    }
    if f.is_dev == 19 {
        if let Some(slot) = udp_socks().get_mut(f.file) { *slot = None; }
        return;
    }
    if f.is_dev == 17 {
        if let Some(slot) = inotifys().get_mut(f.file) { *slot = None; }
        return;
    }
    if f.is_dev == 14 {
        shm_release(f.file);
        return;
    }
    if f.is_dev == 16 {
        if f.file != 0 { let _ = e::net_call(NET_OP_CLOSE, &[f.file as u64], 0); }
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
    if f.is_dev == 14 {
        if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) { sf.refs += 1; }
        return;
    }
    if f.is_dev == 7 {
        if let Some(Some(u)) = unix_socks().get_mut(f.file) { u.refs += 1; if stats_enabled() { console(b"[lsrv] sock_inc sid="); putn(f.file as u64); console(b" refs="); putn(u.refs as u64); console(b"\n"); } }
        return;
    }
    if f.is_dev == 20 || f.is_dev == 21 {
        if let Some(pt) = ptys().get_mut(f.file).and_then(|x| x.as_mut()) {
            if f.is_dev == 20 { pt.master_refs += 1; } else { pt.slave_refs += 1; }
        }
        return;
    }
    if let Some((id, is_read)) = fd_pipe_end(f) {
        let ps = pipes();
        if id < ps.len() {
            if is_read { ps[id].readers += 1; } else { ps[id].writers += 1; }
        }
    }
}
/// Insert an fd entry at a specific fd number (POSIX fd allocation: the caller
/// picks the lowest free fd, or a fixed target for dup2/dup3). Uses
/// easy_abirt::HandleTable::insert_at; flags live in Fd::flags (not the table).
#[inline]
fn fd_put(t: &mut ux_unix::fd::FdTable<Fd>, fd: i32, f: Fd) -> Option<Fd> {
    t.put(fd, f)
}

/// Deep-copy an fd table for fork (each entry is a new table slot; object
/// refcounts are bumped separately by the caller via inc_pipe_end).
fn fork_copy_fds(src: &ux_unix::fd::FdTable<Fd>) -> ux_unix::fd::FdTable<Fd> {
    src.fork_copy()
}

fn close_all_fds(p: &mut Proc) {
    let fds = p.fds.drain();
    for (_, f) in fds { close_fd_entry(&f); }
}

fn proc_read(p: &mut Proc, fd: i32, ptr: u64, len: usize) -> i64 {
    if fd >= 0 && fd <= 2 && p.closed012 & (1 << fd) != 0 && p.fds.get(fd).is_none() { return -9; }
    if (fd == 0 && !p.fds.get(fd).is_some()) || p.fds.get(fd).map(|f| f.is_dev == 23 && f.file == 0).unwrap_or(false) {
        let st = stdin_buf();
        let n = core::cmp::min(len, st.len());
        let mut tmp = Vec::new(); tmp.extend_from_slice(&st[..n]);
        st.drain(..n);
        return gwrite(p, ptr, &tmp) as i64;
    }
    if let Some(fdinfo) = p.fds.get(fd).cloned() {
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
        if fdinfo.is_dev == 1 || fdinfo.is_dev == 22 { return 0; } // /dev/null, /dev/kmsg (no kernel log)
        if fdinfo.is_dev == 23 { return 0; } // console copy (stdout/stderr)
        if fdinfo.is_dev == 20 || fdinfo.is_dev == 21 { // PTY master/slave read
            let id = fdinfo.file;
            let is_master = fdinfo.is_dev == 20;
            let t = ptys();
            if id >= t.len() || t[id].is_none() { return -9; }
            let pt = t[id].as_mut().unwrap();
            let q = if is_master { &mut pt.out_q } else { &mut pt.in_q };
            if q.is_empty() {
                let peer_open = if is_master { pt.slave_open } else { pt.master_open };
                if !peer_open {
                    // Linux: master read with no slave open -> EIO; slave read
                    // with master closed -> EOF (0).
                    return if is_master { -5 } else { 0 };
                }
                if fdinfo.flags & 0x800 != 0 { return -11; } // EAGAIN
                return i64::MIN; // block (parked by the outer loop)
            }
            let n = core::cmp::min(len, q.len());
            let data: Vec<u8> = q.drain(..n).collect();
            return gwrite(p, ptr, &data) as i64;
        }
        if fdinfo.is_dev == 17 { // inotify read: next queued events (16-byte header + name)
            let id = fdinfo.file;
            let t = inotifys();
            if id >= t.len() || t[id].is_none() { return -9; }
            let inst = t[id].as_mut().unwrap();
            if inst.events.is_empty() {
                let nonblock = fdinfo.flags & 0x800 != 0;
                return if nonblock { -11 } else { i64::MIN };
            }
            let n = core::cmp::min(len, inst.events.len());
            let data: Vec<u8> = inst.events.drain(..n).collect();
            return gwrite(p, ptr, &data) as i64;
        }
        if fdinfo.is_dev == 15 { // netlink socket: queued RTM_* replies
            let id = fdinfo.file;
            if let Some(Some(nl)) = netlinks().get_mut(id) {
                if !nl.rx.is_empty() {
                    let n = core::cmp::min(len, nl.rx.len());
                    let data: Vec<u8> = nl.rx.drain(..n).collect();
                    return gwrite(p, ptr, &data) as i64;
                }
            }
            let fl = p.fds.get(fd).map(|f| f.flags).unwrap_or(0);
            return if fl & 0x800 != 0 { -11 } else { -11 };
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
            let tf = match timerfds().get_mut(fdinfo.file as u64) { Some(t) => t, None => return -9 };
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
            let pos = p.sig.pending.iter().position(|&s| (mask >> ((s.wrapping_sub(1)) & 63)) & 1 != 0);
            let sig = match pos {
                Some(i) => p.sig.pending.remove(i),
                None => {
                    if fdinfo.flags & 0x800 != 0 { return -11; }
                    return i64::MIN;
                }
            };
            let mut b = [0u8; 128];
            b[0..4].copy_from_slice(&(sig as u32).to_le_bytes()); // ssi_signo
            // ssi_errno @4 = 0, ssi_code @8, ssi_pid @12, ssi_uid @16, ssi_status @20
            let mut code = 0i32; // SI_USER
            let mut spid = 0u32;
            let mut sstatus = 0i32;
            if sig == 17 {
                if let Some(pos) = sigchld_info().iter().position(|&(pp, _, _)| pp == p.pid) {
                    let (_, cpid, ec) = sigchld_info().remove(pos);
                    spid = cpid as u32;
                    if ec >= 0 { code = 1; sstatus = ec; } // CLD_EXITED
                    else { code = 2; sstatus = (-ec) & 0x7f; } // CLD_KILLED
                } else { code = 1; }
            }
            b[8..12].copy_from_slice(&code.to_le_bytes());
            b[12..16].copy_from_slice(&spid.to_le_bytes());
            b[20..24].copy_from_slice(&sstatus.to_le_bytes());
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
            if let Some(f) = p.fds.get_mut(fd) { f.pos += w; }
            return w as i64;
        }
        if fdinfo.is_dev == 7 {
            // AF_UNIX connected endpoint: read buffered rx bytes (blocking if
            // empty and peer alive -> i64::MIN parks the caller).
            let us = unix_socks();
            let sid = fdinfo.file;
            let (has_data, peer_closed, rx_len) = match us.get(sid) {
                Some(Some(u)) => (!u.rx.is_empty(), u.closed_peer || u.rd_shut, u.rx.len()),
                _ => (false, true, 0),
            };
            if !has_data {
                if peer_closed { return 0; }
                if fdinfo.flags & 0x800 != 0 { return -11; }
                return i64::MIN;
            }
            let n = core::cmp::min(len, rx_len);
            if unsafe { SOCKDBG } {
                console(b"[lsrv] sr t="); putn(mono_ms()); console(b" pid="); putn(p.pid); console(b" sid="); putn(sid as u64); console(b" n="); putn(n as u64);
                let mut hb = [0u8; 160];
                let hl = core::cmp::min(n, 160);
                if let Some(Some(u)) = us.get(sid) { hb[..hl].copy_from_slice(&u.rx[..hl]); }
                console(b" h="); for i in 0..hl { console(b" "); hex(hb[i] as u64); }
                console(b"\n");
            }
            let mut tmp = alloc::vec![0u8; n];
            if let Some(Some(u)) = us.get_mut(sid) { tmp.copy_from_slice(&u.rx[..n]); u.rx.drain(..n); }
            mark_io_dirty();
            return gwrite(p, ptr, &tmp) as i64;
        }
        if fdinfo.is_dev == 16 {
            let h = fdinfo.file as u64;
            if h == 0 { return -107; } // ENOTCONN
            let st = net_sock_state(h);
            if st != 1 {
                if fdinfo.flags & 0x800 != 0 { return -11; }
                if st == 0 { return 0; } // closed / not established -> EOF
                return i64::MIN; // connecting: park
            }
            let mut tmp = alloc::vec![0u8; len.min(65536)];
            let mut n = 0usize;
            let dl = mono_ms().saturating_add(2000);
            loop {
                let _ = e::net_call(8 /* OP_IDLE */, &[], 0);
                n = net_sock_read(h, &mut tmp);
                if n > 0 { break; }
                if net_sock_state(h) == 0 {
                    // peer closed: drain whatever is still buffered
                    n = net_sock_read(h, &mut tmp);
                    break;
                }
                if mono_ms() >= dl { break; }
                e::yield_now();
            }
            if n == 0 {
                if fdinfo.flags & 0x800 != 0 { return -11; }
                mark_io_dirty();
                return i64::MIN;
            }
            return gwrite(p, ptr, &tmp[..n]) as i64;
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
            let total_pages = if !f.arena_slots.is_empty() { f.arena_len / 0x1000 } else { f.pages.len() };
            let mut done = 0usize;
            while done < want {
                let off = pos + done;
                let page = off / 0x1000; let poff = off % 0x1000;
                if page >= total_pages { break; }
                let n = core::cmp::min(want - done, 0x1000 - poff);
                if let Some(va) = fb_page_va(page) {
                    let src = unsafe { core::slice::from_raw_parts((va + poff) as *const u8, n) };
                    let g = gwrite(p, ptr + done as u64, src);
                    done += g;
                    if g < n { break; }
                } else { break; }
            }
            if let Some(fd2) = p.fds.get_mut(fd) { fd2.pos += done; }
            return done as i64;
        }
        if fdinfo.is_dir { return -21; } // EISDIR
        if fdinfo.is_dev == 0 {
            if let Some(id) = node_shm_lookup(fdinfo.file) {
                let size = match shm_files().get(id).and_then(|x| x.as_ref()) { Some(sf) => sf.size, None => 0 };
                if fdinfo.pos >= size { return 0; }
                let n = core::cmp::min(len, size - fdinfo.pos);
                let mut tmp = alloc::vec![0u8; n];
                let got = shm_read_at(id, fdinfo.pos, &mut tmp);
                let w = gwrite(p, ptr, &tmp[..got]) as usize;
                if let Some(f) = p.fds.get_mut(fd) { f.pos += w; }
                return w as i64;
            }
        }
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
        if let Some(f) = p.fds.get_mut(fd) { f.pos += done; }
        return done as i64;
    }
    -9
}


/// Record the end of one written message on the peer endpoint (SEQPACKET /
/// SOCK_DGRAM message boundary + SO_PASSCRED sender pid). Called once per
/// write-family syscall (write/sendto/sendmsg/writev), NOT per iovec.
fn sock_msg_end(p: &Proc, fd: i32) {
    if let Some((sid, _)) = unix_sock_fd(p, fd) {
        let us = unix_socks();
        let peer = match us.get(sid) { Some(Some(u)) => u.peer, _ => usize::MAX };
        if peer != usize::MAX {
            if let Some(Some(pu)) = us.get_mut(peer) { pu.rx_pids.push((pu.rx.len(), p.pid)); }
        }
    }
}
fn proc_write(p: &mut Proc, fd: i32, ptr: u64, len: usize) -> i64 {
    if fd >= 0 && fd <= 2 && p.closed012 & (1 << fd) != 0 && p.fds.get(fd).is_none() { return -9; }
    let len = len.min(1 << 20);
    // A dup2'ed fd 1/2 (e.g. `cat file > /dev/null`) refers to a real file/dev,
    // not the console.
    if ((fd == 1 || fd == 2) && !p.fds.get(fd).is_some()) || p.fds.get(fd).map(|f| f.is_dev == 23 && f.file != 0).unwrap_or(false) {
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
    if let Some(fdinfo) = p.fds.get(fd).cloned() {
        if let Some((id, is_read)) = fd_pipe_end(&fdinfo) {
            if is_read { return -9; }
            let r = pipe_write(id, ptr, len, p);
            if r == i64::MIN && fdinfo.flags & 0x800 != 0 { return -11; }
            if r > 0 { mark_io_dirty(); }
            return r;
        }
        if fdinfo.is_dev == 16 {
            let h = fdinfo.file as u64;
            if h == 0 { return -107; }
            let mut tmp = alloc::vec![0u8; len.min(65536)];
            let got = gread(p, ptr, &mut tmp);
            if got == 0 { return 0; }
            let n = net_sock_write(h, &tmp[..got]);
            if n == 0 {
                let _ = e::net_call(8 /* OP_IDLE */, &[], 0);
                if fdinfo.flags & 0x800 != 0 { return -11; }
                mark_io_dirty();
                return i64::MIN;
            }
            let _ = e::net_call(8 /* OP_IDLE */, &[], 0);
            mark_io_dirty();
            return n as i64;
        }
        if fdinfo.is_dev == 9 || fdinfo.is_dev == 10 { return -22; } // evdev is read-only here
        if fdinfo.is_dev == 1 || fdinfo.is_dev == 22 || fdinfo.is_dev == 23 { return len as i64; } // /dev/null, /dev/kmsg, console copy: discard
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
        if fdinfo.is_dev == 20 || fdinfo.is_dev == 21 { // PTY master/slave write
            let id = fdinfo.file;
            let is_master = fdinfo.is_dev == 20;
            let t = ptys();
            if id >= t.len() || t[id].is_none() { return -9; }
            let mut tmp = alloc::vec![0u8; len.min(65536)];
            let got = gread(p, ptr, &mut tmp);
            if got == 0 { return 0; }
            let pt = t[id].as_mut().unwrap();
            if is_master {
                if !pt.slave_open { return -5; } // EIO: no slave open
                pt.in_q.extend_from_slice(&tmp[..got]);
            } else {
                if !pt.master_open { return -5; }
                pt.out_q.extend_from_slice(&tmp[..got]);
            }
            mark_io_dirty();
            return got as i64;
        }
        if fdinfo.is_dev == 12 || fdinfo.is_dev == 13 || fdinfo.is_dev == 17 { return -22; } // timerfd/signalfd/inotify are read-only
        if fdinfo.is_dev == 14 { // shm write at fd offset
            let id = fdinfo.file;
            if shm_files().get(id).and_then(|x| x.as_ref()).map(|sf| sf.seals & 0x8 != 0).unwrap_or(false) { return -1; } // F_SEAL_WRITE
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
            if let Some(f) = p.fds.get_mut(fd) { f.pos += done; }
            return done as i64;
        }
        if fdinfo.is_dev == 15 { // netlink send: synthesize RTM_GETLINK/GETADDR/GETROUTE replies
            let mut req = alloc::vec![0u8; len.min(65536)];
            let got = gread(p, ptr, &mut req);
            if got >= 16 {
                let nlmsg_type = u16::from_le_bytes([req[4], req[5]]);
                let nlmsg_seq = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                // nlmsghdr: len(4) type(2) flags(2) seq(4) pid(4)
                let mut reply: Vec<u8> = Vec::new();
                if nlmsg_type == 18 { // RTM_GETLINK
                    // RTM_NEWLINK + ifinfomsg(16) + ifname "lo" + IFLA_IFNAME attr
                    let mut payload: Vec<u8> = Vec::new();
                    // ifinfomsg: family(1) pad(1) type(2) index(4) flags(4) change(4)
                    payload.extend_from_slice(&[0u8, 0]); // family AF_UNSPEC, pad
                    payload.extend_from_slice(&1u16.to_le_bytes()); // ARPHRD_ETHER
                    payload.extend_from_slice(&1u32.to_le_bytes()); // ifindex 1
                    payload.extend_from_slice(&0x0000_0043u32.to_le_bytes()); // IFF_UP|LOOPBACK|RUNNING
                    payload.extend_from_slice(&0u32.to_le_bytes());
                    // rtattr: len(2) type(2) + data, aligned 4
                    let name = b"lo\0";
                    let alen = (4 + name.len() + 3) & !3;
                    payload.extend_from_slice(&(alen as u16).to_le_bytes());
                    payload.extend_from_slice(&3u16.to_le_bytes()); // IFLA_IFNAME
                    payload.extend_from_slice(name);
                    while payload.len() % 4 != 0 { payload.push(0); }
                    let total = 16 + payload.len();
                    reply.extend_from_slice(&(total as u32).to_le_bytes());
                    reply.extend_from_slice(&16u16.to_le_bytes()); // RTM_NEWLINK
                    reply.extend_from_slice(&0x0002u16.to_le_bytes()); // NLM_F_MULTI? use 0x0000
                    reply.extend_from_slice(&nlmsg_seq.to_le_bytes());
                    reply.extend_from_slice(&0u32.to_le_bytes()); // pid
                    reply.extend_from_slice(&payload);
                    // NLMSG_DONE
                    reply.extend_from_slice(&20u32.to_le_bytes());
                    reply.extend_from_slice(&3u16.to_le_bytes());
                    reply.extend_from_slice(&0x0002u16.to_le_bytes());
                    reply.extend_from_slice(&nlmsg_seq.to_le_bytes());
                    reply.extend_from_slice(&0u32.to_le_bytes());
                    reply.extend_from_slice(&0u32.to_le_bytes());
                } else if nlmsg_type == 22 || nlmsg_type == 26 { // RTM_GETADDR / RTM_GETROUTE
                    reply.extend_from_slice(&20u32.to_le_bytes());
                    reply.extend_from_slice(&3u16.to_le_bytes());
                    reply.extend_from_slice(&0x0002u16.to_le_bytes());
                    reply.extend_from_slice(&nlmsg_seq.to_le_bytes());
                    reply.extend_from_slice(&0u32.to_le_bytes());
                    reply.extend_from_slice(&0u32.to_le_bytes());
                }
                if !reply.is_empty() {
                    if let Some(Some(nl)) = netlinks().get_mut(fdinfo.file) { nl.rx.extend_from_slice(&reply); }
                    mark_io_dirty();
                }
            }
            return len as i64;
        }
        if fdinfo.is_dev == 7 {
            let sid = fdinfo.file;
            let us = unix_socks();
            if unsafe { SOCKDBG } {
                let pl = us.get(sid).and_then(|x| x.as_ref()).map(|u| u.peer).unwrap_or(usize::MAX);
                console(b"[lsrv] sw t="); putn(mono_ms()); console(b" pid="); putn(p.pid); console(b" sid="); putn(sid as u64);
                console(b" peer="); putn(if pl==usize::MAX {0} else {pl as u64}); console(b" len="); putn(len as u64);
                let mut hb = [0u8; 160];
                let hl = core::cmp::min(len, 160);
                gread(p, ptr, &mut hb[..hl]);
                console(b" h="); for i in 0..hl { hex(hb[i] as u64); }
                console(b"\n");
            }
            let (peer, alive, wr_shut) = match us.get(sid) { Some(Some(u)) => (u.peer, true, u.wr_shut), _ => (usize::MAX, false, true) };
            if !alive || peer == usize::MAX || wr_shut { return -32; } // EPIPE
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
            let total_pages = if !f.arena_slots.is_empty() { f.arena_len / 0x1000 } else { f.pages.len() };
            let mut done = 0usize;
            while done < got {
                let off = pos + done;
                let page = off / 0x1000; let poff = off % 0x1000;
                if page >= total_pages { break; }
                let n = core::cmp::min(got - done, 0x1000 - poff);
                if let Some(va) = fb_page_va(page) {
                    let dst = unsafe { core::slice::from_raw_parts_mut((va + poff) as *mut u8, n) };
                    dst.copy_from_slice(&tmp[done..done + n]);
                    done += n;
                } else { break; }
            }
            if let Some(fd2) = p.fds.get_mut(fd) { fd2.pos += done; }
            let _ = e::fb_present();
            return done as i64;
        }
        // cgroup2 control file write: route to cg_write (P1.5).
        if fdinfo.is_dev == 0 {
            let cpath = { let v = vfs(); if fdinfo.file < v.nodes.len() { v.nodes[fdinfo.file].path.clone() } else { Vec::new() } };
            if is_cgroup_path(&cpath) {
                let mut tmp = alloc::vec![0u8; len.min(65536)];
                let got = gread(p, ptr, &mut tmp);
                let _ = cg_write(&cpath, &tmp[..got]);
                return got as i64;
            }
        }
        if fdinfo.is_dev == 0 {
            if let Some(id) = node_shm_lookup(fdinfo.file) {
                if shm_files().get(id).and_then(|x| x.as_ref()).map(|sf| sf.seals & 0x8 != 0).unwrap_or(false) { return -1; }
                let mut tmp = alloc::vec![0u8; len.min(65536)];
                let got = gread(p, ptr, &mut tmp);
                let pos = match p.fds.get(fd) { Some(f) => f.pos, None => return -9 };
                let w = shm_write_at(id, pos, &tmp[..got]);
                if let Some(f) = p.fds.get_mut(fd) { f.pos += w; }
                return w as i64;
            }
        }
        // Regular file write. Previous code returned 0 when len > 64 KiB,
        // which Python's buffered writer (e.g. importlib writing a .pyc) treats
        // as "no progress" and retries forever. Loop in <=64 KiB chunks instead.
        let mut done = 0usize;
        while done < len {
            let chunk = core::cmp::min(len - done, 65536);
            let mut tmp = alloc::vec![0u8; chunk];
            let got = gread(p, ptr + done as u64, &mut tmp);
            if got == 0 { break; }
            let v = vfs();
            let i = match v.upper_materialised(fdinfo.file) { Ok(i) => i, Err(_) => return if done > 0 { done as i64 } else { -5 } };
            let d = &mut v.nodes[i].data;
            let pos = match p.fds.get(fd) { Some(f) => f.pos, None => return -9 };
            let end = pos + got;
            if end > d.len() { d.resize(end, 0); }
            d[pos..end].copy_from_slice(&tmp[..got]);
            if let Some(f) = p.fds.get_mut(fd) { f.pos = end; }
            done += got;
        }
        if done > 0 {
            // IN_MODIFY on the written path (also delivered to a parent-dir watch).
            let path = { let v = vfs(); let i = v.upper_materialised(fdinfo.file).unwrap_or(usize::MAX); if i < v.nodes.len() { v.nodes[i].path.clone() } else { Vec::new() } };
            if !path.is_empty() { inotify_path(&path, 0x2, false); }
            p.fd_written.insert(fd);
        }
        return done as i64;
    }
    -9
}

/// Resolve a path argument relative to `dirfd` (AT_FDCWD = -100) and the
/// process cwd. Returns the absolute normalized path (symlinks resolved later).

/// Parse "/proc/self/fd/<n>" or "/proc/<pid>/fd/<n>" -> fd number.
pub fn proc_fd_path(path: &[u8]) -> Option<i32> {
    let rest = path.strip_prefix(b"/proc/")?;
    let slash = rest.iter().position(|&c| c == b'/')?;
    let who = &rest[..slash];
    if who != b"self" && !(who.iter().all(|c| c.is_ascii_digit()) && !who.is_empty()) { return None; }
    let tail = rest[slash + 1..].strip_prefix(b"fd/")?;
    if tail.is_empty() || !tail.iter().all(|c| c.is_ascii_digit()) { return None; }
    let mut n: i32 = 0;
    for &c in tail { n = n.checked_mul(10)?.checked_add((c - b'0') as i32)?; }
    Some(n)
}

/// Resolve a path without translating through the mount table (the visible
/// namespace path): used for mount/umount/pivot_root mountpoints.
fn resolve_visible_at(p: &Proc, dirfd: i64, raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() { return None; }
    let slash = raw.len() > 1 && raw[raw.len() - 1] == b'/';
    let mut out = if raw[0] == b'/' { norm_path(b"/", raw) }
    else if dirfd == -100 { norm_path(&p.cwd, raw) }
    else {
        let f = p.fds.get(dirfd as i32)?;
        let v = vfs();
        if f.file >= v.nodes.len() || v.kind_of(f.file) != KIND_DIR { return None; }
        let base = v.nodes[f.file].path.clone();
        norm_path(&base, raw)
    };
    if slash && out != b"/" { out.push(b'/'); }
    Some(out)
}
fn resolve_at(p: &Proc, dirfd: i64, raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() { return None; }
    // Preserve a trailing slash: POSIX requires the final component to be a
    // directory (ENOTDIR otherwise), which Xorg's module loader relies on.
    let slash = raw.len() > 1 && raw[raw.len() - 1] == b'/';
    let mut out = if raw[0] == b'/' { norm_path(b"/", raw) }
    else if dirfd == -100 { norm_path(&p.cwd, raw) }
    else {
        let f = p.fds.get(dirfd as i32)?;
        let v = vfs();
        if f.file >= v.nodes.len() || v.kind_of(f.file) != KIND_DIR { return None; }
        let base = v.nodes[f.file].path.clone();
        norm_path(&base, raw)
    };
    // P1.1: translate the visible path through the process's mount table.
    let vis = out.clone();
    out = mnt_translate(&p.mnt_ns, &out);
    // P1.2 overlay: a path not present in the upperdir falls back to the
    // lowerdirs (top-first); new files are created in the upper (translated).
    if mnt_is_overlay(&p.mnt_ns, &vis) && vfs().lstat(&out).is_err() {
        for cand in mnt_overlay_lower(&p.mnt_ns, &vis) {
            if vfs().lstat(&cand).is_ok() { out = cand; break; }
        }
    }
    if slash && out != b"/" { out.push(b'/'); }
    Some(out)
}

// ---- netstack TCP sockets (AF_INET via coreland netstack, IF_NET_REQ) ----
// is_dev = 16; Fd.file holds the netstack socket handle (0 = unconnected).
const NET_OP_CONNECT: u64 = 1;
const NET_OP_STATE: u64 = 3;
const NET_OP_READ: u64 = 4;
const NET_OP_WRITE: u64 = 5;
const NET_OP_CLOSE: u64 = 6;
const NET_OP_SHUTDOWN: u64 = 7;

fn net_sock_connect(port: u16, ip: [u8; 4]) -> u64 {
    // netstack OP_CONNECT: word0 = port, word1 = IPv4 little-endian bytes
    let ipw = u32::from_le_bytes(ip) as u64;
    let r = e::net_call(NET_OP_CONNECT, &[port as u64, ipw], 0);
    if r & (1u64 << 63) != 0 { 0 } else { r }
}
fn net_sock_state(h: u64) -> u64 {
    if h == 0 { return 0; }
    let r = e::net_call(NET_OP_STATE, &[h], 0);
    if r & (1u64 << 63) != 0 { 0 } else { r }
}
fn net_sock_read(h: u64, out: &mut [u8]) -> usize {
    if h == 0 || out.is_empty() { return 0; }
    let (cap, va) = match e::net_frame() { Some(x) => x, None => return 0 };
    let len = core::cmp::min(out.len(), 4096);
    let r = e::net_call(NET_OP_READ, &[h, len as u64], cap);
    if r & (1u64 << 63) != 0 { return 0; }
    let n = core::cmp::min(r as usize, len);
    let src = unsafe { core::slice::from_raw_parts(va as *const u8, n) };
    out[..n].copy_from_slice(src);
    n
}
// ---- P0.9 UDP + loopback (127.0.0.1) -------------------------------------
// UDP sockets are implemented locally in linuxserver for loopback (no netd
// needed): each bound UDP socket has a port and an rx queue. sendto to
// 127.0.0.1 delivers to the bound socket (or is dropped); sends to other IPs
// go through netd OP_UDP_BIND/OP_UDP_SEND if a net interface is present.
struct UdpSock { port: u16, rx: Vec<(Vec<u8>, [u8; 4], u16)>, bound: bool }
static mut UDP_SOCKS: Option<Vec<Option<UdpSock>>> = None;
fn udp_socks() -> &'static mut Vec<Option<UdpSock>> {
    unsafe { if UDP_SOCKS.is_none() { UDP_SOCKS = Some(Vec::new()); } UDP_SOCKS.as_mut().unwrap() }
}
fn udp_new() -> usize { let t = udp_socks(); let id = t.len(); t.push(Some(UdpSock { port: 0, rx: Vec::new(), bound: false })); id }
fn udp_bind(id: usize, port: u16) -> bool {
    if port == 0 {
        // ephemeral
        let mut p = 40000u16;
        while udp_socks().iter().any(|x| x.as_ref().map(|u| u.port == p).unwrap_or(false)) { p += 1; }
        if let Some(u) = udp_socks().get_mut(id).and_then(|x| x.as_mut()) { u.port = p; u.bound = true; }
        return true;
    }
    if udp_socks().iter().enumerate().any(|(i, x)| i != id && x.as_ref().map(|u| u.port == port && u.bound).unwrap_or(false)) { return false; }
    if let Some(u) = udp_socks().get_mut(id).and_then(|x| x.as_mut()) { u.port = port; u.bound = true; }
    true
}
/// Deliver a datagram to the loopback UDP socket bound to `port`.
fn udp_deliver(port: u16, data: &[u8], src_ip: [u8; 4], src_port: u16) -> bool {
    for u in udp_socks().iter_mut() {
        if let Some(u) = u.as_mut() {
            if u.bound && u.port == port { u.rx.push((data.to_vec(), src_ip, src_port)); mark_io_dirty(); return true; }
        }
    }
    false
}

fn net_sock_write(h: u64, data: &[u8]) -> usize {
    if h == 0 || data.is_empty() { return 0; }
    let (cap, va) = match e::net_frame() { Some(x) => x, None => return 0 };
    let len = core::cmp::min(data.len(), 4096);
    let dst = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len) };
    dst.copy_from_slice(&data[..len]);
    let r = e::net_call(NET_OP_WRITE, &[h, len as u64], cap);
    if r & (1u64 << 63) != 0 { return 0; }
    core::cmp::min(r as usize, len)
}

struct NetlinkSock { rx: Vec<u8> }
static mut NETLINKS: Option<Vec<Option<NetlinkSock>>> = None;
fn netlinks() -> &'static mut Vec<Option<NetlinkSock>> {
    unsafe { if NETLINKS.is_none() { NETLINKS = Some(Vec::new()); } NETLINKS.as_mut().unwrap() }
}
fn netlink_next() -> usize {
    let t = netlinks(); let id = t.len(); t.push(Some(NetlinkSock { rx: Vec::new() })); id
}

fn do_syscall(procs: &mut Vec<Proc>, pi: usize, nr: u64, a: [u64; 6], w: &mut [u64; 52]) -> i64 {
    {
        // Live tids of this process's thread group (for /proc/self/task).
        let q0 = &procs[pi];
        let gpid = if q0.is_thread { q0.group_id } else { q0.pid };
        let mut tids: Vec<u64> = Vec::new();
        for q in procs.iter() {
            if q.exited { continue; }
            let qg = if q.is_thread { q.group_id } else { q.pid };
            if qg == gpid { tids.push(q.tid as u64); }
        }
        if !tids.contains(&(q0.tid as u64)) { tids.push(q0.tid as u64); }
        set_proc_tids(tids);
    }
    let p = &mut procs[pi];
    set_proc_ctx(p.pid, p.parent_pid, p.tid as u64, &p.cwd, &p.argv0);
    set_proc_caps(p.cap_permitted, p.cap_effective, p.seccomp_mode, p.seccomp_filters);
    set_proc_nspid(if p.pid_ns != 0 { pid_ns_visible(p.pid_ns, p.pid) } else { 0 });
    if p.pid_ns != 0 { set_proc_pid_visible(pid_ns_visible(p.pid_ns, p.pid)); }
    set_proc_ns_ids(0, p.pid_ns, p.net_ns, if p.ns_flags & 0x4000000 != 0 { 1 } else { 0 }, if p.ns_flags & 0x8000000 != 0 { 1 } else { 0 }, if p.ns_flags & 0x10000000 != 0 { 1 } else { 0 }, if p.ns_flags & 0x20000000 != 0 { 1 } else { 0 });
    // /proc/self/mountinfo reflects the process's mount table (P1.1).
    {
        let mut mi: Vec<u8> = Vec::new();
        mi.extend_from_slice(b"36 35 98:0 / / rw,relatime - rootfs rootfs rw\n");
        mi.extend_from_slice(b"37 36 0:1 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n");
        mi.extend_from_slice(b"38 36 0:2 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n");
        mi.extend_from_slice(b"39 36 0:3 / /dev rw,nosuid,relatime - devtmpfs devtmpfs rw\n");
        mi.extend_from_slice(b"40 36 0:4 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n");
        mi.extend_from_slice(b"41 36 0:5 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n");
        let mut id = 42u32;
        for m in p.mnt_ns.mounts.iter() {
            let ty: &[u8] = match m.fstype { 1 => b"tmpfs", 2 => b"proc", 3 => b"sysfs", 4 => b"devpts", 5 => b"overlay", _ => b"none" };
            // "id parent major:minor root mountpoint options - fstype source super"
            let mut line = Vec::new();
            let mut n = id; let mut digs = Vec::new();
            if n == 0 { digs.push(b'0'); } while n > 0 { digs.push(b'0' + (n % 10) as u8); n /= 10; }
            for &d in digs.iter().rev() { line.push(d); }
            line.extend_from_slice(b" 36 0:"); line.extend_from_slice(&id.to_le_bytes()[..0]);
            let mut n2 = id; let mut d2 = Vec::new();
            if n2 == 0 { d2.push(b'0'); } while n2 > 0 { d2.push(b'0' + (n2 % 10) as u8); n2 /= 10; }
            for &d in d2.iter().rev() { line.push(d); }
            line.extend_from_slice(b" / "); line.extend_from_slice(&m.mountpoint);
            line.extend_from_slice(b" rw - "); line.extend_from_slice(ty);
            line.push(b' '); line.extend_from_slice(if m.fstype == 0 { &m.source } else { b"tmpfs" });
            line.extend_from_slice(b" rw\n");
            mi.extend_from_slice(&line);
            id += 1;
        }
        set_proc_mountinfo(mi);
    }
    let mut ret: i64 = -38; // -ENOSYS
    match nr {
        0 => { // read(fd, buf, len)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            ret = proc_read(p, fd, ptr, len);
        }
        1 => { // write(fd, buf, len)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            ret = proc_write(p, fd, ptr, len);
            if ret > 0 { sock_msg_end(p, fd); }
        }
        2 | 257 | 437 => { // open / openat / openat2
            let (dirfd, ptr, flags) = if nr == 2 { (-100i64, a[0], a[1] as i32) }
                else if nr == 257 { (a[0] as i32 as i64, a[1], a[2] as i32) }
                else {
                    // openat2(dirfd, path, how, size): open_how { u64 flags; u64 mode; u64 resolve; }
                    let mut how = [0u8; 24];
                    gread(p, a[2], &mut how);
                    let f = u64::from_le_bytes([how[0],how[1],how[2],how[3],how[4],how[5],how[6],how[7]]);
                    (a[0] as i32 as i64, a[1], f as i32)
                };
            let raw = gread_cstr(p, ptr, 256);
            let path = resolve_at(p, dirfd, &raw);
            let path = match path { Some(x) => x, None => { ret = -2; return ret; } };
            // /dev/ptmx -> allocate a new pty, return the master fd (is_dev 20)
            if path == b"/dev/ptmx" {
                let id = pty_new();
                let mut fd = 3i32; while p.fds.get(fd).is_some() { fd += 1; }
                fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 20, flags: ((flags as u32) & 0x80800) });
                ret = fd as i64;
                return ret;
            }
            // /dev/pts/N -> slave end of pty N (is_dev 21); must exist and be unlocked
            if path.starts_with(b"/dev/pts/") {
                let mut n: usize = 0; let mut ok = true;
                for &c in &path[9..] { if !c.is_ascii_digit() { ok = false; break; } n = n * 10 + (c - b'0') as usize; }
                if !ok || n >= ptys().len() || ptys()[n].is_none() { ret = -2; return ret; }
                if ptys()[n].as_ref().map(|x| x.locked).unwrap_or(true) { ret = -13; return ret; } // EACCES
                if let Some(pt) = ptys()[n].as_mut() { pt.slave_open = true; pt.slave_refs += 1; }
                let mut fd = 3i32; while p.fds.get(fd).is_some() { fd += 1; }
                fd_put(&mut p.fds, fd, Fd { file: n, pos: 0, is_dir: false, is_dev: 21, flags: ((flags as u32) & 0x80800) });
                ret = fd as i64;
                return ret;
            }
            if let Some(oldfd) = proc_fd_path(&path) {
                // /proc/<pid>/fd/<n>: reopen the underlying open file description.
                let src = match p.fds.get(oldfd).cloned() { Some(f) => f, None => { ret = -9; return ret; } };
                let mut fd = 3i32;
                while p.fds.get(fd).is_some() { fd += 1; }
                let mut nf = src;
                nf.pos = 0;
                nf.flags = (flags as u32) & (0x3 | 0x400 | 0x800 | 0x1000 | 0x4000 | 0x40000 | 0x80000 | 0x200000);
                if nf.is_dev == 14 {
                    if let Some(sf) = shm_files().get_mut(nf.file).and_then(|x| x.as_mut()) { sf.refs += 1; }
                }
                if fd_pipe_end(&src).is_some() { inc_pipe_end(&src); }
                fd_put(&mut p.fds, fd, nf);
                ret = fd as i64;
                return ret;
            }
            match fs_open(&path, flags) {
                Ok(file) => {
                    let is_dir = vfs().kind_of(file) == KIND_DIR;
                    { if flags & 0x40 != 0 { inotify_path(&path, 0x100, is_dir); } inotify_path(&path, 0x20, is_dir); }
                    let mut is_dev = if path == b"/dev/null" { 1 } else if path == b"/dev/zero" { 2 } else if path == b"/dev/urandom" { 3 } else if path == b"/dev/fb0" { 6 } else if path == b"/dev/input/event0" { 9 } else if path == b"/dev/input/event1" { 10 } else if path == b"/dev/dri/card0" { DRM_DEV_CARD } else if path == b"/dev/dri/renderD128" { DRM_DEV_RENDER } else if path == b"/dev/kmsg" { 22 } else { 0 };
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
                    // allocate lowest free fd >= 0 (a slot 0/1/2 that was
                    // explicitly closed is reusable)
                    let mut fd = 0i32;
                    while fd <= 2 && p.closed012 & (1 << fd) == 0 { fd += 1; }
                    if fd > 2 { fd = 3; }
                    while p.fds.get(fd).is_some() { fd += 1; }
                    if fd <= 2 { p.closed012 &= !(1 << fd); }
                    let file_field = if is_dev == 14 { shm_id } else { file };
                    fd_put(&mut p.fds, fd, Fd { file: file_field, pos: 0, is_dir, is_dev, flags: (flags as u32) & (0x3 | 0x400 | 0x800 | 0x1000 | 0x4000 | 0x40000 | 0x80000 | 0x200000) });
                    ret = fd as i64;
                }
                Err(e) => ret = e,
            }
        }
        3 => { // close
            let fd = a[0] as i32;
            if fd >= 0 && fd <= 2 {
                // 0/1/2 are implicit console descriptors when absent. A real
                // close() must make them absent so the next open/dup2 reuses
                // the slot (ash does close(0); open("/dev/null", O_RDONLY)).
                p.fds.close(fd);
                p.open_key.remove(&fd);
                p.closed012 |= 1 << fd;
                ret = 0;
            }
            else if close_fd(p, fd) { ret = 0; } else { ret = -9; }
        }
        8 => { // lseek(fd, off, whence)
            let fd = a[0] as i32; let off = a[1] as i64; let whence = a[2] as i32;
            if let Some(f) = p.fds.get_mut(fd) {
                let sz = if f.is_dev == 6 { fb_dev().map(|d| d.w as i64 * d.h as i64 * 4).unwrap_or(0) }
                    else if f.is_dev == 14 { shm_files().get(f.file).and_then(|x| x.as_ref()).map(|s| s.size as i64).unwrap_or(0) }
                    else { vfs().size_of(f.file) as i64 };
                let np = match whence { 0 => off, 1 => f.pos as i64 + off, 2 => sz + off, _ => -22 };
                if np < 0 { ret = -22; } else { f.pos = np as usize; ret = np; }
            } else { ret = -9; }
        }
        17 => { // pread64(fd, buf, len, off)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize; let off = a[3] as usize;
            if let Some(f) = p.fds.get(fd).cloned() {
                if f.is_dev == 6 {
                    if let Some(fd2) = p.fds.get_mut(fd) { fd2.pos = off; }
                    ret = proc_read(p, fd, ptr, len);
                    return ret;
                }
                if f.is_dev == 14 { // shm pread (does not move the fd offset)
                    let id = f.file;
                    let size = shm_files().get(id).and_then(|x| x.as_ref()).map(|sf| sf.size).unwrap_or(0);
                    if off >= size { ret = 0; }
                    else {
                        let want = core::cmp::min(len, size - off);
                        let mut tmp = alloc::vec![0u8; want];
                        let mut done = 0usize;
                        while done < want {
                            let o = off + done; let pg = (o / 4096) as u64; let poff = o % 4096;
                            let n = core::cmp::min(want - done, 4096 - poff);
                            if let Some(slot) = shm_files().get(id).and_then(|x| x.as_ref()).and_then(|sf| sf.pages.get(&pg).copied()) {
                                frame_read(slot, poff, &mut tmp[done..done + n]);
                            }
                            done += n;
                        }
                        ret = gwrite(p, ptr, &tmp) as i64;
                    }
                } else if let Some(id) = node_shm_lookup(f.file) {
                    let size = match shm_files().get(id).and_then(|x| x.as_ref()) { Some(sf) => sf.size, None => 0 };
                    if off >= size { ret = 0; }
                    else {
                        let want = core::cmp::min(len, size - off);
                        let mut tmp = alloc::vec![0u8; want];
                        let got = shm_read_at(id, off, &mut tmp);
                        ret = gwrite(p, ptr, &tmp[..got]) as i64;
                    }
                } else {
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
                }
            } else { ret = -9; }
        }
        18 => { // pwrite64
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize; let off = a[3] as usize;
            if let Some(f) = p.fds.get(fd).cloned() {
                if f.is_dev == 6 {
                    if let Some(fd2) = p.fds.get_mut(fd) { fd2.pos = off; }
                    ret = proc_write(p, fd, ptr, len);
                    return ret;
                }
                if f.is_dev == 14 { // shm pwrite (does not move the fd offset)
                    let id = f.file;
                    if shm_files().get(id).and_then(|x| x.as_ref()).map(|sf| sf.seals & 0x8 != 0).unwrap_or(false) { ret = -1; }
                    else {
                        let mut tmp = alloc::vec![0u8; len.min(65536)];
                        let got = gread(p, ptr, &mut tmp);
                        let end = off + got;
                        if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { if end > sf.size { sf.size = end; } }
                        let mut done = 0usize;
                        while done < got {
                            let o = off + done; let pg = (o / 4096) as u64; let poff = o % 4096;
                            let n = core::cmp::min(got - done, 4096 - poff);
                            if let Some(slot) = shm_page_slot(id, pg) {
                                frame_write(slot, poff, &tmp[done..done + n]);
                            } else { break; }
                            done += n;
                        }
                        ret = done as i64;
                    }
                } else if let Some(id) = node_shm_lookup(f.file) {
                    let mut tmp = alloc::vec![0u8; len.min(65536)];
                    let got = gread(p, ptr, &mut tmp);
                    ret = shm_write_at(id, off, &tmp[..got]) as i64;
                } else {
                    let mut tmp = alloc::vec![0u8; len];
                    let got = gread(p, ptr, &mut tmp);
                    let v = vfs();
                    let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(e) => { ret = e; return ret; } };
                    let d = &mut v.nodes[i].data;
                    let end = off + got;
                    if end > d.len() { d.resize(end, 0); }
                    d[off..end].copy_from_slice(&tmp[..got]);
                    ret = got as i64;
                }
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
                // Zero-length iovecs are legal (musl's __stdio_write passes an
                // empty first iov): skip them instead of treating them as EOF.
                if len == 0 { continue; }
                let sub = proc_write(p, fd, base, len as usize);
                if sub < 0 { if total == 0 { total = sub; } break; }
                total += sub;
                if (sub as u64) < len { break; }
            }
            if total > 0 { sock_msg_end(p, fd); }
            ret = total;
        }
        4 | 5 | 6 | 262 => { // stat / fstat / lstat / newfstatat
            let mut st = [0u8; 144];
            let r = if nr == 5 {
                let fd = a[0] as i32;
                if fd <= 2 { stat_mode(&mut st, 0o010600, 0, 100 + fd as u64); Ok(()) } // FIFO (pipe), not a tty: matches the real serial/pipe stdout
                else if let Some(f) = p.fds.get(fd).cloned() {
                    if let Some((id, _)) = fd_pipe_end(&f) {
                        let avail = pipes().get(id).map(|pi| pi.buf.len()).unwrap_or(0);
                        stat_mode(&mut st, 0o010600, avail as u64, 900 + id as u64); Ok(())
                    } else if f.is_dev == DRM_DEV_CARD || f.is_dev == DRM_DEV_RENDER {
                        drm_fstat(&mut st, f.is_dev == DRM_DEV_RENDER); Ok(())
                    } else if f.is_dev == 7 || f.is_dev == 8 || (f.is_dev >= 11 && f.is_dev <= 14) {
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
                        else if let Some(f) = p.fds.get(fd).cloned() {
                    if let Some((id, _)) = fd_pipe_end(&f) {
                        let avail = pipes().get(id).map(|pi| pi.buf.len()).unwrap_or(0);
                        stat_mode(&mut st, 0o010600, avail as u64, 900 + id as u64); Ok(())
                    } else if f.is_dev == DRM_DEV_CARD || f.is_dev == DRM_DEV_RENDER {
                        drm_fstat(&mut st, f.is_dev == DRM_DEV_RENDER); Ok(())
                    } else { fs_fstat(f.file, &mut st) }
                } else { Err(-9) };
                    if r.is_ok() { gwrite(p, a[2], &st); }
                    r
                } else {
                    let path = match resolve_at(p, a[0] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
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
                else if let Some(f) = p.fds.get(fd).cloned() {
                    if let Some((id, _)) = fd_pipe_end(&f) {
                        let avail = pipes().get(id).map(|pi| pi.buf.len()).unwrap_or(0);
                        stat_mode(&mut st, 0o010600, avail as u64, 900 + id as u64); Ok(())
                    } else { fs_fstat(f.file, &mut st) }
                } else { Err(-9) }
            } else {
                let path = match resolve_at(p, a[0] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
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
                    b[0..4].copy_from_slice(&0x17ffu32.to_le_bytes()); // + STATX_MNT_ID
                    // stx_mnt_id at 0x90, stx_dev_major/minor at 0x88/0x8c
                    b[0x88..0x8c].copy_from_slice(&0u32.to_le_bytes());
                    b[0x8c..0x90].copy_from_slice(&0u32.to_le_bytes());
                    b[0x90..0x98].copy_from_slice(&1u64.to_le_bytes());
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
            let (dirfd, ptr, outptr, len) = if nr == 267 { (a[0] as i32 as i64, a[1], a[2], a[3] as usize) } else { (-100i64, a[0], a[1], a[2] as usize) };
            let raw = gread_cstr(p, ptr, 256);
            // readlinkat(fd, "", ...) refers to the opened file itself.
            if raw.is_empty() && nr == 267 && dirfd >= 3 {
                if let Some(f) = p.fds.get(dirfd as i32).cloned() {
                    let v = vfs();
                    if f.file < v.nodes.len() {
                        let val = v.nodes[f.file].path.clone();
                        let n = core::cmp::min(val.len(), len);
                        if n > 0 { gwrite(p, outptr, &val[..n]); }
                        ret = n as i64;
                    } else { ret = -2; }
                } else { ret = -9; }
                return ret;
            }
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            if let Some(tgt) = proc_readlink(&path) {
                let n = core::cmp::min(tgt.len(), len);
                if n > 0 { gwrite(p, outptr, &tgt[..n]); }
                ret = n as i64;
                return ret;
            }
            if let Some(ofd) = proc_fd_path(&path) {
                if let Some(f) = p.fds.get(ofd).cloned() {
                    let v = vfs();
                    let target: Vec<u8> = if f.is_dev == 0 && f.file < v.nodes.len() { v.nodes[f.file].path.clone() }
                        else { let mut t = b"/dev/fd/".to_vec(); let mut n = ofd.max(0) as u32; let mut d = [0u8; 12]; let mut k = 0; if n == 0 { d[0] = b'0'; k = 1; } while n > 0 { d[k] = b'0' + (n % 10) as u8; k += 1; n /= 10; } for i in (0..k).rev() { t.push(d[i]); } t };
                    let n = core::cmp::min(target.len(), len);
                    if n > 0 { gwrite(p, outptr, &target[..n]); }
                    ret = n as i64;
                } else { ret = -9; }
                return ret;
            }
            if hostsys::is_proc_self_exe(&path) {
                let val = p.argv0.clone();
                let n = core::cmp::min(val.len(), len);
                if n > 0 { gwrite(p, outptr, &val[..n]); }
                ret = n as i64;
            } else {
                // Follow symlinks in intermediate components only (the final
                // component itself is the link being read).
                let link_path = match vfs().resolve(&path, false) { Ok((rp, _, _, _)) => rp, Err(_) => path.clone() };
                match vfs().readlink_raw(&link_path) {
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
                if e <= s { return false; }
                if p.vmas.iter().any(|v| v.start < e && v.end > s) { return true; }
                p.pages.range(s..e).next().is_some() ||
                    p.huge.iter().any(|(&hb, _)| hb < e && hb + 0x20_0000 > s)
            };
            if fixed_noreplace && addr != 0 && overlaps(p, addr & !0xfff, (addr & !0xfff) + len) {
                ret = -17; // EEXIST
                return ret;
            }
            // A non-zero hint must be a canonical user address; glibc passes
            // garbage/high hints (e.g. 0x98968de4...) that produce non-canonical
            // mappings and #GP when touched. Ignore such hints (Linux treats
            // addr as a hint only when not MAP_FIXED).
            let hint_ok = addr >= 0x10000 && addr < 0x0000_8000_0000_0000 && addr & 0xfff == 0;
            if (fixed || fixed_noreplace) && addr >= 0x0000_8000_0000_0000 { ret = -22; return ret; }
            if flags & 0x40000 != 0 { ret = -22; return ret; } // MAP_HUGETLB: unsupported
            let grow_down = flags & 0x100 != 0; // MAP_GROWSDOWN (thread stacks)
            let base = if (fixed || fixed_noreplace) && addr != 0 { addr & !0xfff } else {
                // Non-fixed: honour a free page-aligned in-range hint, else
                // allocate from mmap_next, skipping over any existing mapping.
                let mut b = if hint_ok && !overlaps(p, addr, addr + len) { addr } else { *p.mmap_next };
                while overlaps(p, b, b + len) { b = (b + len + 0x1000) & !0xfff; }
                b
            };
            // MAP_FIXED mappings must also advance the bump pointer so later
            // non-fixed mmaps never overlap them.
            let end = base + len + 0x1000;
            if end > *p.mmap_next { *p.mmap_next = end; }
            // A fixed mapping replaces whatever was there: drop stale
            // materialised pages in the range (push_vma clips the VMAs).
            if fixed || fixed_noreplace {
                unmap_range_pages(p, base, len);
            }
            let mut rights = P_READ | P_USER;
            if prot & 2 != 0 { rights |= P_WRITE; }
            if prot & 4 != 0 { rights |= P_EXEC; }
            let fb_fd = !anon && p.fds.get(fd).map(|f| f.is_dev == 6).unwrap_or(false);
            let drm_fd = !anon && p.fds.get(fd).map(|f| f.is_dev == DRM_DEV_CARD || f.is_dev == DRM_DEV_RENDER).unwrap_or(false);
            let shm_id = if anon { None } else { p.fds.get(fd).filter(|f| f.is_dev == 14).map(|f| f.file) };
            let shm_id = if shm_id.is_some() { shm_id } else if !anon && !fb_fd && !drm_fd && (flags & 1) != 0 {
                // MAP_SHARED on a regular VFS file (Chromium temp-file shared
                // memory): back it with a shared ShmFile and convert this fd.
                match p.fds.get(fd).filter(|f| f.is_dev == 0).map(|f| f.file) {
                    Some(node) => match node_shm_get(node) {
                        Some(id) => {
                            if let Some(ff) = p.fds.get_mut(fd) { ff.is_dev = 14; ff.file = id; }
                            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.refs += 1; }
                            Some(id)
                        }
                        None => None,
                    },
                    None => None,
                }
            } else { None };
            if let Some(id) = shm_id {
                // Shared memory object (memfd / /dev/shm): map the object's own
                // Frames so writes are visible to every process mapping it.
                let size = match shm_files().get(id).and_then(|x| x.as_ref()) { Some(f) => f.size, None => { ret = -9; return ret; } };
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
                        if !e::vspace_map_rights(p.vspace, slot, va, rights) { break; }
                        p.pages.insert(va, Page { slot, objid: 0, cow: false, fb: false, shm: true, fcache: false , patched: false });
                        if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.refs += 1; }
                        va += 4096; k += 1;
                    }
                    if k < npages {
                        // Out of memory / mapping failure: roll back the partial
                        // mapping instead of returning a success that leaves the
                        // tail unmapped (the guest then faults writing it).
                        for j in 0..k {
                            let vj = base + (j as u64) * 4096;
                            let _ = e::vspace_unmap_va(p.vspace, vj);
                            if let Some(pg) = p.pages.remove(&vj) { release_page(&pg); }
                        }
                        ret = -12;
                    } else {
                        push_vma(p, Vma { start: base, end: base + (k * 4096) as u64, rights, backing: Backing::External { tag: shm_tag(id) }, flags: 0, committed: true });
                        ret = base as i64;
                    }
                }
            } else if drm_fd {
                // DRM dumb buffer mmap: `off` is the token from MODE_MAP_DUMB
                // (handle << 32). Pages are materialised from the dumb
                // buffer's backing frames (Backing::External, DRM tag).
                let handle = (off >> 32) as u32;
                if drm_virt::dumb_meta(handle).is_none() { ret = -22; return ret; }
                push_vma(p, Vma { start: base, end: base + len, rights, backing: Backing::External { tag: drm_tag(handle) }, flags: 0, committed: true });
                ret = base as i64;
            } else if anon {
                // Lazy: register the VMA; pages are materialised on first touch.
                // MAP_GROWSDOWN: mark with VMA_GROWSDOWN (our own bit 1<<8) so a
                // fault just below `start` extends the stack (Linux behaviour).
                push_vma(p, Vma { start: base, end: base + len, rights, backing: Backing::Anon, flags: if grow_down { 1 << 8 } else { 0 }, committed: true });
                ret = base as i64;
            } else if fb_fd {
                // /dev/fb0: map the displayd arena Frames into the guest
                // (zero-copy: guest writes the displayed framebuffer pages
                // directly). Arena frames are 2 MiB, so the mapping base is
                // 2 MiB aligned and the length rounded up to whole frames.
                let (fb_len, huge_arena) = match fb_dev() {
                    Some(f) => (f.w as usize * f.h as usize * 4, !f.arena_slots.is_empty()),
                    None => (0, false),
                };
                if fb_len == 0 || len == 0 { ret = -22; }
                else if huge_arena {
                    let map_len = core::cmp::min(len as usize, (fb_len + 0xfff) & !0xfff);
                    let nbytes = (map_len + 0x1f_ffff) & !0x1f_ffff;
                    let mut gbase = if (fixed || fixed_noreplace) && addr != 0 { base } else {
                        let mut b = (base + 0x1f_ffff) & !0x1f_ffff;
                        while overlaps(p, b, b + nbytes as u64) { b += 0x20_0000; }
                        b
                    };
                    if gbase & 0x1f_ffff != 0 { ret = -22; }
                    else {
                        let end2 = gbase + nbytes as u64 + 0x1000;
                        if end2 > *p.mmap_next { *p.mmap_next = end2; }
                        let _ = &mut gbase;
                        if !fb_map_proc(p, gbase, nbytes, rights) { ret = -12; }
                        else {
                            push_vma(p, Vma { start: gbase, end: gbase + nbytes as u64, rights, backing: Backing::External { tag: FB_TAG }, flags: 0, committed: true });
                            ret = gbase as i64;
                        }
                    }
                } else {
                    let map_len = core::cmp::min(len as usize, (fb_len + 0xfff) & !0xfff);
                    if !fb_map_proc(p, base, map_len, rights) { ret = -12; }
                    else {
                        push_vma(p, Vma { start: base, end: base + map_len as u64, rights, backing: Backing::External { tag: FB_TAG }, flags: 0, committed: true });
                        ret = base as i64;
                    }
                }
            } else {
                let file = match p.fds.get(fd).cloned() { Some(f) => f.file, None => { ret = -9; return ret; } };
                let filesz = vfs().size_of(file).saturating_sub(off).min(len);
                push_vma(p, Vma {
                    start: base, end: base + len, rights, flags: 0, committed: true,
                    backing: Backing::File { idx: Some(file), vaddr: base, off, filesz },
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
            // PROT_NONE (prot == 0): mark the VMAs as no-access so a later
            // fault is denied by the fault policy instead of demand-paged.
            {
                let mut out: Vec<Vma> = Vec::new();
                for old in p.vmas.iter() {
                    let (os, oe) = (old.start, old.end);
                    if oe <= addr || os >= addr + len { out.push(*old); continue; }
                    if os < addr { out.push(clip_vma(old, os, addr)); }
                    let ls = core::cmp::max(os, addr);
                    let le = core::cmp::min(oe, addr + len);
                    let mut nv = clip_vma(old, ls, le);
                    nv.rights = rights;
                    if prot & 7 == 0 { nv.flags |= easy_abirt::mem::VMA_NOACCESS; }
                    else { nv.flags &= !easy_abirt::mem::VMA_NOACCESS; }
                    out.push(nv);
                    if oe > addr + len { out.push(clip_vma(old, addr + len, oe)); }
                }
                out.sort_by_key(|v| v.start);
                *p.vmas = out;
            }
            let mut va = addr;
            while va < addr + len {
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
                let shared = p.huge.get(&hb).map(|h| h.shared).unwrap_or(false);
                if shared || (hb >= addr && hb + 0x20_0000 <= addr + len) {
                    // shared huge frame (fb arena): 2 MiB granular unmapping
                    if let Some(hp) = p.huge.remove(&hb) {
                        let _ = e::vspace_unmap_va(p.vspace, hb);
                        if !hp.shared {
                            let rf = frame_refs();
                            let last = match rf.get(&hp.objid) { Some(&c) => c <= 1, None => true };
                            if last { rf.remove(&hp.objid); free_frame_maybe_huge(hp.slot, hp.objid); }
                            else { *rf.get_mut(&hp.objid).unwrap() -= 1; }
                        }
                    }
                } else {
                    let _ = split_huge_page(p, hb);
                }
            }
            remove_vmas(p, addr, addr + len);
            // only walk pages that actually exist in this range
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
                }
            }
            ret = 0;
        }
        12 => { // brk(nva)
            let nva = a[0];
            let cur_brk = *p.brk_cur;
            if nva == 0 { ret = cur_brk as i64; }
            else if nva <= cur_brk { *p.brk_cur = nva; ret = nva as i64; }
            else {
                let from = (cur_brk + 0xfff) & !0xfff;
                let to = (nva + 0xfff) & !0xfff;
                // Lazy heap: one VMA; pages materialise on first access.
                push_vma(p, Vma { start: from, end: to, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon, flags: 0, committed: true });
                *p.brk_cur = nva; ret = nva as i64;
            }
        }
        21 | 269 | 439 => { // access / faccessat / faccessat2
            let (dirfd, ptr) = if nr == 21 { (-100i64, a[0]) } else { (a[0] as i32 as i64, a[1]) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let mut st = [0u8; 144];
            ret = match fs_stat(&path, &mut st) { Ok(()) => 0, Err(e) => e };
        }
        22 | 293 => { // pipe / pipe2(fds[2], flags)
            let ptr = a[0];
            if ptr == 0 { ret = -22; }
            else {
                let (rfd, wfd) = pipe_make(p);
                if a[1] as u32 & 0x800 != 0 {
                    if let Some(f) = p.fds.get_mut(rfd) { f.flags |= 0x800; }
                    if let Some(f) = p.fds.get_mut(wfd) { f.flags |= 0x800; }
                }
                // pipe2 O_CLOEXEC (0x80000): the ends must not leak across
                // fork+exec. Without it a child that execs keeps the parent's
                // write end open, so the parent's blocking read never sees EOF
                // (cinnamon waits forever on its Xwayland readiness pipe).
                if a[1] as u32 & 0x80000 != 0 {
                    if let Some(f) = p.fds.get_mut(rfd) { f.flags |= 0x80000; }
                    if let Some(f) = p.fds.get_mut(wfd) { f.flags |= 0x80000; }
                }
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&rfd.to_le_bytes());
                b[4..8].copy_from_slice(&wfd.to_le_bytes());
                gwrite(p, ptr, &b);
                ret = 0;
            }
        }
        213 => { // epoll_create(size) — old API, glibc's epoll_create calls this
            let es = epolls();
            let id = es.len();
            es.push(Some(Epoll { fds: Vec::new() }));
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 8, flags: 2 });
            ret = fd as i64;
        }
        291 => { // epoll_create1(flags) -> an fd (is_dev 8) referring to an Epoll
            let es = epolls();
            let id = es.len();
            es.push(Some(Epoll { fds: Vec::new() }));
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 8, flags: 2 });
            ret = fd as i64;
        }
        233 => { // epoll_ctl(epfd, op, fd, event)
            let epfd = a[0] as i32; let op = a[1] as i32; let fd = a[2] as i32; let evp = a[3];
            if unsafe { SOCKDBG } {
                let dev = p.fds.get(fd).map(|f| f.is_dev).unwrap_or(255);
                console(b"[lsrv] epctl t="); putn(mono_ms()); console(b" pid="); putn(p.pid); console(b" ep="); putn(epfd as u32 as u64); console(b" op="); putn(op as u32 as u64); console(b" fd="); putn(fd as u32 as u64); console(b" dev="); putn(dev as u64); console(b"\n");
            }
            let es = epolls();
            let epid = p.fds.get(epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
            if unsafe { SOCKDBG } && (op == 1 || op == 2) && p.fds.get(fd).map(|f| f.is_dev == 7).unwrap_or(false) {
                console(b"[lsrv] epS t="); putn(mono_ms()); console(b" pid="); putn(p.pid); console(b" ep="); putn(epfd as u32 as u64); console(b" op="); putn(op as u32 as u64); console(b" fd="); putn(fd as u32 as u64); console(b"\n");
            }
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
                    // Pipes (4/5), sockets (7), eventfd/timerfd/signalfd and epoll
                    // fds all support poll and must be accepted; only regular VFS
                    // files and directories are rejected.
                    let regular = p.fds.get(fd).map(|f| f.is_dev == 0 || f.is_dir).unwrap_or(false);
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
            let epid = p.fds.get(epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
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
                            if let Some(f) = p.fds.get(fd) { if (f.is_dev as usize) < 256 { ST_EP_FD_DEV[f.is_dev as usize] += 1; } }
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
                } else if !p.sig.pending.is_empty() {
                    ret = -4; // EINTR
                } else if p.itimer_next != 0 && mono_ms() >= p.itimer_next {
                    p.sig.pending.push(14); // SIGALRM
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
        28 => { // madvise(addr, len, advice)
            let addr = a[0]; let len = a[1]; let adv = a[2] as i32;
            let page = addr & !0xfff;
            let n_pages = ((addr & 0xfff) + len + 0xfff) / 0x1000;
            let mapped = || -> bool {
                if len == 0 { return true; }
                let mut va = page;
                let end = page.saturating_add(n_pages.saturating_mul(0x1000));
                while va < end {
                    if !(p.pages.contains_key(&va) || p.vmas.iter().any(|v| v.start <= va && va < v.end)) { return false; }
                    va = va.saturating_add(0x1000);
                }
                true
            };
            match adv {
                // MADV_NORMAL=0, RANDOM=1, SEQUENTIAL=2, WILLNEED=3, HUGEPAGE=14,
                // NOHUGEPAGE=15, DONTDUMP=16, DODUMP=17, COLD=20, PAGEOUT=21,
                // WIPEONFORK=18, KEEPONFORK=19, POPULATE_WRITE=23: accept no-op.
                0 | 1 | 2 | 3 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 23 => { ret = 0; }
                // MADV_DONTNEED=4, MADV_FREE=8, MADV_REMOVE=9: drop anonymous
                // pages (re-fault yields zero pages). File-backed pages stay
                // (data must survive; the FCACHE copy is the truth).
                4 | 8 | 9 => {
                    if !mapped() { ret = -12; } // ENOMEM
                    else {
                        let end = page.saturating_add(n_pages.saturating_mul(0x1000));
                        let victims: Vec<u64> = p.pages.keys().copied()
                            .filter(|&va| va >= page && va < end)
                            .filter(|&va| {
                                let pg = p.pages.get(&va).unwrap();
                                // only private anonymous pages can be dropped
                                !pg.fcache && !pg.shm && !pg.fb && vma_for(p, va).map(|v| matches!(v.backing, Backing::Anon)).unwrap_or(false)
                            }).collect();
                        for va in victims {
                            let _ = e::vspace_unmap_va(p.vspace, va);
                            if let Some(pg) = p.pages.remove(&va) { release_page(&pg); }
                        }
                        ret = 0;
                    }
                }
                // MADV_DONTFORK=10, MADV_DOFORK=11, MADV_MERGEABLE=12, MADV_UNMERGEABLE=13,
                // MADV_SOFT_OFFLINE=101, MADV_GUARD_INSTALL=102, MADV_GUARD_REMOVE=103: accept.
                10 | 11 | 12 | 13 | 101 | 102 | 103 => { ret = 0; }
                _ => { ret = -22; } // EINVAL
            }
        }
        32 => { // dup
            let old = a[0] as i32;
            if let Some(f) = p.fds.get(old).cloned() {
                let mut fd = 3i32; while p.fds.get(fd).is_some() { fd += 1; }
                inc_pipe_end(&f);
                fd_put(&mut p.fds, fd, f); ret = fd as i64;
            } else if old >= 0 && old <= 2 {
                let mut fd = 3i32; while p.fds.get(fd).is_some() { fd += 1; }
                fd_put(&mut p.fds, fd, Fd { file: old as usize, pos: 0, is_dir: false, is_dev: 23, flags: 0 });
                ret = fd as i64;
            } else { ret = -9; }
        }
        33 => { // dup2 / dup3
            let old = a[0] as i32; let new = a[1] as i32;
            // POSIX: dup2 clears FD_CLOEXEC on the new descriptor (the old
            // descriptor's close-on-exec flag is not inherited by the new fd).
            if new < 0 { ret = -9; }
            else if old == new { ret = if old <= 2 || p.fds.get(old).is_some() { new as i64 } else { -9 }; }
            else if let Some(mut f) = p.fds.get(old).cloned() {
                if let Some(oldf) = p.fds.close(new) { close_fd_entry(&oldf); p.open_key.remove(&new); }
                f.flags &= !0x80000;
                inc_pipe_end(&f);
                let ok = ensure_open_key(p, old);
                p.open_key.insert(new, ok);
                fd_put(&mut p.fds, new, f);
                if new <= 2 { p.closed012 &= !(1 << new); }
                ret = new as i64;
            } else if old <= 2 {
                // dup2 of a console fd (0/1/2 are implicit, absent from the fd
                // map): save a console copy at `new` (is_dev 23, file=old) so a
                // later dup2(new, old) restores the console. The shell uses
                // dup2(1, 10) ... dup2(10, 1) around redirections.
                if let Some(oldf) = p.fds.close(new) { close_fd_entry(&oldf); p.open_key.remove(&new); }
                fd_put(&mut p.fds, new, Fd { file: old as usize, pos: 0, is_dir: false, is_dev: 23, flags: 0 });
                ret = new as i64;
            } else { ret = -9; }
        }
        39 => { let g = if p.is_thread { p.group_id } else { p.pid }; ret = pid_ns_visible(p.pid_ns, g) as i64; } // getpid (tgid for threads, ns-visible)
        102 => { ret = p.uid as i64; } // getuid
        104 => { ret = p.gid as i64; } // getgid
        107 => { ret = p.euid as i64; } // geteuid
        108 => { ret = p.egid as i64; } // getegid
        105 => { // setuid(u): root may set any; unprivileged only own uid/euid
            let u = a[0] as u32;
            if p.euid == 0 || u == p.uid || u == p.euid { p.uid = u; p.euid = u; info_page_update_creds(p); ret = 0; } else { ret = -1; }
        }
        106 => { // setgid(g)
            let g = a[0] as u32;
            if p.euid == 0 || g == p.gid || g == p.egid { p.gid = g; p.egid = g; info_page_update_creds(p); ret = 0; } else { ret = -1; }
        }
        113 => { // setreuid(r, e)
            let r = a[0] as u32; let e = a[1] as u32;
            let nr = if r == u32::MAX { p.uid } else { r };
            let ne = if e == u32::MAX { p.euid } else { e };
            if p.euid == 0 || (nr == p.uid || nr == p.euid) && (ne == p.uid || ne == p.euid) { p.uid = nr; p.euid = ne; info_page_update_creds(p); ret = 0; } else { ret = -1; }
        }
        114 => { // setregid(r, e)
            let r = a[0] as u32; let e = a[1] as u32;
            let nr = if r == u32::MAX { p.gid } else { r };
            let ne = if e == u32::MAX { p.egid } else { e };
            if p.euid == 0 || (nr == p.gid || nr == p.egid) && (ne == p.gid || ne == p.egid) { p.gid = nr; p.egid = ne; info_page_update_creds(p); ret = 0; } else { ret = -1; }
        }
        115 => { ret = 0; } // getgroups
        116 => { ret = 0; } // setgroups
        117 => { // setresuid(r, e, s)
            let r = a[0] as u32; let e = a[1] as u32; let sv = a[2] as u32;
            let nr = if r == u32::MAX { p.uid } else { r };
            let ne = if e == u32::MAX { p.euid } else { e };
            let ns = if sv == u32::MAX { p.euid } else { sv };
            let can_setuid = p.euid == 0 || (p.cap_permitted & (1 << 7)) != 0;
            if can_setuid || (nr == p.uid || nr == p.euid) && (ne == p.uid || ne == p.euid) && (ns == p.uid || ns == p.euid) {
                p.uid = nr; p.euid = ne; info_page_update_creds(p); ret = 0;
            } else { ret = -1; }
        }
        118 => { // getresuid(ruid, euid, suid)
            if a[0] != 0 { gwrite(p, a[0], &p.uid.to_le_bytes()); }
            if a[1] != 0 { gwrite(p, a[1], &p.euid.to_le_bytes()); }
            if a[2] != 0 { gwrite(p, a[2], &p.euid.to_le_bytes()); }
            ret = 0;
        }
        119 => { // setresgid(r, e, s)
            let r = a[0] as u32; let e = a[1] as u32; let sv = a[2] as u32;
            let nr = if r == u32::MAX { p.gid } else { r };
            let ne = if e == u32::MAX { p.egid } else { e };
            let ns = if sv == u32::MAX { p.egid } else { sv };
            let can_setgid = p.euid == 0 || (p.cap_permitted & (1 << 6)) != 0;
            if can_setgid || (nr == p.gid || nr == p.egid) && (ne == p.gid || ne == p.egid) && (ns == p.gid || ns == p.egid) {
                p.gid = nr; p.egid = ne; info_page_update_creds(p); ret = 0;
            } else { ret = -1; }
        }
        120 => { // getresgid
            if a[0] != 0 { gwrite(p, a[0], &p.gid.to_le_bytes()); }
            if a[1] != 0 { gwrite(p, a[1], &p.egid.to_le_bytes()); }
            if a[2] != 0 { gwrite(p, a[2], &p.egid.to_le_bytes()); }
            ret = 0;
        }
        110 => { ret = p.parent_pid as i64; } // getppid
        186 => { ret = pid_ns_visible(p.pid_ns, p.pid) as i64; } // gettid (ns-visible)
        218 => { p.clear_child_tid = a[0]; ret = p.pid as i64; } // set_tid_address
        273 => { ret = 0; } // set_robust_list
        63 => { // uname
            let ptr = a[0];
            if ptr != 0 {
                let mut b = [0u8; 390];
                let put = |b: &mut [u8; 390], off: usize, s: &[u8]| {
                    let n = s.len().min(64); b[off..off+n].copy_from_slice(&s[..n]);
                };
                put(&mut b, 0, b"Linux"); put(&mut b, 65, &p.uts.0); put(&mut b, 130, b"6.1.0");
                put(&mut b, 195, b"#1 SMP"); put(&mut b, 260, b"x86_64"); put(&mut b, 325, &p.uts.1);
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
            let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            match v.resolve(&path, true) {
                Ok((rp, KIND_DIR, _, _)) => { p.cwd = rp; ret = 0; }
                Ok(_) => ret = -20,
                Err(e) => ret = e,
            }
        }
        81 => { // fchdir
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(fd).cloned() {
                let v = vfs();
                if f.file < v.nodes.len() && v.kind_of(f.file) == KIND_DIR {
                    p.cwd = v.nodes[f.file].path.clone(); ret = 0;
                } else { ret = -20; }
            } else { ret = -9; }
        }
        83 | 258 => { // mkdir / mkdirat
            let (dirfd, ptr) = if nr == 258 { (a[0] as i32 as i64, a[1]) } else { (-100i64, a[0]) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            if is_cgroup_path(&path) {
                ret = if cgroup_mkdir(&path) { 0 } else { -17 };
                return ret;
            }
            let v = vfs();
            match v.lstat(&path) {
                Ok(_) => ret = -17,
                Err(_) => {
                    if v.is_lower_dir(&path_parent(&path)) || matches!(v.resolve(&path_parent(&path), true), Ok((_, KIND_DIR, _, _))) {
                        let mode = 0o040000 | ((a[1] as u32) & 0o7777);
                        v.create_upper(&path, KIND_DIR, Vec::new(), mode);
                        inotify_path(&path, 0x100, true);
                        ret = 0;
                    } else { ret = -2; }
                }
            }
        }
        84 => { // rmdir
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            if is_cgroup_path(&path) {
                ret = if cgroup_rmdir(&path) { 0 } else { -2 };
                return ret;
            }
            let v = vfs();
            match v.resolve(&path, false) {
                Ok((rp, KIND_DIR, _, _)) => {
                    if rp == b"/" { ret = -16; }
                    else if v.readdir(&rp).map(|e| !e.is_empty()).unwrap_or(true) { ret = -39; }
                    else { v.remove_tree(&rp); inotify_path(&rp, 0x200, true); ret = 0; }
                }
                Ok(_) => ret = -20,
                Err(e) => ret = e,
            }
        }
        87 | 263 => { // unlink / unlinkat
            let (dirfd, ptr, flags) = if nr == 263 { (a[0] as i32 as i64, a[1], a[2] as i32) } else { (-100i64, a[0], 0) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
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
                        return ret;
                    }
                    if flags & 0x200 != 0 { // AT_REMOVEDIR
                        if kind != KIND_DIR { ret = -20; }
                        else { v.remove_tree(&rp); inotify_path(&rp, 0x200, true); ret = 0; }
                    } else if kind == KIND_DIR { ret = -21; }
                    else { v.remove_tree(&rp); inotify_path(&rp, 0x200, false); ret = 0; }
                }
                Err(e) => ret = e,
            }
        }
        82 => { // rename
            let a_raw = gread_cstr(p, a[0], 256);
            let b_raw = gread_cstr(p, a[1], 256);
            let ap = match resolve_at(p, -100, &a_raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let bp = match resolve_at(p, -100, &b_raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            match v.resolve(&ap, false) {
                Ok((arp, kind, sz, mode)) => {
                    let i = if let Some(&i) = v.idx.get(&arp) { i } else { match v.node_for_lower(&arp, kind, sz) { Ok(i) => i, Err(e) => { ret = e; return ret; } } };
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
                    inotify_path(&arp, 0x40, kind == KIND_DIR);  // IN_MOVED_FROM
                    inotify_path(&bp, 0x80, kind == KIND_DIR);   // IN_MOVED_TO
                    ret = 0;
                }
                Err(e) => ret = e,
            }
        }
        88 => { // symlink(target, linkpath)
            let target = gread_cstr(p, a[0], 512);
            let raw = gread_cstr(p, a[1], 256);
            let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            if v.lstat(&path).is_ok() { ret = -17; }
            else { v.create_upper(&path, KIND_SYMLINK, target, 0o120777); inotify_path(&path, 0x100, false); ret = 0; }
        }
        74 | 75 | 162 | 306 => { // fsync / fdatasync / sync / syncfs: in-memory VFS, accept
            ret = 0;
        }
        76 => { // truncate(path, len)
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            match v.resolve(&path, true) {
                Ok((rp, KIND_FILE, sz, _)) => {
                    let i = match v.node_for_lower(&rp, KIND_FILE, sz) { Ok(i) => i, Err(e) => { ret = e; return ret; } };
                    let i = match v.upper_materialised(i) { Ok(i) => i, Err(e) => { ret = e; return ret; } };
                    let n = a[1] as usize;
                    v.nodes[i].data.resize(n, 0);
                    inotify_path(&rp, 0x2, false); // IN_MODIFY
                    ret = 0;
                }
                Ok(_) => ret = -22,
                Err(e) => ret = e,
            }
        }
        77 => { // ftruncate(fd, len)
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(fd).cloned() {
                let n = a[1] as usize;
                if f.is_dev == 14 {
                    let (seals, oldsz) = shm_files().get(f.file).and_then(|x| x.as_ref()).map(|sf| (sf.seals, sf.size)).unwrap_or((0, 0));
                    if n > (256 << 20) { ret = -27; }
                    else if n < oldsz && seals & 0x2 != 0 { ret = -1; } // F_SEAL_SHRINK
                    else if n > oldsz && seals & 0x4 != 0 { ret = -1; } // F_SEAL_GROW
                    else {
                        if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) { sf.size = n; }
                        if let Some(node) = node_for_shm(f.file) {
                            if let Ok(i) = vfs().upper_materialised(node) { vfs().nodes[i].data.resize(n, 0); }
                        }
                        ret = 0;
                    }
                } else if let Some(id) = node_shm_lookup(f.file) {
                    if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.size = n; }
                    if let Ok(i) = vfs().upper_materialised(f.file) { vfs().nodes[i].data.resize(n, 0); }
                    ret = 0;
                } else {
                    let v = vfs();
                    let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(e) => { ret = e; return ret; } };
                    if n > (8 << 20) { ret = -27; }
                    else { v.nodes[i].data.resize(n, 0); ret = 0; }
                }
            } else { ret = -9; }
        }
        217 => { // getdents64(fd, dirp, count)
            let fd = a[0] as i32; let dirp = a[1]; let count = (a[2] as usize).min(1 << 20);
            if let Some(f) = p.fds.get(fd).cloned() {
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
                    if let Some(ff) = p.fds.get_mut(fd) { ff.pos = off; }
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
        228 => { // clock_gettime(clockid, timespec*)
            // CLOCK_REALTIME (0) is the epoch-based wall clock; MONOTONIC (1),
            // MONOTONIC_RAW (4), BOOTTIME (7) etc. count from boot. timerfd and
            // futex absolute timeouts compare against mono_ns(), so the
            // monotonic clocks must NOT include the wall-clock epoch offset.
            let ts = a[1];
            let clockid = a[0] as i32;
            if unsafe { SOCKDBG } {
                console(b"[lsrv] cg pid="); putn(p.pid); console(b" clk="); putn(clockid as u32 as u64); console(b" t="); putn(mono_ms()); console(b"\n");
            }
            if ts != 0 {
                let ns = mono_ns();
                let epoch = if clockid == 0 { 1704067200u64 } else { 0 };
                let sec = epoch + ns / 1_000_000_000;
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
        14 => { // rt_sigprocmask(how, set, oldset, sigsetsize)
            let how = a[0] as i32;
            if a[2] != 0 { gwrite(p, a[2], &p.sig_mask.to_le_bytes()); }
            if a[1] != 0 {
                let mut b = [0u8; 8];
                gread(p, a[1], &mut b);
                let set = u64::from_le_bytes(b);
                match how {
                    0 => p.sig_mask |= set,            // SIG_BLOCK
                    1 => p.sig_mask &= !set,           // SIG_UNBLOCK
                    2 => p.sig_mask = set,             // SIG_SETMASK
                    _ => { ret = -22; return ret; }
                }
            }
            ret = 0;
        }
        13 => { // rt_sigaction(sig, act, oldact, sigsetsize)
            let sig = a[0] as u32; let act = a[1]; let old = a[2];
            if sig == 0 || sig >= 65 { ret = -22; return ret; } // Linux: invalid signal -> EINVAL
            if old != 0 {
                let mut b = [0u8; 32];
                let h = *p.sig.handlers.get(&sig).unwrap_or(&0);
                b[0..8].copy_from_slice(&h.to_le_bytes());
                b[16..24].copy_from_slice(&p.sig.restorer.to_le_bytes());
                gwrite(p, old, &b);
            }
            if act != 0 {
                let mut b = [0u8; 32];
                gread(p, act, &mut b);
                let h = rd64(&b, 0);
                p.sig.handlers.insert(sig, h);
                let rest = rd64(&b, 16);
                if rest != 0 { p.sig.restorer = rest; }
            }
            ret = 0;
        }
        200 | 234 => { // tkill / tgkill(tgid, tid, sig) -> queue
            let sig = if nr == 234 { a[2] as u32 } else { a[1] as u32 };
            if sig != 0 { p.sig.pending.push(sig); }
            ret = 0;
        }
        130 => { // rt_sigsuspend(set*, sigsetsize): temporarily replace the
                 // signal mask with `set` and sleep until a signal is caught.
            // The main loop calls deliver_pending_signal after do_syscall,
            // which invokes the handler when a pending signal is unblocked.
            if a[0] != 0 { let mut b = [0u8; 8]; gread(p, a[0], &mut b); p.sig_mask = u64::from_le_bytes(b); }
            // If a signal is already pending and unblocked, return EINTR right
            // away (deliver_pending_signal runs after this).
            let mask = p.sig_mask;
            let has = p.sig.pending.iter().any(|&sg| sg == 9 || (mask >> ((sg.wrapping_sub(1)) & 63)) & 1 == 0);
            if !has { e::sleep(2); }
            ret = -4;
        }
        34 => { ret = 0; } // pause
        62 => { // kill(pid, sig): self or own pid; threads of same process get it
            let sig = a[1] as u32;
            let target = a[0] as i64;
            if target == p.pid as i64 { if sig != 0 { p.sig.pending.push(sig); } ret = 0; } else { ret = -3; }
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
        29 => { // shmget(key, size, shmflg)
            let size = a[1] as usize;
            ret = sysv_shm_get(a[0] as i64, size, a[2]);
        }
        30 => { // shmat(shmid, shmaddr, shmflg)
            let id = (a[0] as i64) - 1;
            let want_addr = a[1];
            let shmflg = a[2];
            if id < 0 || shm_files().get(id as usize).and_then(|x| x.as_ref()).is_none() { ret = -22; return ret; }
            let size = match shm_files().get(id as usize).and_then(|x| x.as_ref()) { Some(f) => f.size, None => { ret = -22; return ret; } };
            let npages = (size + 0xfff) / 0x1000;
            if npages == 0 { ret = -22; return ret; }
            let len = (npages as u64) * 0x1000;
            let overlaps = |p: &Proc, s: u64, e: u64| -> bool {
                if e <= s { return false; }
                if p.vmas.iter().any(|v| v.start < e && v.end > s) { return true; }
                p.pages.range(s..e).next().is_some() ||
                    p.huge.iter().any(|(&hb, _)| hb < e && hb + 0x20_0000 > s)
            };
            let base = if want_addr != 0 {
                let mut b = want_addr & !0xfff;
                if shmflg & 0x2000 != 0 { /* SHM_RND: round down to SHMLBA (page) */ }
                b
            } else {
                let mut b = *p.mmap_next;
                while overlaps(p, b, b + len) { b = (b + len + 0x1000) & !0xfff; }
                b
            };
            if base >= 0x0000_8000_0000_0000 { ret = -22; return ret; }
            let rights = P_READ | P_WRITE | P_USER;
            let mut k = 0usize;
            while k < npages as usize {
                let slot = match shm_page_slot(id as usize, k as u64) { Some(s) => s, None => break };
                if !e::vspace_map_rights(p.vspace, slot, base + (k as u64) * 0x1000, rights) { break; }
                p.pages.insert(base + (k as u64) * 0x1000, Page { slot, objid: 0, cow: false, fb: false, shm: true, fcache: false, patched: false });
                if let Some(sf) = shm_files().get_mut(id as usize).and_then(|x| x.as_mut()) { sf.refs += 1; }
                k += 1;
            }
            let end = base + (k as u64) * 0x1000;
            if end > *p.mmap_next && want_addr == 0 { *p.mmap_next = end + 0x1000; }
            if k < npages as usize { ret = -12; } else {
                push_vma(p, Vma { start: base, end, rights, backing: Backing::External { tag: shm_tag(id as usize) }, flags: 0, committed: true });
                ret = base as i64;
            }
        }
        67 => { // shmdt(shmaddr)
            let addr = a[0] & !0xfff;
            let vma = p.vmas.iter().find(|v| v.start == addr).cloned();
            match vma {
                Some(v) if shm_tag_of(&v.backing).is_some() => {
                    remove_vmas(p, v.start, v.end);
                    let victims: Vec<u64> = p.pages.keys().copied().filter(|&va| va >= v.start && va < v.end).collect();
                    for va in victims {
                        let _ = e::vspace_unmap_va(p.vspace, va);
                        if let Some(pg) = p.pages.remove(&va) { release_page(&pg); }
                    }
                    ret = 0;
                }
                _ => { ret = -22; }
            }
        }
        31 => { // shmctl(shmid, cmd, buf)
            let id = (a[0] as i64) - 1;
            let cmd = a[1];
            let buf = a[2];
            if id < 0 || shm_files().get(id as usize).and_then(|x| x.as_ref()).is_none() { ret = -22; }
            else if cmd == 0 { // IPC_RMID
                // Remove the key; drop the object when nothing references it.
                sysv_shm_keys().retain(|&(_, i)| i != id as usize);
                let refs = shm_files().get(id as usize).and_then(|x| x.as_ref()).map(|f| f.refs).unwrap_or(0);
                if refs == 0 {
                    if let Some(f) = shm_files().get_mut(id as usize).and_then(|x| x.take()) {
                        for (_pg, slot) in f.pages.into_iter() { free_frame(slot, 0); }
                    }
                }
                ret = 0;
            } else if cmd == 2 { // IPC_STAT
                if buf != 0 {
                    let size = shm_files().get(id as usize).and_then(|x| x.as_ref()).map(|f| f.size).unwrap_or(0);
                    let refs = shm_files().get(id as usize).and_then(|x| x.as_ref()).map(|f| f.refs).unwrap_or(0);
                    let mut b = [0u8; 112]; // sizeof(struct shmid_ds) on x86_64
                    // struct shmid64_ds (x86_64): shm_segsz at 48, shm_nattch at 88.
                    b[48..56].copy_from_slice(&(size as u64).to_le_bytes());
                    b[88..96].copy_from_slice(&(refs as u64).to_le_bytes());
                    gwrite(p, buf, &b);
                }
                ret = 0;
            } else { ret = 0; } // IPC_SET and others: accept
        }
        319 => { // memfd_create(name, flags): anonymous shm object fd
            let id = match shm_create(0, None) { Some(i) => i, None => { ret = -12; return ret; } };
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            let flags = if a[1] & 1 != 0 { 0x80000u32 } else { 0 }; // MFD_CLOEXEC
            let allow_sealing = a[1] & 2 != 0; // MFD_ALLOW_SEALING
            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.refs += 1; sf.allow_sealing = allow_sealing; }
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 14, flags: flags | 2 });
            ret = fd as i64;
        }
        294 => { // inotify_init1(flags)
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            let mut fl = 0u32;
            if a[0] & 0x800 != 0 { fl |= 0x800; }
            if a[0] & 0x80000 != 0 { fl |= 0x80000; }
            let id = inotify_new();
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 17, flags: fl });
            ret = fd as i64;
        }
        254 => { // inotify_add_watch(fd, path, mask) -> wd
            let fd = a[0] as i32;
            let id = match p.fds.get(fd).filter(|f| f.is_dev == 17).map(|f| f.file) { Some(i) => i, None => { ret = -9; return ret; } };
            let raw = gread_cstr(p, a[1], 512);
            let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let mask = a[2] as u32;
            let t = inotifys();
            if id >= t.len() || t[id].is_none() { ret = -9; }
            else {
                let inst = t[id].as_mut().unwrap();
                // Same path already watched: update the mask and return its wd.
                if let Some(w) = inst.watches.iter_mut().find(|w| w.path == path) {
                    w.mask = mask; ret = w.wd as i64;
                } else {
                    let wd = inst.next_wd; inst.next_wd += 1;
                    inst.watches.push(InotifyWatch { wd, path, mask });
                    ret = wd as i64;
                }
            }
        }
        255 => { // inotify_rm_watch(fd, wd)
            let fd = a[0] as i32;
            let id = match p.fds.get(fd).filter(|f| f.is_dev == 17).map(|f| f.file) { Some(i) => i, None => { ret = -9; return ret; } };
            let wd = a[1] as i32;
            let t = inotifys();
            if id >= t.len() || t[id].is_none() { ret = -9; }
            else {
                let inst = t[id].as_mut().unwrap();
                let before = inst.watches.len();
                inst.watches.retain(|w| w.wd != wd);
                ret = if inst.watches.len() != before { 0 } else { -22 };
            }
        }
        290 => { // eventfd2(initval, flags)
            let id = eventfds().len();
            eventfds().push(Some(EventFd { count: a[0], semaphore: a[1] & 1 != 0 }));
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            let mut fl = 0u32;
            if a[1] & 0x800 != 0 { fl |= 0x800; }     // EFD_NONBLOCK
            if a[1] & 0x80000 != 0 { fl |= 0x80000; } // EFD_CLOEXEC
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 11, flags: fl | 2 });
            ret = fd as i64;
        }
        283 => { // timerfd_create(clockid, flags)
            let clkid = a[0] as i32;
            let id = timerfds().insert(TimerFd { next_ns: 0, interval_ns: 0, armed: false, clockid: clkid }, 0) as usize;
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            let mut fl = 0u32;
            if a[1] & 0x800 != 0 { fl |= 0x800; }
            if a[1] & 0x80000 != 0 { fl |= 0x80000; }
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 12, flags: fl | 2 });
            ret = fd as i64;
        }
        285 => { // fallocate(fd, mode, offset, len)
            let fd = a[0] as i32;
            let mode = a[1] as u32;
            let off = a[2];
            let len = a[3];
            if let Some(f) = p.fds.get(fd).cloned() {
                if f.is_dev == 14 {
                    // shm/memfd: grow the object to off+len (mode 0 = allocate,
                    // FALLOC_FL_KEEP_SIZE 1 = keep size).  New pages are zeroed
                    // (shm_page_slot allocates zeroed Frames).
                    if mode & !1 != 0 { ret = -95; } // EOPNOTSUPP
                    else {
                        let end = off.saturating_add(len) as usize;
                        if end > (256 << 20) { ret = -27; } // EFBIG
                        else {
                            if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) {
                                if mode & 1 == 0 && end > sf.size { sf.size = end; }
                            }
                            ret = 0;
                        }
                    }
                } else {
                    ret = -95; // EOPNOTSUPP for non-shm fds
                }
            } else { ret = -9; }
        }
        286 => { // timerfd_settime(fd, flags, new_value, old_value)
            let fd = a[0] as i32;
            let tfid = p.fds.get(fd).filter(|f| f.is_dev == 12).map(|f| f.file);
            if tfid.is_none() || timerfds().get(tfid.unwrap() as u64).is_none() { ret = -9; }
            else {
                let tfid = tfid.unwrap();
                let mut b = [0u8; 32];
                if a[2] != 0 { gread(p, a[2], &mut b); }
                let isec = i64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                let insec = i64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]);
                let vsec = i64::from_le_bytes([b[16],b[17],b[18],b[19],b[20],b[21],b[22],b[23]]);
                let vnsec = i64::from_le_bytes([b[24],b[25],b[26],b[27],b[28],b[29],b[30],b[31]]);
                let clkid = timerfds().get(tfid as u64).map(|t| t.clockid).unwrap_or(1);
                // CLOCK_REALTIME(0) absolute values are epoch-based; the guest
                // clock_gettime(CLOCK_REALTIME) is EPOCH + mono_ns, so subtract
                // EPOCH to compare/arm against mono_ns.
                let now = if clkid == 0 { mono_ns() } else { mono_ns() };
                let (next, armed) = if vsec == 0 && vnsec == 0 {
                    (0u64, false)
                } else {
                    let rel = (vsec.max(0) as u64) * 1_000_000_000 + (vnsec.max(0) as u64);
                    let abs = if a[1] & 1 != 0 {
                        if clkid == 0 { rel.saturating_sub(1704067200u64 * 1_000_000_000) } else { rel }
                    } else { now.saturating_add(rel) };
                    (abs, true)
                };
                let interval = (isec.max(0) as u64) * 1_000_000_000 + (insec.max(0) as u64);
                if let Some(tf) = timerfds().get_mut(tfid as u64) { tf.next_ns = next; tf.interval_ns = interval; tf.armed = armed; }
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
                if let Some(f) = p.fds.get_mut(oldfd) { if f.is_dev == 13 { f.file = signalfds().len(); } }
                let id = signalfds().len();
                signalfds().push(Some(SignalFd { mask }));
                if let Some(f) = p.fds.get_mut(oldfd) { f.file = id; }
                ret = oldfd as i64;
            } else {
                let id = signalfds().len();
                signalfds().push(Some(SignalFd { mask }));
                let mut fd = 3i32;
                while p.fds.get(fd).is_some() { fd += 1; }
                let mut fl = 0u32;
                if a[3] & 0x800 != 0 { fl |= 0x800; }
                if a[3] & 0x80000 != 0 { fl |= 0x80000; }
                fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 13, flags: fl | 2 });
                ret = fd as i64;
            }
        }
        73 => { // flock(fd, op)
            let fd = a[0] as i32; let op = a[1] as u32;
            let op_typ = op & 3; // LOCK_SH=1 LOCK_EX=2 LOCK_UN=8 (mask 3 gives 1/2/0 for UN)
            if op_typ != 1 && op_typ != 2 {
                if (op & 8) != 0 { // LOCK_UN
                    if p.fds.get(fd).is_some() {
                        if let Some(ident) = proc_open_key(p, fd) {
                            lock_table().retain(|(_, e)| !(e.flock && e.owner_ident == ident));
                        }
                        mark_io_dirty();
                        ret = 0;
                    } else { ret = -9; }
                } else { ret = -22; }
            } else if let Some(f) = p.fds.get(fd).cloned() {
                let key = fd_lock_key(&f);
                let ident = ensure_open_key(p, fd);
                let kind = if op_typ == 1 { LockKind::Read } else { LockKind::Write };
                let conflict = lock_conflicts(p.pid, ident, key, kind, 0, u64::MAX, true);
                if conflict.is_some() {
                    if op & 4 != 0 { ret = -11; } // LOCK_NB -> EAGAIN
                    else { ret = i64::MIN; } // park (outer loop saves the caller)
                } else {
                    // Replace this fd's own flock entry.
                    lock_table().retain(|(_, e)| !(e.flock && e.owner_ident == ident));
                    lock_table().push((key, LockEntry { owner_pid: p.pid, owner_ident: ident, kind, start: 0, len: 0, ofd: true, flock: true }));
                    ret = 0;
                }
            } else { ret = -9; }
        }
        221 => { ret = 0; } // fadvise64: no-op
        143 => { // sched_getparam(pid, param)
            if a[1] != 0 { gwrite(p, a[1], &0i32.to_le_bytes()); }
            ret = 0;
        }
        144 => { ret = 0; } // sched_setscheduler
        145 => { ret = 0; } // sched_getscheduler: SCHED_OTHER
        146 => { ret = 0; } // sched_get_priority_max
        147 => { ret = 0; } // sched_get_priority_min
        23 | 270 => { // select / pselect6
            // select(nfds, rfds, wfds, efds, timeval*)
            // pselect6(nfds, rfds, wfds, efds, timespec*, sigmask*)
            let nfds = (a[0] as usize).min(1024);
            let rp = a[1]; let wp = a[2]; let ep = a[3];
            let timeout_ms: i64 = if a[4] == 0 {
                -1
            } else if nr == 23 {
                let mut tb = [0u8; 16];
                if gread(p, a[4], &mut tb) == 16 {
                    let sec = i64::from_le_bytes([tb[0],tb[1],tb[2],tb[3],tb[4],tb[5],tb[6],tb[7]]);
                    let usec = i64::from_le_bytes([tb[8],tb[9],tb[10],tb[11],tb[12],tb[13],tb[14],tb[15]]);
                    sec.saturating_mul(1000).saturating_add(usec / 1000)
                } else { -1 }
            } else {
                let mut tb = [0u8; 16];
                if gread(p, a[4], &mut tb) == 16 {
                    let sec = i64::from_le_bytes([tb[0],tb[1],tb[2],tb[3],tb[4],tb[5],tb[6],tb[7]]);
                    let nsec = i64::from_le_bytes([tb[8],tb[9],tb[10],tb[11],tb[12],tb[13],tb[14],tb[15]]);
                    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
                } else { -1 }
            };
            let mut out_r = [0u8; 128]; let mut out_w = [0u8; 128]; let mut out_e = [0u8; 128];
            if rp != 0 { gread(p, rp, &mut out_r); }
            if wp != 0 { gread(p, wp, &mut out_w); }
            if ep != 0 { gread(p, ep, &mut out_e); }
            let ready = select_scan(p, nfds, rp, wp, ep, &mut out_r, &mut out_w, &mut out_e);
            if ready > 0 {
                if rp != 0 { gwrite(p, rp, &out_r); }
                if wp != 0 { gwrite(p, wp, &out_w); }
                if ep != 0 { gwrite(p, ep, &out_e); }
                ret = ready;
            } else if timeout_ms == 0 {
                if rp != 0 { gwrite(p, rp, &out_r); }
                if wp != 0 { gwrite(p, wp, &out_w); }
                if ep != 0 { gwrite(p, ep, &out_e); }
                ret = 0;
            } else if !p.sig.pending.is_empty() {
                ret = -4;
            } else {
                ret = i64::MIN; // park until an fd is ready or timeout expires
            }
        }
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
                if fd == 0 && !p.fds.get(0).is_some() {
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
            let is_fb_fd = p.fds.get(a[0] as i32).map(|f| f.is_dev == 6).unwrap_or(false);
            let dev_fd = p.fds.get(a[0] as i32).map(|f| f.is_dev).unwrap_or(0);
            // FIONBIO (0x5421): Python's setblocking(False) uses this ioctl (not
            // fcntl F_SETFL); without it asyncio's signal.set_wakeup_fd() sees the
            // socketpair fd as blocking and raises ValueError. FIOASYNC (0x5452)
            // is a no-op flag toggle we acknowledge.
            if req == 0x5421 || req == 0x5452 {
                let mut on = false;
                if a[2] != 0 {
                    let mut b = [0u8; 4];
                    gread(p, a[2], &mut b);
                    on = u32::from_le_bytes(b) != 0;
                }
                if req == 0x5421 {
                    if let Some(f) = p.fds.get_mut(a[0] as i32) {
                        if on { f.flags |= 0x800; } else { f.flags &= !0x800; }
                    }
                }
                ret = 0;
            } else if req == 0x541B { // FIONREAD: bytes available without blocking
                let f = p.fds.get(a[0] as i32).cloned();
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
            } else if dev_fd == DRM_DEV_CARD || dev_fd == DRM_DEV_RENDER {
                ret = drm_ioctl(p, dev_fd == DRM_DEV_RENDER, req, a[2]);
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
                    0x4601 => { ret = 0; } // FBIOPUT_VSCREENINFO
                    0x4606 | 0x4611 => { let _ = e::fb_present(); ret = 0; } // FBIOPAN_DISPLAY / FBIOBLANK
                    0x40044620 => { ret = 0; } // FBIO_WAITFORVSYNC
                    _ => { ret = -25; }
                }
            } else if dev_fd == 20 || dev_fd == 21 { // PTY master/slave ioctls
                let id = p.fds.get(a[0] as i32).map(|f| f.file).unwrap_or(0);
                if id >= ptys().len() || ptys()[id].is_none() { ret = -9; }
                else {
                    match req {
                        0x8004_5430 => { // TIOCGPTN: write the pty number (u32) to arg
                            if a[2] != 0 { gwrite(p, a[2], &(id as u32).to_le_bytes()); }
                            ret = 0;
                        }
                        0x4004_5431 => { // TIOCSPTLCK: arg points to an int (0 = unlock slave)
                            let mut b = [0u8; 4];
                            if a[2] != 0 && gread(p, a[2], &mut b) == 4 {
                                let lock = u32::from_le_bytes(b) != 0;
                                if let Some(pt) = ptys()[id].as_mut() { pt.locked = lock; }
                                ret = 0;
                            } else { ret = -14; }
                        }
                        0x5413 => { // TIOCGWINSZ
                            if a[2] != 0 { let ws = ptys()[id].as_ref().map(|pt| pt.winsize).unwrap_or([0u8; 8]); gwrite(p, a[2], &ws); }
                            ret = 0;
                        }
                        0x5414 => { // TIOCSWINSZ
                            let mut ws = [0u8; 8];
                            if a[2] != 0 && gread(p, a[2], &mut ws) == 8 {
                                if let Some(pt) = ptys()[id].as_mut() { pt.winsize = ws; }
                                ret = 0;
                            } else { ret = -14; }
                        }
                        0x5401 => { // TCGETS: struct termios (kernel NCCS=19 -> 36 bytes)
                            if a[2] != 0 {
                                let t = ptys()[id].as_ref().map(|pt| pt.termios).unwrap_or([0u8; 44]);
                                gwrite(p, a[2], &t[..36]);
                            }
                            ret = 0;
                        }
                        0x802c_542a => { // TCGETS2: struct termios2 (44 bytes)
                            if a[2] != 0 {
                                let t = ptys()[id].as_ref().map(|pt| pt.termios).unwrap_or([0u8; 44]);
                                gwrite(p, a[2], &t);
                            }
                            ret = 0;
                        }
                        0x5402 | 0x5403 | 0x5404 => { // TCSETS / TCSETSW / TCSETSF (36 bytes)
                            let mut t = [0u8; 36];
                            if a[2] != 0 && gread(p, a[2], &mut t) == 36 {
                                if let Some(pt) = ptys()[id].as_mut() { pt.termios[..36].copy_from_slice(&t); }
                            }
                            ret = 0;
                        }
                        0x402c_542b => { // TCSETS2 (44 bytes)
                            let mut t2 = [0u8; 44];
                            if a[2] != 0 && gread(p, a[2], &mut t2) == 44 {
                                if let Some(pt) = ptys()[id].as_mut() { pt.termios = t2; }
                            }
                            ret = 0;
                        }
                        0x541b => { // FIONREAD: bytes available on this end
                            let is_master = dev_fd == 20;
                            let n = ptys()[id].as_ref().map(|pt| if is_master { pt.out_q.len() } else { pt.in_q.len() }).unwrap_or(0);
                            if a[2] != 0 { gwrite(p, a[2], &(n as u32).to_le_bytes()); }
                            ret = 0;
                        }
                        0x540e | 0x5422 => { // TIOCSCTTY / TIOCNOTTY: accept (no job control)
                            ret = 0;
                        }
                        0x5430 => { // TIOCGPGRP (no job control)
                            ret = 0;
                        }
                        _ => { ret = -0x19; } // ENOTTY for other tty ioctls
                    }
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
                // POSIX: F_GETFD/F_SETFD/F_GETFL/F_SETFL on a descriptor that
                // is not open must fail with EBADF; returning 0 makes callers
                // that scan fd numbers (musl's stdio / close-on-exec loops)
                // spin forever. fds 0..2 are the implicit console descriptors.
                1 => { // F_GETFD
                    ret = match p.fds.get(fd) {
                        Some(f) => if f.flags & 0x80000 != 0 { 1 } else { 0 },
                        None if fd >= 0 && fd <= 2 => 0,
                        None => -9,
                    };
                }
                2 => { // F_SETFD
                    if let Some(f) = p.fds.get_mut(fd) {
                        if a[2] as u32 & 1 != 0 { f.flags |= 0x80000; } else { f.flags &= !0x80000; }
                        ret = 0;
                    } else if fd >= 0 && fd <= 2 { ret = 0; } else { ret = -9; }
                }
                3 => { // F_GETFL: O_ACCMODE (0/1/2) + status flags as opened
                    ret = match p.fds.get(fd) {
                        Some(f) => f.flags as i64,
                        None if fd >= 0 && fd <= 2 => 2,
                        None => -9,
                    };
                }
                4 => { // F_SETFL: replace status flags, keep O_ACCMODE
                    if let Some(f) = p.fds.get_mut(fd) {
                        f.flags = (f.flags & 0x3) | ((a[2] as u32) & (0x800 | 0x400 | 0x1000 | 0x4000 | 0x40000));
                        ret = 0;
                    } else if fd >= 0 && fd <= 2 { ret = 0; } else { ret = -9; }
                }
                0 | 1030 => { // F_DUPFD / F_DUPFD_CLOEXEC
                    if let Some(f) = p.fds.get(fd).cloned() {
                        let minfd = if a[2] < 3 { 3 } else { a[2] as i32 };
                        let mut nfd = minfd;
                        while p.fds.get(nfd).is_some() { nfd += 1; }
                        let mut nf = f;
                        // F_DUPFD clears FD_CLOEXEC; F_DUPFD_CLOEXEC sets it.
                        nf.flags &= !0x80000;
                        if cmd == 1030 { nf.flags |= 0x80000; }
                        inc_pipe_end(&nf);
                        let ok = ensure_open_key(p, fd);
                        p.open_key.insert(nfd, ok);
                        fd_put(&mut p.fds, nfd, nf);
                        ret = nfd as i64;
                    } else if fd >= 0 && fd <= 2 && (cmd == 0 || cmd == 1030) {
                        // dup a console fd (absent from the table): give a fresh
                        // entry referring to the console.
                        let mut nfd = if a[2] < 3 { 3 } else { a[2] as i32 };
                        while p.fds.get(nfd).is_some() { nfd += 1; }
                        // Console copy: is_dev 23 (file = 0/1/2) so that a later
                        // dup2 back onto fd 1/2 restores console output instead of
                        // turning it into /dev/null (is_dev 1).
                        fd_put(&mut p.fds, nfd, Fd { file: fd as usize, pos: 0, is_dir: false, is_dev: 23, flags: if cmd == 1030 { 0x80000 } else { 0 } });
                        ret = nfd as i64;
                    } else { ret = -9; }
                }
                1033 => { // F_ADD_SEALS (memfd only; requires MFD_ALLOW_SEALING)
                    let seals = a[2] as u32;
                    if let Some(f) = p.fds.get(fd).cloned() {
                        if f.is_dev == 14 {
                            if let Some(sf) = shm_files().get_mut(f.file).and_then(|x| x.as_mut()) {
                                if !sf.allow_sealing { ret = -1; } // EPERM: sealing not allowed
                                else if seals & !(0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20) != 0 { ret = -22; } // EINVAL
                                else if sf.seals & 0x1 != 0 { ret = -1; } // F_SEAL_SEAL: further seals forbidden
                                else { sf.seals |= seals; ret = 0; }
                            } else { ret = -9; }
                        } else { ret = -22; } // EINVAL: not a memfd
                    } else { ret = -9; }
                }
                1034 => { // F_GET_SEALS (memfd only)
                    if let Some(f) = p.fds.get(fd).cloned() {
                        if f.is_dev == 14 {
                            ret = shm_files().get(f.file).and_then(|x| x.as_ref()).map(|sf| sf.seals as i64).unwrap_or(-9);
                        } else { ret = -22; }
                    } else { ret = -9; }
                }
                5 | 6 | 7 | 36 | 37 | 38 => { // F_GETLK / F_SETLK / F_SETLKW (+ OFD variants)
                    // struct flock (x86_64): l_type u16 @0, l_whence u16 @2, l_start i64 @8,
                    // l_len i64 @16, l_pid i32 @24.
                    let ofd = cmd == 36 || cmd == 37 || cmd == 38;
                    let get = cmd == 5 || cmd == 36;
                    let wait = cmd == 7 || cmd == 38;
                    let mut fb = [0u8; 32];
                    if a[2] == 0 || gread(p, a[2], &mut fb) < 32 { ret = -14; }
                    else if let Some(f) = p.fds.get(fd).cloned() {
                        let ltype = u16::from_le_bytes([fb[0], fb[1]]);
                        let whence = u16::from_le_bytes([fb[2], fb[3]]);
                        let lstart = i64::from_le_bytes([fb[8],fb[9],fb[10],fb[11],fb[12],fb[13],fb[14],fb[15]]);
                        let llen = i64::from_le_bytes([fb[16],fb[17],fb[18],fb[19],fb[20],fb[21],fb[22],fb[23]]);
                        let base: i64 = if whence == 1 { f.pos as i64 } else if whence == 2 { 0 } else { 0 };
                        let start = (base + lstart).max(0) as u64;
                        let len = if llen == 0 { 0 } else if llen < 0 { (lstart + llen).max(0) as u64 } else { llen as u64 };
                        let end = if len == 0 { u64::MAX } else { start.saturating_add(len) };
                        let key = fd_lock_key(&f);
                        let ident = if ofd { ensure_open_key(p, fd) } else { p.pid };
                        if ltype == 2 { // F_UNLCK: remove this owner's overlapping range
                            trim_owner_locks(key, ident, false, start, end);
                            mark_io_dirty();
                            ret = 0;
                        } else {
                            let kind = if ltype == 0 { LockKind::Read } else { LockKind::Write }; // F_RDLCK=0 F_WRLCK=1
                            let conflict = lock_conflicts(p.pid, ident, key, kind, start, end, false);
                            if get {
                                if let Some((_, e)) = conflict {
                                    fb[0..2].copy_from_slice(&(if e.kind == LockKind::Read { 0u16 } else { 1u16 }).to_le_bytes());
                                    fb[2..4].copy_from_slice(&0u16.to_le_bytes());
                                    fb[8..16].copy_from_slice(&e.start.to_le_bytes());
                                    fb[16..24].copy_from_slice(&(if e.len == 0 { 0i64 } else { e.len as i64 }).to_le_bytes());
                                    fb[24..28].copy_from_slice(&(e.owner_pid as i32).to_le_bytes());
                                    gwrite(p, a[2], &fb);
                                } else {
                                    fb[0..2].copy_from_slice(&2u16.to_le_bytes()); // F_UNLCK
                                    gwrite(p, a[2], &fb);
                                }
                                ret = 0;
                            } else if conflict.is_some() {
                                if wait { ret = i64::MIN; } else { ret = -11; }
                            } else {
                                // Replace only the overlapping range of this owner's locks, then add.
                                trim_owner_locks(key, ident, false, start, end);
                                lock_table().push((key, LockEntry { owner_pid: p.pid, owner_ident: ident, kind, start, len, ofd, flock: false }));
                                ret = 0;
                            }
                        }
                    } else { ret = -9; }
                }
                _ => { ret = 0; }
            }
        }
        222 => { // timer_create(clockid, sigevent*, timer_t*)
            let mut se = [0u8; 32];
            if a[1] != 0 { gread(p, a[1], &mut se); }
            let signo = i32::from_le_bytes([se[8], se[9], se[10], se[11]]);
            let notify = i32::from_le_bytes([se[12], se[13], se[14], se[15]]);
            let value = rd64(&se, 0);
            if notify != 0 && notify != 4 { ret = -22; }
            else if signo != 0 && (signo < 1 || signo > 64) { ret = -22; }
            else {
                let sig = if signo == 0 { 14 } else { signo };
                let id = ptimer_alloc(p.pid, sig, value);
                if a[2] != 0 { gwrite(p, a[2], &(id as i32).to_le_bytes()); }
                ret = 0;
            }
        }
        223 => { // timer_settime(timerid, flags, new_value*, old_value*)
            let id = a[0] as i32;
            let itimerspec = a[2]; let old = a[3];
            if id < 0 || id as usize >= ptimers().len() || ptimers()[id as usize].is_none() { ret = -22; }
            else {
                let t = ptimers()[id as usize].as_mut().unwrap();
                if old != 0 {
                    let mut b = [0u8; 32];
                    let (rem_ms, iv_ms) = if t.armed && t.next_ms != 0 { (t.next_ms.saturating_sub(mono_ms()), t.interval_ms) } else { (0, 0) };
                    b[0..8].copy_from_slice(&((iv_ms / 1000) as i64).to_le_bytes());
                    b[8..16].copy_from_slice(&(((iv_ms % 1000) * 1_000_000) as i64).to_le_bytes());
                    b[16..24].copy_from_slice(&((rem_ms / 1000) as i64).to_le_bytes());
                    b[24..32].copy_from_slice(&(((rem_ms % 1000) * 1_000_000) as i64).to_le_bytes());
                    gwrite(p, old, &b);
                }
                let mut nb = [0u8; 32];
                if itimerspec != 0 { gread(p, itimerspec, &mut nb); }
                let iv_s = i64::from_le_bytes([nb[0],nb[1],nb[2],nb[3],nb[4],nb[5],nb[6],nb[7]]);
                let iv_ns = i64::from_le_bytes([nb[8],nb[9],nb[10],nb[11],nb[12],nb[13],nb[14],nb[15]]);
                let val_s = i64::from_le_bytes([nb[16],nb[17],nb[18],nb[19],nb[20],nb[21],nb[22],nb[23]]);
                let val_ns = i64::from_le_bytes([nb[24],nb[25],nb[26],nb[27],nb[28],nb[29],nb[30],nb[31]]);
                let iv_ms = (iv_s.max(0) as u64) * 1000 + (iv_ns.max(0) as u64) / 1_000_000;
                let val_ms = (val_s.max(0) as u64) * 1000 + (val_ns.max(0) as u64) / 1_000_000;
                t.interval_ms = iv_ms;
                if val_ms == 0 && val_ns == 0 { t.armed = false; t.next_ms = 0; }
                else {
                    if a[1] & 1 != 0 { t.next_ms = val_ms; }
                    else { t.next_ms = mono_ms().saturating_add(val_ms.max(1)); }
                    t.armed = true;
                }
                ret = 0;
            }
        }
        224 => { // timer_gettime(timerid, curr_value*)
            let id = a[0] as i32;
            if id < 0 || id as usize >= ptimers().len() || ptimers()[id as usize].is_none() { ret = -22; }
            else {
                let t = ptimers()[id as usize].unwrap();
                if a[1] != 0 {
                    let mut b = [0u8; 32];
                    let (rem_ms, iv_ms) = if t.armed && t.next_ms != 0 { (t.next_ms.saturating_sub(mono_ms()), t.interval_ms) } else { (0, 0) };
                    b[0..8].copy_from_slice(&((iv_ms / 1000) as i64).to_le_bytes());
                    b[8..16].copy_from_slice(&(((iv_ms % 1000) * 1_000_000) as i64).to_le_bytes());
                    b[16..24].copy_from_slice(&((rem_ms / 1000) as i64).to_le_bytes());
                    b[24..32].copy_from_slice(&(((rem_ms % 1000) * 1_000_000) as i64).to_le_bytes());
                    gwrite(p, a[1], &b);
                }
                ret = 0;
            }
        }
        225 => { // timer_getoverrun(timerid)
            let id = a[0] as i32;
            ret = if id >= 0 && (id as usize) < ptimers().len() { ptimers()[id as usize].map(|t| t.overrun as i64).unwrap_or(-22) } else { -22 };
        }
        226 => { // timer_delete(timerid)
            let id = a[0] as i32;
            if id >= 0 && (id as usize) < ptimers().len() && ptimers()[id as usize].is_some() {
                ptimers()[id as usize] = None; ret = 0;
            } else { ret = -22; }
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
                p.sig.saved = None;
            }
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
            if stats_enabled() { console(b"[lsrv] execve pid="); putn(p.pid as u64); console(b" path="); console(&path); console(b"\n"); }
            let mut argv: Vec<Vec<u8>> = Vec::new();
            if a[1] != 0 {
                for i in 0..64u64 {
                    let mut pb = [0u8; 8];
                    if gread(p, a[1] + i * 8, &mut pb) < 8 { break; }
                    let pp = rd64(&pb, 0);
                    if pp == 0 { break; }
                    argv.push(gread_cstr(p, pp, 8192));
                }
            }
            let mut envp_g: Vec<Vec<u8>> = Vec::new();
            if a[2] != 0 {
                for i in 0..128u64 {
                    let mut pb = [0u8; 8];
                    if gread(p, a[2] + i * 8, &mut pb) < 8 { break; }
                    let pp = rd64(&pb, 0);
                    if pp == 0 { break; }
                    envp_g.push(gread_cstr(p, pp, 8192));
                }
            }
            // Load the new image into the same process's VSpace: unmap all pages,
            // load ELF, build stack, restart the TCB at the new entry.
            match exec_into_env(p, &path, &argv, &envp_g) {
                Ok((entry, rsp)) => {
                    if stats_enabled() { console(b"[lsrv] exec_ok pid="); putn(p.pid as u64); console(b" entry="); hex(entry); console(b" rsp="); hex(rsp); console(b"\n"); }
                    // POSIX execve: close every fd marked O_CLOEXEC (FD_CLOEXEC
                    // is stored as flag 0x80000 in Fd::flags). Without this a
                    // forked child that execs keeps the parent private
                    // socketpair/pipe ends open, so peers never see EOF/HUP
                    // (e.g. enlightenment e-ipc and dbus connections leaked
                    // into enlightenment_fm, deadlocking its select() loop).
                    let cloexec_fds: Vec<i32> = p.fds.iter()
                        .filter(|(_, f)| f.flags & 0x80000 != 0)
                        .map(|(fd, _)| fd as i32).collect();
                    for fd in cloexec_fds {
                        if let Some(f) = p.fds.close(fd) { close_fd_entry(&f); }
                    }
                    // Update the trap frame: when the syscall returns, jump to entry.
                    w[R_RAX] = 0;
                    w[R_RIP] = entry;
                    w[R_RSP] = rsp;
                    // wipe other registers
                    for i in 0..16 { if i != R_RAX { w[i] = 0; } }
                    // the caller (outer loop) will write back w and resume
                    ret = 0;
                }
                Err(e) => { if stats_enabled() { console(b"[lsrv] exec_err pid="); putn(p.pid as u64); console(b" e="); putn((-e) as u64); console(b"\n"); } ret = e; }
            }
        }
        60 | 231 => { // exit / exit_group
            p.exited = true;
            p.exit_code = a[0] as i32;
            ret = 0;
        }
        247 => { ret = 0; } // waitid: handled in the outer loop (needs mutable procs)
        61 => { // wait4(pid, status*, options, rusage*)
            // handled by outer loop (needs to see child processes)
            ret = -38;
        }
        41 => { // socket(domain, type, protocol)
            let domain = a[0] as i32; let ty = a[1] as i32; let _proto = a[2];
            if domain == 16 { // AF_NETLINK: udev monitor socket (no kernel events)
                let nonblock = ty & 0x800 != 0;
                let cloexec = ty & 0x80000 != 0;
                let fds_nl = netlink_next();
                let fd = 3i32; let mut fd = fd;
                while p.fds.get(fd).is_some() { fd += 1; }
                fd_put(&mut p.fds, fd, Fd { file: fds_nl, pos: 0, is_dir: false, is_dev: 15, flags: 2 | (if nonblock { 0x800u32 } else { 0 }) | (if cloexec { 0x80000 } else { 0 }) });
                ret = fd as i64;
            } else if domain == 2 { // AF_INET: TCP via coreland netstack (if granted)
                let nonblock = ty & 0x800 != 0;
                let cloexec = ty & 0x80000 != 0;
                let base_ty = ty & 0xf;
                if base_ty == 2 { // SOCK_DGRAM: local UDP socket (loopback) + netd when available
                    let id = udp_new();
                    let mut fd = 3i32;
                    while p.fds.get(fd).is_some() { fd += 1; }
                    fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 19, flags: 2 | (if nonblock { 0x800u32 } else { 0 }) | (if cloexec { 0x80000 } else { 0 }) });
                    ret = fd as i64;
                } else if base_ty != 1 { ret = -94; }
                else if !e::has_net() { ret = -97; }
                else {
                    let mut fd = 3i32;
                    while p.fds.get(fd).is_some() { fd += 1; }
                    fd_put(&mut p.fds, fd, Fd { file: 0, pos: 0, is_dir: false, is_dev: 16, flags: 2 | (if nonblock { 0x800u32 } else { 0 }) | (if cloexec { 0x80000 } else { 0 }) });
                    ret = fd as i64;
                }
            } else if domain != 1 { ret = -97; } // AF_UNIX only -> EAFNOSUPPORT
            else {
                let nonblock = ty & 0x800 != 0;
                let cloexec = ty & 0x80000 != 0;
                let base_ty = ty & 0xf;
                if base_ty != 1 && base_ty != 5 { ret = -94; } // SOCK_STREAM / SOCK_SEQPACKET only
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
            if p.fds.get(fd).map(|f| f.is_dev == 19).unwrap_or(false) {
                ret = 0; // UDP connect: accept (peer ignored; sendto supplies addr)
            } else if p.fds.get(fd).map(|f| f.is_dev == 16).unwrap_or(false) {
                if alen < 16 { ret = -22; }
                else {
                    let mut sb = [0u8; 16];
                    gread(p, addr, &mut sb);
                    let fam = u16::from_le_bytes([sb[0], sb[1]]);
                    if fam != 2 { ret = -97; }
                    else {
                        let port = u16::from_be_bytes([sb[2], sb[3]]);
                        let ip = [sb[4], sb[5], sb[6], sb[7]];
                        let h = net_sock_connect(port, ip);
                        if h == 0 { ret = -111; } // ECONNREFUSED
                        else {
                            // Drive the netstack timers until the handshake completes
                            // (or fails) so connect() is blocking like Linux.
                            let mut st = 0u64;
                            for _ in 0..200 {
                                let _ = e::net_call(8 /* OP_IDLE */, &[], 0);
                                st = net_sock_state(h);
                                if st == 1 || st == 0 { break; }
                                e::yield_now();
                            }
                            if st == 0 {
                                let _ = e::net_call(NET_OP_CLOSE, &[h], 0);
                                ret = -111;
                            } else {
                                if let Some(f) = p.fds.get_mut(fd) { f.file = h as usize; }
                                ret = 0;
                            }
                        }
                    }
                }
            } else if p.fds.get(fd).map(|f| f.is_dev == 15).unwrap_or(false) {
                ret = 0; // netlink connect: nothing to connect to (no uevents)
            }
            else if alen < 2 || alen > 110 { ret = -22; }
            else if unix_sock_fd(p, fd).is_none() { ret = -88; } // ENOTSOCK
            else {
                let mut sb = [0u8; 110];
                gread(p, addr, &mut sb[..alen]);
                let fam = u16::from_le_bytes([sb[0], sb[1]]);
                if fam != 1 { ret = -97; }
                else {
                    let path = sockaddr_path(&sb[..alen]);
                    let (sid, _) = unix_sock_fd(p, fd).unwrap();
                    if let Some(lid) = unix_find_listener_ns(&path, p.net_ns) {
                        // Create the server-side endpoint and queue it on the
                        // listener's accept backlog; link both ends.
                        let csid = unix_new(1);
                        if unsafe { SOCKDBG } {
                            console(b"[lsrv] connect pid="); putn(p.pid); console(b" csid="); putn(csid as u64); console(b" lid="); putn(lid as u64); console(b"\n");
                        }
                        let us = unix_socks();
                        let lpath = us.get(lid).and_then(|x| x.as_ref()).map(|l| l.path.clone()).unwrap_or_default();
                        if let Some(Some(cl)) = us.get_mut(sid) { cl.kind = 1; cl.peer = csid; cl.bound_path = lpath.clone(); }
                        if let Some(Some(sv)) = us.get_mut(csid) { sv.kind = 1; sv.peer = sid; sv.listener = lid; sv.bound_path = lpath.clone(); }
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
            let (sid, _) = match unix_sock_fd(p, fd) { Some(x) => x, None => { ret = -88; return ret; } };
            if unsafe { SOCKDBG } {
                let np = unix_socks().get(sid).and_then(|x| x.as_ref()).map(|l| l.pending.len()).unwrap_or(0);
                console(b"[lsrv] acc t="); putn(mono_ms()); console(b" pid="); putn(p.pid); console(b" sid="); putn(sid as u64); console(b" pend="); putn(np as u64); console(b"\n");
            }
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
                    if unsafe { SOCKDBG } { console(b"[lsrv] accret pid="); putn(p.pid); console(b" nfd="); putn(nfd as u32 as u64); console(b" sid="); putn(peer_sid as u64); console(b"\n"); }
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
                None => {
                    // Blocking accept(): park the task (i64::MIN) so a later
                    // connect() wakes it via wake_pipe_waiters' retry path.
                    let nonblock = p.fds.get(fd).map(|f| f.flags & 0x800 != 0).unwrap_or(false);
                    ret = if nonblock { -11 } else { i64::MIN };
                }
            }
        }
        44 => { // sendto(fd, buf, len, flags, addr, addrlen) -> same as write/send
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            if p.fds.get(fd).map(|f| f.is_dev == 19).unwrap_or(false) {
                // UDP sendto: loopback 127.0.0.1 delivers to the bound socket.
                if a[4] == 0 || a[5] < 16 { ret = -22; }
                else {
                    let mut sb = [0u8; 16]; gread(p, a[4], &mut sb);
                    let port = u16::from_be_bytes([sb[2], sb[3]]);
                    let ip = [sb[4], sb[5], sb[6], sb[7]];
                    let mut data = alloc::vec![0u8; len.min(65536)];
                    let got = gread(p, ptr, &mut data);
                    let id = p.fds.get(fd).map(|f| f.file).unwrap_or(0);
                    let src_port = udp_socks().get(id).and_then(|x| x.as_ref()).map(|u| u.port).unwrap_or(0);
                    if ip == [127, 0, 0, 1] || ip == [0, 0, 0, 0] {
                        udp_deliver(port, &data[..got], ip, src_port);
                        ret = got as i64;
                    } else { ret = -101; } // ENETUNREACH: no external route in this build
                }
            } else {
                ret = proc_write(p, fd, ptr, len);
                if ret > 0 { sock_msg_end(p, fd); }
            }
        }
        45 => { // recvfrom(fd, buf, len, flags, addr, addrlen)
            let fd = a[0] as i32; let ptr = a[1]; let len = a[2] as usize;
            if p.fds.get(fd).map(|f| f.is_dev == 19).unwrap_or(false) {
                let id = p.fds.get(fd).map(|f| f.file).unwrap_or(0);
                let dg = udp_socks().get_mut(id).and_then(|x| x.as_mut()).and_then(|u| if u.rx.is_empty() { None } else { Some(u.rx.remove(0)) });
                match dg {
                    Some((data, sip, sport)) => {
                        let n = data.len().min(len);
                        gwrite(p, ptr, &data[..n]);
                        if a[4] != 0 && a[5] != 0 {
                            let mut sb = [0u8; 16];
                            sb[0..2].copy_from_slice(&2u16.to_le_bytes());
                            sb[2..4].copy_from_slice(&sport.to_be_bytes());
                            sb[4..8].copy_from_slice(&sip);
                            gwrite(p, a[4], &sb);
                            let al = a[5]; gwrite(p, al, &16u32.to_le_bytes());
                        }
                        ret = n as i64;
                    }
                    None => {
                        let nonblock = p.fds.get(fd).map(|f| f.flags & 0x800 != 0).unwrap_or(false);
                        ret = if nonblock { -11 } else { -11 }; // EAGAIN (blocking recv not parked yet)
                    }
                }
            } else {
                ret = proc_read(p, fd, ptr, len);
            }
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
                if sent > 0 { sock_msg_end(p, fd); }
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
                                let mut attached: Vec<Fd> = Vec::new();
                                for k in 0..n {
                                    let fno = i32::from_le_bytes([cb[off+16+k*4],cb[off+17+k*4],cb[off+18+k*4],cb[off+19+k*4]]);
                                    if let Some(f) = p.fds.get(fno).cloned() {
                                        inc_pipe_end(&f);
                                        attached.push(f);
                                    }
                                }
                                if !attached.is_empty() {
                                    if let Some(Some(pu)) = unix_socks().get_mut(peer) {
                                        let end = pu.rx.len();
                                        if let Some(last) = pu.rx_fds_at.last_mut() {
                                            if last.0 == end { last.1.extend(attached); }
                                            else { pu.rx_fds_at.push((end, attached)); }
                                        } else {
                                            pu.rx_fds_at.push((end, attached));
                                        }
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
        47 => { // recvmsg(fd, msg, flags) — scatter + SCM_RIGHTS / SCM_CREDENTIALS receive
            let fd = a[0] as i32; let msgp = a[1];
            let mut hdr = [0u8; 56];
            if gread(p, msgp, &mut hdr) < 56 { ret = -14; }
            else {
                let iovp = rd64(&hdr, 16) as u64; let iovlen = rd64(&hdr, 24) as usize;
                let ctlp = rd64(&hdr, 32); let ctllen = rd64(&hdr, 40) as usize;
                let mut got = 0i64;
                // SOCK_SEQPACKET / datagram semantics: recvmsg consumes exactly
                // one message from the socket queue. If the caller's first iov is
                // smaller than the message (Chromium reads the 11-byte CHILD_PING
                // with a 1-byte iov to learn the length), report MSG_TRUNC so it
                // knows the real size.
                let mut msg_len = 0usize;
                {
                    if let Some(sid) = unix_sock_fd(p, fd).map(|(s, _)| s) {
                        let us = unix_socks();
                        if let Some(Some(u)) = us.get(sid) {
                            if let Some(&(end, _)) = u.rx_pids.first() { msg_len = end; }
                            else if !u.rx.is_empty() { msg_len = u.rx.len(); }
                        }
                    }
                }
                for i in 0..iovlen.min(64) {
                    let mut io = [0u8; 16];
                    if gread(p, iovp + (i * 16) as u64, &mut io) < 16 { break; }
                    let base = rd64(&io, 0); let l = rd64(&io, 8) as usize;
                    let r = proc_read(p, fd, base, l);
                    if r == i64::MIN && (a[2] & 0x40) != 0 { got = -11; break; } // MSG_DONTWAIT
                    if r <= 0 { if got == 0 { got = r; } break; }
                    got += r;
                    if msg_len > 0 && got >= msg_len as i64 { break; }
                    if (r as usize) < l { break; }
                }
                // Parked (blocking, no data) or EAGAIN: leave the caller's
                // msghdr untouched so a retry sees the same msg_controllen.
                if got < 0 {
                    ret = got;
                } else {
                    let msg_trunc = msg_len > 0 && got >= 0 && (got as usize) < msg_len && msg_len <= 0x1000000;
                    // Deliver pending SCM_RIGHTS fds (installed in this process) and
                    // SCM_CREDENTIALS (SO_PASSCRED) in the same control buffer.
                    let mut clen = 0usize;
                    if got >= 0 && ctlp != 0 && ctllen >= 16 {
                        if let Some(sid) = unix_sock_fd(p, fd).map(|(s, _)| s) {
                            let mut fds: Vec<Fd> = Vec::new();
                            let mut sender_pid: Option<u64> = None;
                            let mut passcred = false;
                            if let Some(Some(u)) = unix_socks().get_mut(sid) {
                                passcred = u.passcred;
                                let maxn = (ctllen - 16) / 4;
                                // Consumed `got` bytes from the front of rx: shift the
                                // recorded message/fd offsets and deliver the fds of the
                                // message that just ended at offset 0.
                                let g = if got > 0 { got as usize } else { 0 };
                                if g > 0 {
                                    let mut np: Vec<(usize, u64)> = Vec::new();
                                    for (e, pid) in u.rx_pids.drain(..) {
                                        if e > g { np.push((e - g, pid)); }
                                        else if e == g { /* message consumed: keep its pid for sender_pid */ sender_pid = Some(pid); }
                                    }
                                    u.rx_pids = np;
                                    let mut nf: Vec<(usize, Vec<Fd>)> = Vec::new();
                                    for (e, v) in u.rx_fds_at.drain(..) {
                                        if e > g { nf.push((e - g, v)); }
                                        else if e == g { fds.extend(v); }
                                        else { for f in v { close_fd_entry(&f); } }
                                    }
                                    u.rx_fds_at = nf;
                                }
                                if passcred && sender_pid.is_none() && !u.rx_pids.is_empty() {
                                    sender_pid = Some(u.rx_pids[0].1);
                                }
                                if fds.len() > maxn { fds.truncate(maxn); }
                            }
                            let mut cbuf: Vec<u8> = Vec::new();
                            if !fds.is_empty() {
                                let cl = 16 + 4 * fds.len();
                                let mut c = alloc::vec![0u8; (cl + 7) & !7];
                                c[0..8].copy_from_slice(&(cl as u64).to_le_bytes());
                                c[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
                                c[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
                                for (k, f) in fds.iter().enumerate() {
                                    let mut nfd = 3i32;
                                    while p.fds.get(nfd).is_some() { nfd += 1; }
                                    fd_put(&mut p.fds, nfd, *f);
                                    c[16 + k * 4..20 + k * 4].copy_from_slice(&nfd.to_le_bytes());
                                }
                                cbuf.extend_from_slice(&c);
                            }
                            if let Some(spid) = sender_pid {
                                let cl = 16 + 12;
                                let mut c = alloc::vec![0u8; (cl + 7) & !7];
                                c[0..8].copy_from_slice(&(cl as u64).to_le_bytes());
                                c[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
                                c[12..16].copy_from_slice(&2i32.to_le_bytes()); // SCM_CREDENTIALS
                                c[16..20].copy_from_slice(&(spid as i32).to_le_bytes());
                                c[20..24].copy_from_slice(&0i32.to_le_bytes());
                                c[24..28].copy_from_slice(&0i32.to_le_bytes());
                                cbuf.extend_from_slice(&c);
                            }
                            if !cbuf.is_empty() {
                                let n = core::cmp::min(cbuf.len(), ctllen);
                                gwrite(p, ctlp, &cbuf[..n]);
                                clen = n;
                            }
                        }
                    }
                    // msg_controllen @40, msg_flags @48
                    let mut z = [0u8; 16];
                    z[0..8].copy_from_slice(&(clen as u64).to_le_bytes());
                    if msg_trunc { z[8..12].copy_from_slice(&0x20u32.to_le_bytes()); } // MSG_TRUNC
                    gwrite(p, msgp + 40, &z);
                    ret = got;
                }
            }
        }
        48 => { // shutdown(fd, how)
            let fd = a[0] as i32;
            if let Some(f) = p.fds.get(fd).cloned() {
                if f.is_dev == 16 {
                    if f.file != 0 { let _ = e::net_call(NET_OP_SHUTDOWN, &[f.file as u64], 0); }
                    ret = 0;
                } else if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let how = a[1] as u32;
                if how > 2 { ret = -22; }
                else {
                    let us = unix_socks();
                    let mut peer = usize::MAX;
                    if let Some(Some(u)) = us.get_mut(sid) {
                        peer = u.peer;
                        if how == 0 || how == 2 { u.rd_shut = true; } // SHUT_RD: reads return EOF
                        if how == 1 || how == 2 { u.wr_shut = true; } // SHUT_WR: peer reads EOF
                    }
                    // SHUT_WR sends EOF to the peer (peer reads return 0 once rx is drained).
                    if (how == 1 || how == 2) && peer != usize::MAX {
                        if let Some(Some(pu)) = us.get_mut(peer) { pu.closed_peer = true; }
                    }
                    mark_io_dirty();
                    ret = 0;
                }
                } else { ret = -88; }
            } else { ret = -88; }
        }
        49 => { // bind(fd, addr, len)
            let fd = a[0] as i32; let addr = a[1]; let alen = a[2] as usize;
            if p.fds.get(fd).map(|f| f.is_dev == 19).unwrap_or(false) {
                if alen < 16 { ret = -22; }
                else {
                    let mut sb = [0u8; 16]; gread(p, addr, &mut sb);
                    let fam = u16::from_le_bytes([sb[0], sb[1]]);
                    let port = u16::from_be_bytes([sb[2], sb[3]]);
                    if fam != 2 { ret = -97; }
                    else if let Some(id) = p.fds.get(fd).map(|f| f.file) {
                        if udp_bind(id, port) { ret = 0; } else { ret = -98; } // EADDRINUSE
                    } else { ret = -9; }
                }
            } else if p.fds.get(fd).map(|f| f.is_dev == 16).unwrap_or(false) {
                ret = -98; // AF_INET bind/listen not wired to netstack yet
            } else if p.fds.get(fd).map(|f| f.is_dev == 15).unwrap_or(false) {
                ret = 0; // netlink bind: accept (no uevents will arrive)
            }
            else if alen < 2 || alen > 110 { ret = -22; }
            else if let Some((sid, _)) = unix_sock_fd(p, fd) {
                let mut sb = [0u8; 110];
                gread(p, addr, &mut sb[..alen]);
                let fam = u16::from_le_bytes([sb[0], sb[1]]);
                if fam != 1 { ret = -97; }
                else {
                    let path = sockaddr_path(&sb[..alen]);
                    if unsafe { SOCKDBG } {
                        console(b"[lsrv] bind pid="); putn(p.pid); console(b" fd="); putn(fd as u32 as u64); console(b" path="); console(&path);
                    }
                    if path.is_empty() { ret = 0; }
                    else if unix_find_listener_ns(&path, p.net_ns).is_some() { ret = -98; } // EADDRINUSE
                    else {
                        if let Some(Some(u)) = unix_socks().get_mut(sid) { u.path = path.to_vec(); u.ns = p.net_ns; }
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
            if unsafe { SOCKDBG } {
                if let Some((sid, _)) = unix_sock_fd(p, fd) {
                    let path = unix_socks().get(sid).and_then(|x| x.as_ref()).map(|u| u.path.clone()).unwrap_or_default();
                    console(b"[lsrv] listen pid="); putn(p.pid); console(b" fd="); putn(fd as u32 as u64); console(b" sid="); putn(sid as u64); console(b" path="); console(&path); console(b"\n");
                }
            }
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
            if p.fds.get(fd).map(|f| f.is_dev == 19).unwrap_or(false) {
                let id = p.fds.get(fd).map(|f| f.file).unwrap_or(0);
                let port = udp_socks().get(id).and_then(|x| x.as_ref()).map(|u| u.port).unwrap_or(0);
                let mut sb = [0u8; 16];
                sb[0..2].copy_from_slice(&2u16.to_le_bytes());
                sb[2..4].copy_from_slice(&port.to_be_bytes());
                sb[4..8].copy_from_slice(&[127, 0, 0, 1]);
                gwrite(p, addr, &sb);
                if alenp != 0 { gwrite(p, alenp, &16u32.to_le_bytes()); }
                ret = 0;
            } else
            if unsafe { SOCKDBG } { console(b"[lsrv] gsn pid="); putn(p.pid); console(b" fd="); putn(fd as u32 as u64); console(b"\n"); }
            if p.fds.get(fd).map(|f| f.is_dev == 15).unwrap_or(false) {
                // sockaddr_nl { family=AF_NETLINK, pad, pid, groups }
                let mut sb = [0u8; 12];
                sb[0] = 16; sb[1] = 0;
                sb[4..8].copy_from_slice(&(p.pid as u32).to_le_bytes());
                let mut l = [0u8; 4];
                gread(p, alenp, &mut l);
                let want = (u32::from_le_bytes(l) as usize).min(12);
                gwrite(p, addr, &sb[..want]);
                gwrite(p, alenp, &12u32.to_le_bytes());
                ret = 0;
            } else if let Some((sid, _)) = unix_sock_fd(p, fd) {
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
            if unsafe { SOCKDBG } { console(b"[lsrv] gpn pid="); putn(p.pid); console(b" fd="); putn(fd as u32 as u64); console(b"\n"); }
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
            else if (ty & 0xf) != 1 && (ty & 0xf) != 5 && (ty & 0xf) != 2 { ret = -94; } // STREAM / SEQPACKET / DGRAM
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
        54 => { // setsockopt(fd, level, opt, val, len)
            let fd = a[0] as i32; let opt = a[2] as i32;
            if opt == 16 { // SO_PASSCRED on an AF_UNIX socket
                if let Some((sid, _)) = unix_sock_fd(p, fd) {
                    let mut on = 0i32;
                    if a[3] != 0 && a[4] >= 4 { let mut b = [0u8; 4]; gread(p, a[3], &mut b); on = i32::from_le_bytes(b); }
                    if let Some(Some(u)) = unix_socks().get_mut(sid) { u.passcred = on != 0; }
                }
            }
            ret = 0;
        }
        55 => { // getsockopt(fd, level, opt, val, lenp)
            let fd = a[0] as i32; let _level = a[1] as i32; let opt = a[2] as i32; let val = a[3]; let lenp = a[4];
            if unsafe { SOCKDBG } { console(b"[lsrv] gso pid="); putn(p.pid); console(b" fd="); putn(fd as u32 as u64); console(b" opt="); putn(opt as u32 as u64); console(b"\n"); }
            if p.fds.get(fd).map(|f| f.is_dev == 15).unwrap_or(false) {
                let mut l = [0u8; 4];
                gread(p, lenp, &mut l);
                let lv = u32::from_le_bytes(l) as usize;
                let v: u32 = match opt {
                    3 => 3,      // SO_TYPE = SOCK_RAW
                    4 => 0,      // SO_ERROR
                    7 | 8 => 212992,
                    39 => 16,    // SO_DOMAIN = AF_NETLINK
                    38 => 15,    // SO_PROTOCOL = NETLINK_KOBJECT_UEVENT
                    40 => 0,     // SO_PEERGROUPS
                    _ => 0,
                };
                let want = core::cmp::min(lv, 4);
                gwrite(p, val, &v.to_le_bytes()[..want]);
                gwrite(p, lenp, &4u32.to_le_bytes());
                ret = 0;
            } else if unix_sock_fd(p, fd).is_none() { ret = -88; }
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
            // Report the real filesystem magic for /sys (SYSFS_MAGIC) and /proc
            // (PROC_SUPER_MAGIC): systemd's libudev verifies that sysfs device
            // paths are actually backed by sysfs via fstatfs().
            let mut magic: u64 = 0x0102_1994;
            if nr == 137 {
                let path = gread_cstr(p, a[0], 256);
                let rp = vfs().resolve(&path, true).map(|(rp,_,_,_)| rp).unwrap_or(path);
                if rp.starts_with(b"/sys") { magic = 0x6265_6572; }
                else if rp.starts_with(b"/proc") { magic = 0x0000_9fa0; }
            } else {
                if let Some(f) = p.fds.get(a[0] as i32).cloned() {
                    let v = vfs();
                    if f.file < v.nodes.len() {
                        let rp = &v.nodes[f.file].path;
                        if rp.starts_with(b"/sys") { magic = 0x6265_6572; }
                        else if rp.starts_with(b"/proc") { magic = 0x0000_9fa0; }
                    }
                }
            }
            if ptr != 0 {
                let mut b = [0u8; 120];
                b[0..8].copy_from_slice(&magic.to_le_bytes());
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
        157 => { // prctl(option, arg2..arg5)
            let opt = a[0] as i32;
            ret = match opt {
                23 => 1,              // PR_CAP_AMBIENT_IS_SET
                24 => 0,              // PR_CAP_AMBIENT_RAISE: accept
                47 => 0,              // PR_CAP_AMBIENT_CLEAR_ALL: accept
                15 => 0,              // PR_SET_NAME
                16 => { // PR_GET_NAME
                    let nm = &p.argv0;
                    let bn = nm.rsplit(|&c| c == b'/').next().unwrap_or(nm);
                    if a[1] != 0 { let mut b = [0u8; 16]; let n = core::cmp::min(bn.len(), 15); b[..n].copy_from_slice(&bn[..n]); gwrite(p, a[1], &b); }
                    0
                }
                1 => 0,               // PR_SET_PDEATHSIG
                2 => 0,               // PR_GET_PDEATHSIG
                3 => 0,               // PR_GET_DUMPABLE
                4 => 0,               // PR_SET_DUMPABLE
                21 => 0,              // PR_SET_SECCOMP? not a prctl opt in Linux (seccomp(2)); keep 0
                38 => 0,              // PR_SET_NO_NEW_PRIVS
                39 => 1,              // PR_GET_NO_NEW_PRIVS
                0x10000000 | 0x20000000 => 0, // PR_SET_SPECULATION_CTRL etc.
                8 => 0,               // PR_SET_KEEPCAPS
                7 => 1,               // PR_GET_KEEPCAPS
                25 => 0,              // PR_SET_CHILD_SUBREAPER
                26 => 0,              // PR_GET_CHILD_SUBREAPER
                27 => 0,              // PR_SET_NO_NEW_PRIVS? (actual 38)
                _ => 0,
            };
        }
        95 => { ret = 0o022; } // umask
        86 => { // link(oldpath, newpath)
            let oldraw = gread_cstr(p, a[0], 256); let newraw = gread_cstr(p, a[1], 256);
            let op = resolve_at(p, -100, &oldraw); let np = resolve_at(p, -100, &newraw);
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
                let (dirfd, ptr) = if nr == 268 { (a[0] as i32 as i64, a[1]) } else { (-100i64, a[0]) };
                let raw = gread_cstr(p, ptr, 256);
                if let Some(path) = resolve_at(p, dirfd, &raw) {
                    if let Ok((rp, kind, sz, _)) = v.resolve(&path, true) {
                        let i = if let Some(&i) = v.idx.get(&rp) { i } else if let Ok(i) = v.node_for_lower(&rp, kind, sz) { i } else { usize::MAX };
                        if i != usize::MAX { v.nodes[i].mode = (v.nodes[i].mode & 0o170000) | ((a[1] as u32) & 0o7777); }
                        inotify_path(&rp, 0x4, kind == KIND_DIR); // IN_ATTRIB
                    }
                }
            } else if nr == 91 {
                let fd = a[0] as i32;
                if let Some(f) = p.fds.get(fd).cloned() {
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

        // ---- P1: common Linux syscalls previously returning ENOSYS ----
        78 => { // getdents(fd, dirp, count) — legacy dirent (no d_type, name at 18)
            let fd = a[0] as i32; let dirp = a[1]; let count = (a[2] as usize).min(1 << 20);
            if let Some(f) = p.fds.get(fd).cloned() {
                let v = vfs();
                if !f.is_dir { ret = -20; }
                else {
                    let ents = v.readdir(&v.nodes[f.file].path.clone()).unwrap_or_default();
                    let mut buf = alloc::vec![0u8; count];
                    let mut off = f.pos;
                    let mut o = 0usize;
                    while off < ents.len() + 2 {
                        let name: Vec<u8> = if off == 0 { b".".to_vec() }
                            else if off == 1 { b"..".to_vec() }
                            else if off - 2 < ents.len() { ents[off - 2].1.clone() }
                            else { break; };
                        let reclen = (18 + name.len() + 1 + 7) & !7;
                        if o + reclen > count { break; }
                        let e = &mut buf[o..o + reclen];
                        e[0..8].copy_from_slice(&((off + 1) as u64).to_le_bytes());
                        e[8..16].copy_from_slice(&((off + 1) as i64).to_le_bytes());
                        e[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
                        e[18..18 + name.len()].copy_from_slice(&name);
                        e[18 + name.len()] = 0;
                        o += reclen;
                        off += 1;
                    }
                    if o > 0 { gwrite(p, dirp, &buf[..o]); }
                    if let Some(ff) = p.fds.get_mut(fd) { ff.pos = off; }
                    ret = o as i64;
                }
            } else { ret = -9; }
        }
        85 => { // creat(path, mode) == open(path, O_CREAT|O_WRONLY|O_TRUNC, mode)
            let raw = gread_cstr(p, a[0], 256);
            let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            match fs_open(&path, (0o01101) | 0x40) { // O_WRONLY|O_CREAT|O_TRUNC
                Ok(file) => {
                    let is_dir = vfs().kind_of(file) == KIND_DIR;
                    let mut fd = 3i32;
                    while p.fds.get(fd).is_some() { fd += 1; }
                    fd_put(&mut p.fds, fd, Fd { file, pos: 0, is_dir, is_dev: 0, flags: 0 });
                    ret = fd as i64;
                }
                Err(e) => ret = e,
            }
        }
        92 | 94 | 260 => { // chown / lchown / fchownat
            let (dirfd, ptr, flags) = if nr == 260 { (a[0] as i32 as i64, a[1], a[4] as i32) } else { (-100i64, a[0], if nr == 94 { 0x100 } else { 0 }) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let follow = flags & 0x100 == 0; // AT_SYMLINK_NOFOLLOW
            let r = if follow { fs_stat(&path, &mut [0u8; 144]) } else { fs_lstat(&path, &mut [0u8; 144]) };
            ret = match r { Ok(()) => 0, Err(e) => e };
        }
        132 | 235 | 261 | 280 => { // utime / utimes / futimesat / utimensat: accept for existing paths
            let (dirfd, ptr) = match nr {
                280 => (a[0] as i32 as i64, a[1]),
                261 => (a[0] as i32 as i64, a[1]),
                _ => (-100i64, a[0]),
            };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let follow = !(nr == 280 && (a[3] as i32 & 0x100) != 0);
            let r = if follow { fs_stat(&path, &mut [0u8; 144]) } else { fs_lstat(&path, &mut [0u8; 144]) };
            ret = match r { Ok(()) => 0, Err(e) => e };
        }
        264 | 316 => { // renameat / renameat2(olddirfd, old, newdirfd, new, flags)
            let a_raw = gread_cstr(p, a[1], 256);
            let b_raw = gread_cstr(p, a[3], 256);
            let ap = match resolve_at(p, a[0] as i32 as i64, &a_raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let bp = match resolve_at(p, a[2] as i32 as i64, &b_raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let flags = if nr == 316 { a[4] as u32 } else { 0 };
            let v = vfs();
            if flags & 2 != 0 { ret = -22; } // RENAME_EXCHANGE unsupported
            else if flags & 1 != 0 && v.lstat(&bp).is_ok() { ret = -17; } // RENAME_NOREPLACE
            else {
                match v.resolve(&ap, false) {
                    Ok((arp, kind, sz, mode)) => {
                        let i = if let Some(&i) = v.idx.get(&arp) { i } else { match v.node_for_lower(&arp, kind, sz) { Ok(i) => i, Err(e) => { ret = e; return ret; } } };
                        let _ = v.materialise(i);
                        v.ensure_upper(i);
                        let data = v.nodes[i].data.clone();
                        v.remove_tree(&arp);
                        let ni = v.create_upper(&bp, kind, data, mode);
                        v.nodes[ni].path = bp.clone();
                        v.idx.insert(bp.clone(), ni);
                        inotify_path(&arp, 0x40, kind == KIND_DIR);
                        inotify_path(&bp, 0x80, kind == KIND_DIR);
                        ret = 0;
                    }
                    Err(e) => ret = e,
                }
            }
        }
        265 => { // linkat(olddirfd, old, newdirfd, new, flags)
            let a_raw = gread_cstr(p, a[1], 256);
            let b_raw = gread_cstr(p, a[3], 256);
            let ap = match resolve_at(p, a[0] as i32 as i64, &a_raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let bp = match resolve_at(p, a[2] as i32 as i64, &b_raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            if v.lstat(&bp).is_ok() { ret = -17; }
            else {
                match v.resolve(&ap, false) {
                    Ok((arp, kind, sz, mode)) => {
                        let i = if let Some(&i) = v.idx.get(&arp) { i } else { match v.node_for_lower(&arp, kind, sz) { Ok(i) => i, Err(e) => { ret = e; return ret; } } };
                        let _ = v.materialise(i);
                        let data = v.nodes[i].data.clone();
                        v.create_upper(&bp, kind, data, mode);
                        inotify_path(&bp, 0x100, kind == KIND_DIR);
                        ret = 0;
                    }
                    Err(e) => ret = e,
                }
            }
        }
        266 => { // symlinkat(target, newdirfd, linkpath)
            let target = gread_cstr(p, a[0], 512);
            let raw = gread_cstr(p, a[2], 256);
            let path = match resolve_at(p, a[1] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            if v.lstat(&path).is_ok() { ret = -17; }
            else { v.create_upper(&path, KIND_SYMLINK, target, 0o120777); inotify_path(&path, 0x100, false); ret = 0; }
        }
        274 => { // get_robust_list(pid, head_ptr, len_ptr): report a 24-byte head
            if a[1] != 0 { gwrite(p, a[1], &0u64.to_le_bytes()); }
            if a[2] != 0 { gwrite(p, a[2], &24u64.to_le_bytes()); }
            ret = 0;
        }
        187 | 277 => { // readahead / sync_file_range: in-memory VFS, accept (no-op)
            let _ = (a[0], a[1], a[2], a[3]);
            ret = 0;
        }
        // xattr family: setxattr(188) lsetxattr(189) fsetxattr(190)
        // getxattr(191) lgetxattr(192) fgetxattr(193)
        // listxattr(194) llistxattr(195) flistxattr(196)
        // removexattr(197) lremovexattr(198) fremovexattr(199)
        188 | 189 | 190 | 191 | 192 | 193 | 194 | 195 | 196 | 197 | 198 | 199 => {
            let is_fd = matches!(nr, 190 | 193 | 196 | 199);
            let is_l = matches!(nr, 189 | 192 | 195 | 198);
            let is_set = matches!(nr, 188 | 189 | 190);
            let is_get = matches!(nr, 191 | 192 | 193);
            let is_list = matches!(nr, 194 | 195 | 196);
            let is_rm = matches!(nr, 197 | 198 | 199);
            // resolve the target node index
            let target: Option<usize> = if is_fd {
                let fd = a[0] as i32;
                p.fds.get(fd).cloned().and_then(|f| if f.is_dev == 0 { Some(f.file) } else { None })
            } else {
                let raw = gread_cstr(p, a[0], 256);
                let path = match resolve_at(p, -100, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
                let v = vfs();
                match v.resolve(&path, !is_l) {
                    Ok((rp, kind, sz, _)) => {
                        let i = if let Some(&i) = v.idx.get(&rp) { i } else { match v.node_for_lower(&rp, kind, sz) { Ok(i) => i, Err(e) => { ret = e; return ret; } } };
                        Some(i)
                    }
                    Err(e) => { ret = e; return ret; }
                }
            };
            let v = vfs();
            let ti = match target { Some(i) if i < v.nodes.len() => i, _ => { ret = -9; return ret; } };
            let _ = v.ensure_upper(ti);
            if is_set {
                let name = gread_cstr(p, if is_fd { a[1] } else { a[1] }, 256);
                let valptr = if is_fd { a[2] } else { a[2] };
                let size = if is_fd { a[3] as usize } else { a[3] as usize };
                // validate namespace prefix like Linux: user.* allowed, others
                // (security.*, trusted.*, system.*) accepted too (we are root).
                let ok_ns = name.starts_with(b"user.") || name.starts_with(b"security.") || name.starts_with(b"trusted.") || name.starts_with(b"system.");
                if !ok_ns || name.len() < 5 { ret = -95; } // EOPNOTSUPP
                else if size > 65536 { ret = -7; } // E2BIG
                else {
                    let mut val = alloc::vec![0u8; size];
                    if size > 0 { gread(p, valptr, &mut val); }
                    v.nodes[ti].xattrs.insert(name, val);
                    ret = 0;
                }
            } else if is_get {
                let name = gread_cstr(p, a[1], 256);
                let outptr = a[2];
                let outsz = a[3] as usize;
                match v.nodes[ti].xattrs.get(&name).cloned() {
                    Some(val) => {
                        if outsz == 0 { ret = val.len() as i64; }
                        else if outsz < val.len() { ret = -34; } // ERANGE
                        else { gwrite(p, outptr, &val); ret = val.len() as i64; }
                    }
                    None => ret = -61, // ENODATA
                }
            } else if is_list {
                let outptr = a[1];
                let outsz = a[2] as usize;
                let mut buf: Vec<u8> = Vec::new();
                for k in v.nodes[ti].xattrs.keys() { buf.extend_from_slice(k); buf.push(0); }
                if outsz == 0 { ret = buf.len() as i64; }
                else if outsz < buf.len() { ret = -34; }
                else { gwrite(p, outptr, &buf); ret = buf.len() as i64; }
            } else if is_rm {
                let name = gread_cstr(p, a[1], 256);
                if v.nodes[ti].xattrs.remove(&name).is_some() { ret = 0; } else { ret = -61; } // ENODATA
            }
        }
        452 => { // fchmodat2(dirfd, path, mode, flags)
            let raw = gread_cstr(p, a[1], 256);
            let path = match resolve_at(p, a[0] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            if let Ok((rp, kind, sz, _)) = v.resolve(&path, false) {
                let i = if let Some(&i) = v.idx.get(&rp) { i } else if let Ok(i) = v.node_for_lower(&rp, kind, sz) { i } else { usize::MAX };
                if i != usize::MAX { v.nodes[i].mode = (v.nodes[i].mode & 0o170000) | ((a[2] as u32) & 0o7777); ret = 0; } else { ret = -2; }
            } else { ret = -2; }
        }

        37 => { // alarm(seconds): return remaining time of the ITIMER_REAL alarm
            let now = mono_ms();
            let rem_ms = if p.itimer_next > now { p.itimer_next - now } else { 0 };
            let rem_s = (rem_ms + 999) / 1000;
            if a[0] != 0 {
                p.itimer_next = now + a[0] * 1000;
                p.itimer_interval = 0;
            } else {
                p.itimer_next = 0;
                p.itimer_interval = 0;
            }
            ret = rem_s as i64;
        }
        98 => { // getrusage(who, rusage*): zeroed usage (maxrss in KB)
            if a[1] != 0 {
                let mut b = [0u8; 144];
                b[32..40].copy_from_slice(&4096u64.to_le_bytes()); // ru_maxrss (KB)
                gwrite(p, a[1], &b);
            }
            ret = 0;
        }
        99 => { // sysinfo(info*): struct sysinfo (x86_64): uptime@0, loads@8, totalram@32,
               // freeram@40, sharedram@48, bufferram@56, totalswap@64, freeswap@72,
               // procs@80(u16), pad@82, totalhigh@84, freehigh@92, mem_unit@100(u32)
            if a[0] != 0 {
                let mut b = [0u8; 112];
                let now_s = mono_ns() / 1_000_000_000;
                b[0..8].copy_from_slice(&now_s.to_le_bytes()); // uptime
                const MEM_UNIT: u64 = 4096;
                let totalram: u64 = (3u64 * 1024 * 1024 * 1024) / MEM_UNIT; // 3 GiB in mem_units
                let freeram: u64 = totalram / 2;
                b[32..40].copy_from_slice(&totalram.to_le_bytes());
                b[40..48].copy_from_slice(&freeram.to_le_bytes());
                b[80..82].copy_from_slice(&1u16.to_le_bytes()); // procs
                b[104..108].copy_from_slice(&(MEM_UNIT as u32).to_le_bytes()); // mem_unit (bytes) at offset 104
                gwrite(p, a[0], &b);
            }
            ret = 0;
        }
        100 => { // times(buf): user/system times (tick = 100 Hz), return uptime ticks
            let t = mono_ms() / 10;
            if a[0] != 0 {
                let mut b = [0u8; 32];
                b[0..8].copy_from_slice(&t.to_le_bytes());
                b[8..16].copy_from_slice(&(t / 4).to_le_bytes());
                gwrite(p, a[0], &b);
            }
            ret = t as i64;
        }
        124 => { // getsid(pid): sessions are single (return pid or 1)
            if a[0] == 0 || a[0] == p.pid { ret = p.pid as i64; } else { ret = -3; }
        }
        140 => { // getpriority(which, who): nice 0
            ret = 20;
        }
        141 => { // setpriority: accept (virtual nice)
            ret = 0;
        }
        142 => { // sched_setparam: accept
            ret = 0;
        }
        148 => { // sched_rr_get_interval(pid, timespec*): 100 ms
            if a[1] != 0 { let mut b = [0u8; 16]; b[0..8].copy_from_slice(&0u64.to_le_bytes()); b[8..16].copy_from_slice(&100_000_000u64.to_le_bytes()); gwrite(p, a[1], &b); }
            ret = 0;
        }
        149 | 150 | 151 | 152 => { // mlock/munlock/mlockall/munlockall: accept
            ret = 0;
        }
        160 | 161 => { // setrlimit / prlimit(pid, resource, new, old)
            let (res, newp, oldp) = if nr == 161 { (a[1], a[2], a[3]) } else { (a[0], a[1], 0u64) };
            if oldp != 0 {
                let v: u64 = if res == 3 { 64 * 1024 * 1024 } else if res == 7 { 1024 * 1024 } else { 0x7fff_ffff_ffff_ffff };
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&v.to_le_bytes());
                b[8..16].copy_from_slice(&v.to_le_bytes());
                gwrite(p, oldp, &b);
            }
            let _ = newp;
            ret = 0;
        }
        203 => { // sched_setaffinity(pid, len, mask): accept
            ret = 0;
        }
        227 => { // clock_settime: wall clock is virtual; accept no-op
            ret = 0;
        }
        229 => { // clock_getres(clockid, timespec*)
            if a[1] != 0 {
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&0u64.to_le_bytes());
                b[8..16].copy_from_slice(&1u64.to_le_bytes()); // 1 ns resolution
                gwrite(p, a[1], &b);
            }
            ret = 0;
        }
        164 => { // settimeofday: wall clock is virtual; accept no-op
            ret = 0;
        }
        309 => { // getcpu(cpu*, node*, cache*): single cpu 0, node 0
            if a[0] != 0 { gwrite(p, a[0], &0u32.to_le_bytes()); }
            if a[1] != 0 { gwrite(p, a[1], &0u32.to_le_bytes()); }
            ret = 0;
        }
        282 => { // signalfd(fd, mask, sizemask) — old form without flags
            let mut m = [0u8; 8];
            if a[1] != 0 && a[2] >= 8 { gread(p, a[1], &mut m); }
            let mask = u64::from_le_bytes(m);
            let id = signalfds().len();
            signalfds().push(Some(SignalFd { mask }));
            let oldfd = a[0] as i32;
            if oldfd >= 0 {
                if let Some(f) = p.fds.get_mut(oldfd) { f.file = id; }
                ret = oldfd as i64;
            } else {
                let mut fd = 3i32;
                while p.fds.get(fd).is_some() { fd += 1; }
                fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 13, flags: 2 });
                ret = fd as i64;
            }
        }
        284 => { // eventfd(initval) — old form without flags
            let id = eventfds().len();
            eventfds().push(Some(EventFd { count: a[0], semaphore: false }));
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 11, flags: 0 });
            ret = fd as i64;
        }
        287 => { // timerfd_gettime(fd, curr_value*): report remaining time
            let fd = a[0] as i32;
            let tfid = p.fds.get(fd).filter(|f| f.is_dev == 12).map(|f| f.file);
            if tfid.is_none() || timerfds().get(tfid.unwrap() as u64).is_none() { ret = -9; }
            else {
                let tf = timerfds().get(tfid.unwrap() as u64).unwrap().clone();
                if a[1] != 0 {
                    let mut b = [0u8; 32];
                    let (iv_s, iv_ns) = (tf.interval_ns / 1_000_000_000, tf.interval_ns % 1_000_000_000);
                    b[0..8].copy_from_slice(&(iv_s as i64).to_le_bytes());
                    b[8..16].copy_from_slice(&(iv_ns as i64).to_le_bytes());
                    if tf.armed {
                        let now = mono_ns();
                        let rem = tf.next_ns.saturating_sub(now);
                        b[16..24].copy_from_slice(&((rem / 1_000_000_000) as i64).to_le_bytes());
                        b[24..32].copy_from_slice(&((rem % 1_000_000_000) as i64).to_le_bytes());
                    }
                    gwrite(p, a[1], &b);
                }
                ret = 0;
            }
        }
        292 => { // dup3(oldfd, newfd, flags) — same as dup2 + O_CLOEXEC handling
            let old = a[0] as i32; let new = a[1] as i32; let flags = a[2] as u32;
            if old == new || new < 0 || (flags & !0x80000) != 0 { ret = -22; }
            else if let Some(mut f) = p.fds.get(old).cloned() {
                if let Some(oldf) = p.fds.close(new) { close_fd_entry(&oldf); p.open_key.remove(&new); }
                inc_pipe_end(&f);
                let ok = ensure_open_key(p, old);
                p.open_key.insert(new, ok);
                if flags & 0x80000 != 0 { f.flags |= 0x80000; } else { f.flags &= !0x80000; }
                // (dup3 always replaces the new fd's cloexec with the flag)
                fd_put(&mut p.fds, new, f); ret = new as i64;
            } else if old <= 2 {
                if let Some(oldf) = p.fds.close(new) { close_fd_entry(&oldf); p.open_key.remove(&new); }
                fd_put(&mut p.fds, new, Fd { file: old as usize, pos: 0, is_dir: false, is_dev: 23, flags: if flags & 0x80000 != 0 { 0x80000 } else { 0 } });
                ret = new as i64;
            } else { ret = -9; }
        }
        253 => { // inotify_init(): old form, flags 0
            let mut fd = 3i32;
            while p.fds.get(fd).is_some() { fd += 1; }
            let id = inotify_new();
            fd_put(&mut p.fds, fd, Fd { file: id, pos: 0, is_dir: false, is_dev: 17, flags: 0 });
            ret = fd as i64;
        }

        // ---- P1 batch 3: memory / IO helpers ----
        25 => { // mremap(old_addr, old_size, new_size, flags, new_addr)
            let old_addr = a[0] & !0xfff;
            let old_size = (a[1] + 0xfff) & !0xfff;
            let new_size = (a[2] + 0xfff) & !0xfff;
            let flags = a[3] as u32;
            let fixed = flags & 2 != 0; // MREMAP_FIXED
            let maymove = flags & 1 != 0; // MREMAP_MAYMOVE
            if old_size == 0 || new_size == 0 { ret = -22; }
            else if new_size <= old_size {
                // Shrink in place: unmap the tail.
                if new_size < old_size {
                    let tail = old_addr + new_size; let tlen = old_size - new_size;
                    let victims: Vec<u64> = p.pages.keys().copied().filter(|&va| va >= tail && va < tail + tlen).collect();
                    for va in victims { let _ = e::vspace_unmap_va(p.vspace, va); if let Some(pg) = p.pages.remove(&va) { release_page(&pg); } }
                    remove_vmas(p, tail, tail + tlen);
                    // shrink the VMA that covered the old range
                    let mut nv: Vec<Vma> = Vec::new();
                    for v in p.vmas.iter() {
                        if v.end == tail && v.start <= old_addr { let mut vv = *v; vv.end = tail; nv.push(vv); }
                        else if v.start < tail && v.end > tail { let mut vv = *v; vv.end = tail; nv.push(vv); }
                        else if v.start >= tail && v.end <= tail + tlen { continue; }
                        else { nv.push(*v); }
                    }
                    *p.vmas = nv;
                }
                ret = old_addr as i64;
            } else if !maymove {
                // Grow in place: Linux allows mremap(old, old_size, new_size, 0)
                // when the range after the old mapping is free (or already part
                // of the same VMA, e.g. a thread stack growing down). Check that
                // [old+old_size, old+new_size) is not occupied by a different
                // mapping; then extend the VMA.
                let grow_s = old_addr + old_size;
                let grow_e = old_addr + new_size;
                let conflict = p.vmas.iter().any(|v| v.start < grow_e && v.end > grow_s && !(v.start <= old_addr && v.end > old_addr))
                    || p.pages.range(grow_s..grow_e).next().is_some();
                if conflict { ret = -12; }
                else {
                    // Extend the VMA that covers old_addr (if any) to grow_e.
                    let mut extended = false;
                    for v in p.vmas.iter_mut() {
                        if v.start <= old_addr && v.end > old_addr {
                            if v.end < grow_e { v.end = grow_e; }
                            extended = true;
                            break;
                        }
                    }
                    if !extended {
                        push_vma(p, Vma { start: old_addr, end: grow_e, rights: P_READ | P_WRITE | P_USER, backing: Backing::Anon, flags: 0, committed: true });
                    }
                    ret = old_addr as i64;
                }
            } else if maymove {
                // Enlarge: allocate a new region, copy, unmap the old one.
                let nbase = if fixed { a[4] & !0xfff } else {
                    let mut b = *p.mmap_next;
                    let overlaps = |p: &Proc, s: u64, e: u64| p.vmas.iter().any(|v| v.start < e && v.end > s);
                    while overlaps(p, b, b + new_size) { b = (b + new_size + 0x1000) & !0xfff; }
                    b
                };
                if !fixed { if nbase + new_size > *p.mmap_next { *p.mmap_next = nbase + new_size; } }
                // copy old bytes via temporary buffer through gread/gwrite
                let mut tmp = alloc::vec![0u8; old_size as usize];
                let got = gread(p, old_addr, &mut tmp);
                // map the new range as anon (lazy) and copy the content
                let mut rights = P_READ | P_WRITE | P_USER;
                if let Some(v) = p.vmas.iter().find(|v| v.start <= old_addr && v.end > old_addr) { rights = v.rights; }
                push_vma(p, Vma { start: nbase, end: nbase + new_size, rights, backing: Backing::Anon, flags: 0, committed: true });
                gwrite(p, nbase, &tmp[..got]);
                // unmap the old range
                let victims: Vec<u64> = p.pages.keys().copied().filter(|&va| va >= old_addr && va < old_addr + old_size).collect();
                for va in victims { let _ = e::vspace_unmap_va(p.vspace, va); if let Some(pg) = p.pages.remove(&va) { release_page(&pg); } }
                remove_vmas(p, old_addr, old_addr + old_size);
                ret = nbase as i64;
            } else { ret = -12; } // ENOMEM: cannot move
        }
        26 => { // msync(addr, len, flags): anonymous/file pages are always in sync
            ret = 0;
        }
        27 => { // mincore(addr, len, vec): resident-page vector (glibc malloc probes with it)
            // Linux semantics: the whole [addr, addr+len) must be mapped, else
            // -ENOMEM (-12). glibc's allocator calls mincore() while probing a
            // candidate range: success means "go on", ENOMEM means "stop", so
            // returning 0 unconditionally makes e.g. grep loop forever.
            let addr = a[0]; let len = a[1]; let vecp = a[2];
            if len == 0 { ret = -22; } // EINVAL (Linux: len must be > 0)
            else if addr & 0xfff != 0 { ret = -22; }
            else {
                let end = addr.saturating_add(len);
                let first = addr & !0xfff;
                let last = (end - 1) & !0xfff;
                let mut mapped_ok = true;
                let mut va = first;
                loop {
                    let have = p.pages.contains_key(&va)
                        || p.vmas.iter().any(|v| v.start <= va && va < v.end)
                        || p.huge.keys().any(|&hb| hb <= va && va < hb + 0x20_0000);
                    if !have { mapped_ok = false; break; }
                    if va == last { break; }
                    va = va.saturating_add(0x1000);
                    if va == 0 { mapped_ok = false; break; }
                }
                if !mapped_ok { ret = -12; } // ENOMEM
                else if vecp != 0 {
                    let npages = ((len + 0xfff) / 0x1000) as usize;
                    let mut v = alloc::vec![1u8; npages.min(1 << 16)];
                    gwrite(p, vecp, &v);
                    ret = 0;
                } else { ret = 0; }
            }
        }
        40 => { // sendfile(out_fd, in_fd, offset*, count)
            let out_fd = a[0] as i32; let in_fd = a[1] as i32; let offp = a[2]; let count = (a[3] as usize).min(1 << 20);
            let mut start: usize = if offp != 0 { let mut b = [0u8; 8]; gread(p, offp, &mut b); rd64(&b, 0) as usize } else { p.fds.get(in_fd).map(|f| f.pos).unwrap_or(0) };
            let mut total = 0usize;
            let in_file = p.fds.get(in_fd).map(|f| f.file);
            if let Some(file) = in_file {
                let size = { let v = vfs(); if file < v.nodes.len() { v.size_of(file) as usize } else { 0 } };
                if start < size && count > 0 {
                    let want = core::cmp::min(count, size - start);
                    if let Ok(data) = vfs().read_at(file, start, want) {
                        // write directly to the output fd's backing (file or pipe)
                        total = proc_write_bytes(p, out_fd, &data);
                        start += total;
                    }
                }
            }
            if offp != 0 { gwrite(p, offp, &(start as u64).to_le_bytes()); }
            else if let Some(f) = p.fds.get_mut(in_fd) { f.pos = start; }
            ret = total as i64;
        }
        275 | 276 => { // splice(fd_in, off_in, fd_out, off_out, len, flags) / tee(fd_in, fd_out, len, flags)
            let (fd_in, fd_out, len) = if nr == 275 { (a[0] as i32, a[2] as i32, a[4] as usize) } else { (a[0] as i32, a[1] as i32, a[2] as usize) };
            let len = len.min(65536);
            if len == 0 { ret = 0; }
            else if let Some((id, is_read)) = p.fds.get(fd_in).cloned().and_then(|f| fd_pipe_end(&f)) {
                let ps = pipes();
                if !is_read || id >= ps.len() { ret = -22; }
                else {
                    let n = core::cmp::min(len, ps[id].buf.len());
                    let data = ps[id].buf[..n].to_vec();
                    let w = proc_write_bytes(p, fd_out, &data);
                    if nr == 275 && w > 0 { if id < pipes().len() { pipes()[id].buf.drain(..w); } }
                    ret = w as i64;
                }
            } else { ret = -22; }
        }
        295 | 296 | 327 | 328 => { // preadv / pwritev (+v2: flags unused)
            let fd = a[0] as i32; let iov = a[1]; let cnt = (a[2] as usize).min(64); let off = a[3] as usize;
            let is_write = nr == 296 || nr == 328;
            let mut total = 0i64;
            let mut cur = off;
            for i in 0..cnt {
                let mut b = [0u8; 16];
                if gread(p, iov + (i * 16) as u64, &mut b) < 16 { break; }
                let base = rd64(&b, 0); let len = rd64(&b, 8) as usize;
                let sub = if is_write { proc_write_at(p, fd, base, len, cur) } else { proc_read_at(p, fd, base, len, cur) };
                if sub <= 0 { if total == 0 { total = sub; } break; }
                total += sub; cur += sub as usize;
                if (sub as usize) < len { break; }
            }
            ret = total;
        }
        326 => { // copy_file_range(fd_in, off_in*, fd_out, off_out*, len, flags)
            let fd_in = a[0] as i32; let off_in = a[1]; let fd_out = a[2] as i32; let off_out = a[3]; let len = (a[4] as usize).min(1 << 20);
            let mut sin: usize = if off_in != 0 { let mut b = [0u8; 8]; gread(p, off_in, &mut b); rd64(&b, 0) as usize } else { p.fds.get(fd_in).map(|f| f.pos).unwrap_or(0) };
            let mut sout: usize = if off_out != 0 { let mut b = [0u8; 8]; gread(p, off_out, &mut b); rd64(&b, 0) as usize } else { p.fds.get(fd_out).map(|f| f.pos).unwrap_or(0) };
            let mut total = 0usize;
            if let Some(fi) = p.fds.get(fd_in).cloned() {
                let size = { let v = vfs(); if fi.file < v.nodes.len() { v.size_of(fi.file) as usize } else { 0 } };
                if sin < size && len > 0 {
                    let want = core::cmp::min(len, size - sin);
                    if let Ok(data) = vfs().read_at(fi.file, sin, want) {
                        if let Some(fo) = p.fds.get(fd_out).cloned() {
                            let v = vfs();
                            if let Ok(i) = v.upper_materialised(fo.file) {
                                let d = &mut v.nodes[i].data;
                                if sout + data.len() > d.len() { d.resize(sout + data.len(), 0); }
                                d[sout..sout + data.len()].copy_from_slice(&data);
                                total = data.len(); sin += total; sout += total;
                            }
                        }
                    }
                }
            }
            if off_in != 0 { gwrite(p, off_in, &(sin as u64).to_le_bytes()); }
            else if let Some(f) = p.fds.get_mut(fd_in) { f.pos = sin; }
            if off_out != 0 { gwrite(p, off_out, &(sout as u64).to_le_bytes()); }
            else if let Some(f) = p.fds.get_mut(fd_out) { f.pos = sout; }
            ret = total as i64;
        }
        436 => { // close_range(first, last, flags)
            // Linux iterates fds 0..size; our fd table is sparse and `last` is
            // often INT_MAX / -1, so walk only live fds. CLOSE_RANGE_CLOEXEC (4)
            // marks fds close-on-exec instead of closing them; CLOSE_RANGE_UNSHARE
            // (2) is unnecessary (fds are per-process copies).
            let first = a[0] as i32;
            let last = if (a[1] as u32) == 0xffff_ffff { i32::MAX } else { (a[1] as u32).min(i32::MAX as u32) as i32 };
            let flags = a[2] as u32;
            let cloexec = flags & 4 != 0;
            if last < first || flags & !6 != 0 { ret = -22; }
            else {
                let fds: Vec<i32> = p.fds.iter().map(|(fd, _)| fd as i32)
                    .filter(|&fd| fd >= first && fd <= last && fd > 2).collect();
                for fd in fds {
                    if cloexec {
                        if let Some(f) = p.fds.get_mut(fd) { f.flags |= 0x80000; }
                    } else if let Some(f) = p.fds.close(fd) {
                        close_fd_entry(&f);
                    }
                }
                ret = 0;
            }
        }
        216 => { // remap_file_pages(addr, size, prot, pgoff, flags): no-op (deprecated)
            ret = 0;
        }
        133 | 259 => { // mknod(path, mode, dev) / mknodat(dirfd, path, mode, dev)
            let (dirfd, ptr, modew) = if nr == 259 { (a[0] as i32 as i64, a[1], a[2] as u32) } else { (-100i64, a[0], a[1] as u32) };
            let raw = gread_cstr(p, ptr, 256);
            let path = match resolve_at(p, dirfd, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let ftype = modew & 0o170000;
            let v = vfs();
            if v.lstat(&path).is_ok() { ret = -17; }
            else if ftype == 0o140000 { // S_IFSOCK
                v.create_upper(&path, KIND_FILE, Vec::new(), 0o140777 | (modew & 0o777)); ret = 0;
            } else if ftype == 0o020000 || ftype == 0o060000 || ftype == 0o010000 { // chr/blk/fifo
                v.create_upper(&path, KIND_FILE, Vec::new(), ftype | (modew & 0o777)); ret = 0;
            } else { ret = -22; }
        }

        // ---- P1 batch 4: process / signal / capabilities ----
        322 => { // execveat(dirfd, path, argv, envp, flags)
            let raw = gread_cstr(p, a[1], 256);
            let path = match resolve_at(p, a[0] as i32 as i64, &raw) { Some(x) => x, None => { ret = -2; return ret; } };
            let mut argv: Vec<Vec<u8>> = Vec::new();
            if a[2] != 0 {
                for i in 0..64u64 {
                    let mut pb = [0u8; 8];
                    if gread(p, a[2] + i * 8, &mut pb) < 8 { break; }
                    let pp = rd64(&pb, 0); if pp == 0 { break; }
                    argv.push(gread_cstr(p, pp, 8192));
                }
            }
            let mut envp_g: Vec<Vec<u8>> = Vec::new();
            if a[3] != 0 {
                for i in 0..128u64 {
                    let mut pb = [0u8; 8];
                    if gread(p, a[3] + i * 8, &mut pb) < 8 { break; }
                    let pp = rd64(&pb, 0); if pp == 0 { break; }
                    envp_g.push(gread_cstr(p, pp, 8192));
                }
            }
            match exec_into_env(p, &path, &argv, &envp_g) {
                Ok((entry, rsp)) => {
                    let cloexec_fds: Vec<i32> = p.fds.iter().filter(|(_, f)| f.flags & 0x80000 != 0).map(|(fd, _)| fd as i32).collect();
                    for fd in cloexec_fds { if let Some(f) = p.fds.close(fd) { close_fd_entry(&f); } }
                    w[R_RAX] = 0; w[R_RIP] = entry; w[R_RSP] = rsp;
                    for i in 0..16 { if i != R_RAX { w[i] = 0; } }
                    ret = 0;
                }
                Err(e) => ret = e,
            }
        }
        434 => { // pidfd_open(pid, flags): return a pidfd-like device fd
            let pid = a[0] as u64;
            if pid == 0 { ret = -22; }
            else {
                let mut fd = 3i32; while p.fds.get(fd).is_some() { fd += 1; }
                fd_put(&mut p.fds, fd, Fd { file: pid as usize, pos: 0, is_dir: false, is_dev: 18, flags: 0 });
                ret = fd as i64;
            }
        }
        424 => { // pidfd_send_signal(pidfd, sig, info, flags)
            let fd = a[0] as i32; let sig = a[1] as u32;
            if let Some(f) = p.fds.get(fd).cloned() {
                if f.is_dev != 18 { ret = -22; }
                else if f.file as u64 == p.pid { if sig != 0 { p.sig.pending.push(sig); } ret = 0; }
                else { ret = -3; }
            } else { ret = -9; }
        }
        127 => { // rt_sigpending(set*, sigsetsize)
            if a[0] != 0 {
                let mut bits: u64 = 0;
                for &s in p.sig.pending.iter() { if s < 64 { bits |= 1u64 << s; } }
                gwrite(p, a[0], &bits.to_le_bytes());
            }
            ret = 0;
        }
        128 => { // rt_sigtimedwait(set*, info, timeout, sigsetsize)
            let mut m = [0u8; 8];
            if a[0] != 0 { gread(p, a[0], &mut m); }
            let set = u64::from_le_bytes(m);
            let pos = p.sig.pending.iter().position(|&s| s < 64 && (set >> s) & 1 != 0);
            match pos {
                Some(i) => {
                    let sig = p.sig.pending.remove(i);
                    if a[1] != 0 {
                        let mut info = [0u8; 128];
                        info[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
                        gwrite(p, a[1], &info);
                    }
                    ret = sig as i64;
                }
                None => ret = -11, // EAGAIN (non-blocking approximated)
            }
        }
        129 | 297 => { // rt_sigqueueinfo / rt_tgsigqueueinfo: self only, queue
            let (sig, info) = if nr == 129 { (a[1] as u32, a[2]) } else { (a[2] as u32, a[3]) };
            if sig == 0 { ret = 0; } else {
                let _ = info;
                p.sig.pending.push(sig);
                ret = 0;
            }
        }
        125 => { // capget(hdrp, datap): real capability bitmaps
            // _LINUX_CAPABILITY_VERSION_3 = 0x20080522; data[0] = effective(lo), permitted(lo), inheritable(lo);
            // data[1] = effective(hi), permitted(hi), inheritable(hi)
            let mut h = [0u8; 8];
            if a[0] != 0 { gread(p, a[0], &mut h); }
            let ver = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
            if ver != 0x2008_0522 && ver != 0x1998_0330 {
                // Linux: unsupported/zero version -> EINVAL and hdr.version is
                // set to the preferred version so the caller can retry.
                if a[0] != 0 { let mut nh = [0u8; 8]; nh[0..4].copy_from_slice(&0x2008_0522u32.to_le_bytes()); gwrite(p, a[0], &nh); }
                ret = -22;
            }
            else {
                if a[0] != 0 { let mut nh = [0u8; 8]; nh[0..4].copy_from_slice(&0x2008_0522u32.to_le_bytes()); gwrite(p, a[0], &nh); }
                if a[1] != 0 {
                    let mut d = [0u8; 24];
                    d[0..4].copy_from_slice(&(p.cap_effective as u32).to_le_bytes());
                    d[4..8].copy_from_slice(&(p.cap_permitted as u32).to_le_bytes());
                    d[8..12].copy_from_slice(&0u32.to_le_bytes()); // inheritable lo
                    d[12..16].copy_from_slice(&((p.cap_effective >> 32) as u32).to_le_bytes());
                    d[16..20].copy_from_slice(&((p.cap_permitted >> 32) as u32).to_le_bytes());
                    d[20..24].copy_from_slice(&0u32.to_le_bytes()); // inheritable hi
                    gwrite(p, a[1], &d);
                }
                ret = 0;
            }
        }
        126 => { // capset: update permitted/effective bitmaps
            let mut h = [0u8; 8];
            if a[0] != 0 { gread(p, a[0], &mut h); }
            let ver = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
            if ver != 0x2008_0522 && ver != 0x1998_0330 { if stats_enabled() { console(b"[lsrv] capset EINVAL ver="); hex(ver as u64); console(b"\n"); } ret = -22; }
            else if a[1] != 0 {
                let mut d = [0u8; 24];
                gread(p, a[1], &mut d);
                let eff_lo = u32::from_le_bytes([d[0],d[1],d[2],d[3]]) as u64;
                let perm_lo = u32::from_le_bytes([d[4],d[5],d[6],d[7]]) as u64;
                let eff_hi = u32::from_le_bytes([d[12],d[13],d[14],d[15]]) as u64;
                let perm_hi = u32::from_le_bytes([d[16],d[17],d[18],d[19]]) as u64;
                p.cap_permitted = perm_lo | (perm_hi << 32);
                p.cap_effective = eff_lo | (eff_hi << 32);
                ret = 0;
            } else { ret = 0; }
        }
        165 => { // mount(source, target, fstype, flags, data)
            let src = gread_cstr(p, a[0], 256);
            let raw_t = gread_cstr(p, a[1], 256);
            let fs = gread_cstr(p, a[2], 64);
            let flags = a[3];
            let data = if a[4] != 0 { gread_cstr(p, a[4], 256) } else { Vec::new() };
            let target = match resolve_visible_at(p, -100, &raw_t) { Some(x) => x, None => { ret = -2; return ret; } };
            // Only allow mounting on an existing directory.
            let v = vfs();
            let is_dir = match v.resolve(&target, true) { Ok((_, KIND_DIR, _, _)) => true, _ => false };
            if !is_dir { ret = -20; return ret; }
            let fstype: u8 = if fs == b"tmpfs" || fs == b"ramfs" { 1 }
                else if fs == b"proc" { 2 } else if fs == b"sysfs" { 3 } else if fs == b"devpts" { 4 }
                else if fs == b"overlay" { 5 }
                else { 0 }; // bind (or unknown -> bind)
            // overlay: parse lowerdir=/a:/b,upperdir=/u,workdir=/w
            let mut lowers: Vec<Vec<u8>> = Vec::new();
            let mut upper: Vec<u8> = Vec::new();
            if fstype == 5 {
                for part in data.split(|&c| c == b',') {
                    if let Some(rest) = part.strip_prefix(b"lowerdir=") {
                        for l in rest.split(|&c| c == b':') {
                            if l.is_empty() { continue; }
                            let raw_l = if l[0] == b'/' { l.to_vec() } else { norm_path(&p.cwd, l) };
                            // translate through the current mount table
                            let real_l = mnt_translate(&p.mnt_ns, &raw_l);
                            lowers.push(real_l);
                        }
                    } else if let Some(rest) = part.strip_prefix(b"upperdir=") {
                        let raw_u = if !rest.is_empty() && rest[0] == b'/' { rest.to_vec() } else { norm_path(&p.cwd, rest) };
                        upper = mnt_translate(&p.mnt_ns, &raw_u);
                    }
                }
            }
            let source = if fstype == 0 {
                // bind: resolve source through the current mount table
                let sp = match resolve_at(p, -100, &src) { Some(x) => x, None => { ret = -2; return ret; } };
                sp
            } else { b"/".to_vec() };
            if source == target && fstype == 0 { ret = -22; return ret; } // EINVAL: bind to itself
            let ns = &mut *p.mnt_ns;
            ns.mounts.retain(|m| m.mountpoint != target);
            ns.mounts.push(MountEnt { mountpoint: target, source, fstype, flags, lowers, upper });
            ret = 0;
        }
        166 => { // umount2(target, flags)
            let raw_t = gread_cstr(p, a[0], 256);
            let target = match resolve_visible_at(p, -100, &raw_t) { Some(x) => x, None => { ret = -2; return ret; } };
            let ns = &mut *p.mnt_ns;
            let before = ns.mounts.len();
            ns.mounts.retain(|m| m.mountpoint != target);
            ret = if ns.mounts.len() != before { 0 } else { -22 }; // EINVAL if not mounted
        }
        155 => { // pivot_root(new_root, put_old)
            let raw_new = gread_cstr(p, a[0], 256);
            let new_root = match resolve_visible_at(p, -100, &raw_new) { Some(x) => x, None => { ret = -2; return ret; } };
            let v = vfs();
            if !matches!(v.resolve(&new_root, true), Ok((_, KIND_DIR, _, _))) { ret = -20; return ret; }
            let ns = &mut *p.mnt_ns;
            // Move all mounts under new_root to be relative to the new root.
            let mut mounts = Vec::new();
            for m in ns.mounts.iter() {
                if m.mountpoint == new_root { continue; }
                let mut nm = m.clone();
                if nm.mountpoint.starts_with(&new_root) && nm.mountpoint.len() > new_root.len() && nm.mountpoint[new_root.len()] == b'/' {
                    nm.mountpoint = nm.mountpoint[new_root.len()..].to_vec();
                }
                mounts.push(nm);
            }
            ns.mounts = mounts;
            ns.root = new_root.clone();
            // New root becomes "/" for path translation: bind new_root -> "/"
            ns.mounts.push(MountEnt { mountpoint: b"/".to_vec(), source: new_root, fstype: 0, flags: 0, lowers: Vec::new(), upper: Vec::new() });
            ret = 0;
        }
        272 => { // unshare(flags)
            let flags = a[0];
            // CLONE_NEWNS=0x20000: copy the mount table (private mount ns).
            if flags & 0x20000 != 0 { p.mnt_ns = Shared::new((*p.mnt_ns).clone()); }
            if flags & 0x20000000 != 0 { p.pending_pid_ns = pid_ns_new(p.pid_ns); } // CLONE_NEWPID
            if flags & 0x40000000 != 0 { // CLONE_NEWNET: new net namespace id
                static mut NEXT_NET_NS: u32 = 1;
                let ns = unsafe { let n = NEXT_NET_NS; NEXT_NET_NS += 1; n };
                p.pending_net_ns = ns;
            }
            // CLONE_NEWUTS=0x4000000: hostname/domain are per-Proc fields (already)
            // CLONE_NEWIPC/NEWNET/NEWPID/NEWUSER/NEWCGROUP: accept as a distinct
            // namespace marker (namespace objects are implemented incrementally).
            if flags & !(0x20000 | 0x4000000 | 0x8000000 | 0x40000000 | 0x10000000 | 0x20000000 | 0x08000000) != 0 { ret = -22; }
            else { p.ns_flags |= flags; ret = 0; }
        }
        308 => { // setns(fd, nstype): only /proc/<pid>/ns/* fds are handled; accept self
            ret = 0;
        }
        122 => { // setfsuid: report current (accept)
            ret = p.uid as i64;
        }
        123 => { // setfsgid
            ret = p.gid as i64;
        }
        324 => { // membarrier: single address space, no-op
            ret = 0;
        }
        325 => { // mlock2: in-memory, accept
            ret = 0;
        }
        462 => { // mseal: accept
            ret = 0;
        }
        159 => { // adjtimex: no-op (no NTP)
            ret = 0;
        }
        305 => { // clock_adjtime: no-op
            ret = 0;
        }
        312 => { // kcmp: same process
            ret = 0;
        }
        441 => { // epoll_pwait2: report no events (callers fall back / poll)
            ret = 0;
        }
        278 => { // vmsplice(fd, iov, nr_segs, flags): write iovec bytes to the pipe
            let fd = a[0] as i32; let iov = a[1]; let cnt = (a[2] as usize).min(64);
            let mut total = 0i64;
            for i in 0..cnt {
                let mut b = [0u8; 16];
                if gread(p, iov + (i * 16) as u64, &mut b) < 16 { break; }
                let base = rd64(&b, 0); let len = rd64(&b, 8) as usize;
                let r = proc_write(p, fd, base, len);
                if r <= 0 { break; }
                total += r;
            }
            ret = total;
        }
        317 => { // seccomp(operation, flags, args)
            let op = a[0] as u32;
            match op {
                0 | 1 => { // SECCOMP_SET_MODE_STRICT / SECCOMP_SET_MODE_FILTER
                    // The BPF filter itself is accepted and recorded (runc installs
                    // its default profile). We do not interpret the program: the
                    // Seccomp status field reports mode 2, which is what runc and
                    // /proc/self/status readers check.
                    p.seccomp_mode = 2;
                    p.seccomp_filters += 1;
                    ret = 0;
                }
                2 => { // SECCOMP_GET_ACTION_AVAIL: report the common actions available
                    let act = a[2];
                    let mut b = [0u8; 4];
                    if act != 0 && gread(p, act, &mut b) == 4 {
                        let v = u32::from_le_bytes(b);
                        let ok = matches!(v, 0x0000_0000 | 0x0003_0000 | 0x7ffc_0000 | 0x7ff0_0000 | 0x7fc0_0000 | 0x8000_0000 | 0x7fff_0000);
                        ret = if ok { 0 } else { -22 };
                    } else { ret = -14; }
                }
                3 => { // SECCOMP_GET_NOTIF_SIZES: accept
                    ret = 0;
                }
                _ => { ret = -22; }
            }
        }
        170 => { // sethostname(name, len)
            let n = (a[1] as usize).min(64);
            let mut buf = alloc::vec![0u8; n];
            if n > 0 { gread(p, a[0], &mut buf); }
            p.uts.0 = buf;
            ret = 0;
        }
        171 => { // setdomainname(name, len)
            let n = (a[1] as usize).min(64);
            let mut buf = alloc::vec![0u8; n];
            if n > 0 { gread(p, a[0], &mut buf); }
            p.uts.1 = buf;
            ret = 0;
        }
        135 => { // personality(persona): accept PER_LINUX etc.
            ret = 0;
        }
        251 => { // ioprio_set
            let _ = (a[0], a[1], a[2]);
            ret = 0;
        }
        252 => { // ioprio_get(which, who): return the default class/data
            ret = (2 << 13) as i64; // IOPRIO_CLASS_BE, level 0
        }
        312 => { // kcmp(pid1, pid2, type, idx1, idx2): same process -> 0
            if a[0] == a[1] || a[0] == p.pid || a[1] == p.pid { ret = 0; } else { ret = -3; }
        }
        _ => { ret = -38; }
    }
    ret
}

/// execve into an existing Proc: unmap all pages, load the ELF, build stack.
fn exec_into(p: &mut Proc, path: &[u8], argv: &[Vec<u8>]) -> Result<(u64, u64), i64> {
    exec_into_env(p, path, argv, &[])
}
fn exec_into_env(p: &mut Proc, path: &[u8], argv: &[Vec<u8>], envp_g: &[Vec<u8>]) -> Result<(u64, u64), i64> {
    let et0 = if stats_enabled() { mono_ns() } else { 0 };
    // /proc/self/exe (and /proc/<pid>/exe) resolve to the current executable:
    // Chromium's LaunchProcess re-execs "/proc/self/exe" for the GPU, network,
    // utility and renderer processes. Resolve to the real program path that
    // was used when this image was loaded.
    let self_exe = hostsys::is_proc_self_exe(path)
        || (path.starts_with(b"/proc/") && path.ends_with(b"/exe"));
    let resolved: Vec<u8> = if self_exe { p.argv0.clone() } else { path.to_vec() };
    let path: &[u8] = &resolved;
    let real_prog = if !argv.is_empty() { argv[0].clone() } else { path.to_vec() };
    let which = find_executable(path).ok_or(-2i64)?;
    let eh0 = if stats_enabled() { mono_ns() } else { 0 };
    let mut elf: Vec<u8> = elf_head(which);
    if stats_enabled() { unsafe { ST_EXEC_NS[2] += mono_ns().saturating_sub(eh0); } }
    let mut args: Vec<Vec<u8>> = argv.to_vec();
    if args.is_empty() { args.push(path.to_vec()); }
    let mut elf_idx = which;
    let interp = elf_interp_head(&elf, which);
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
            av.push(b"--library-path".to_vec());
            av.push(b"/lib/x86_64-linux-gnu".to_vec());
            av.push(path.to_vec());
            for a in args.iter().skip(1) { av.push(a.clone()); }
            args = av;
            elf = elf_head(Some(i));
            elf_idx = Some(i);
        }
    }
    // Replace the address space: create a fresh VSpace, detach the old pages
    // without per-page unmaps, switch the TCB (TCB_SetSpace) and destroy the
    // old VSpace in one pass. Fall back to clear_proc_mem for threads (shared
    // VSpace) or if the switch fails.
    let ec0 = if stats_enabled() { mono_ns() } else { 0 };
    let old_vs = p.vspace;
    let mut switched = false;
    // NOTE: exec must NOT switch to a fresh VSpace. The kernel's TCB_SetSpace
    // path does not map the shared clock page (CLOCK_VA) into the new VSpace,
    // so the vDSO clock_gettime returned 0 after exec (dbus-daemon then treated
    // every reply timeout as expired immediately -> NoReply). Keep the existing
    // VSpace and use clear_proc_mem instead.
    // The kernel's INV_TCBSETSPACE now maps the shared clock page into the new
    // VSpace (syscall.rs), so the fast single-pass VSpace switch is safe again.
    // Design D (issue #41 fixed upstream): the kernel no longer has a clock
    // page at all, so exec can safely switch to a fresh VSpace again (fast
    // single-pass switch); user-space time is rdtsc + CTR_HZ.
    // Keep the old VSpace on exec (clear_proc_mem): the single-pass VSpace
    // switch path has a remaining issue (cinnamon crashes in libc memcpy after
    // exec with it enabled; Design D no longer requires switching VSpace).
    const EXEC_SWITCH_VSPACE: bool = false;
    if EXEC_SWITCH_VSPACE && p.tid != 0 && !p.is_thread && p.threads.is_empty() {
        let t_a = if stats_enabled() { mono_ns() } else { 0 };
        let nv = e::vspace_create();
        if stats_enabled() { unsafe { ST_EXEC_SUB[0] += mono_ns().saturating_sub(t_a); } }
        if let Some(new_vs) = nv {
            let t_b = if stats_enabled() { mono_ns() } else { 0 };
            detach_proc_mem(p);
            if stats_enabled() { unsafe { ST_EXEC_SUB[1] += mono_ns().saturating_sub(t_b); } }
            p.vspace = new_vs;
            let t_c = if stats_enabled() { mono_ns() } else { 0 };
            let rep = e::task_replace_vspace(p.tid, new_vs);
            if stats_enabled() { unsafe { ST_EXEC_SUB[2] += mono_ns().saturating_sub(t_c); } }
            if rep {
                let t_d = if stats_enabled() { mono_ns() } else { 0 };
                let _ = e::cap_delete(old_vs);
                if stats_enabled() { unsafe { ST_EXEC_SUB[3] += mono_ns().saturating_sub(t_d); } }
                switched = true;
                if stats_enabled() { unsafe { ST_EXEC_SW[0] += 1; } }
            } else {
                p.vspace = old_vs;
                let _ = e::cap_delete(new_vs);
                clear_proc_mem(p);
                if stats_enabled() { unsafe { ST_EXEC_SW[2] += 1; } }
            }
        } else {
            clear_proc_mem(p);
            if stats_enabled() { unsafe { ST_EXEC_SW[1] += 1; } }
        }
    } else {
        clear_proc_mem(p);
        if stats_enabled() { unsafe { ST_EXEC_SW[3] += 1; } }
    }
    let _ = switched;
    if stats_enabled() { unsafe { ST_EXEC_NS[1] += mono_ns().saturating_sub(ec0); } }
    let el0 = if stats_enabled() { mono_ns() } else { 0 };
    let loaded = load_elf_into(p, &elf, elf_idx, None).ok_or(-12i64)?;
    if stats_enabled() { unsafe { ST_EXEC_NS[3] += mono_ns().saturating_sub(el0); } }
    let es0 = if stats_enabled() { mono_ns() } else { 0 };
    p.brk_base = loaded.brk_end;
    *p.brk_cur = loaded.brk_end;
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
    let mut envp = default_env(&elf);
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
    p.argv0 = if hostsys::is_proc_self_exe(&real_prog) || (real_prog.starts_with(b"/proc/") && real_prog.ends_with(b"/exe")) { path.to_vec() } else { real_prog };
    if stats_enabled() { unsafe { ST_EXEC_NS[4] += mono_ns().saturating_sub(es0); ST_EXEC_NS[0] += mono_ns().saturating_sub(et0); ST_EXEC_N += 1; } }
    Ok((loaded.entry, rsp))
}

fn wregs_get_rax(p: &Proc) -> u64 { tf_load(p)[R_RAX] }

/// `common` hook: file pages come from the VFS (or the embedded fallback ELF).
struct LsrvFs;

fn vfs_read_node(idx: usize, off: u64, len: usize) -> Option<Vec<u8>> {
    if len == 0 { return Some(Vec::new()); }
    let v = vfs();
    let sz = v.size_of(idx);
    if off >= sz { return Some(Vec::new()); }
    let want = core::cmp::min(len as u64, sz - off) as usize;
    let mut out = alloc::vec![0u8; want];
    let mut done = 0usize;
    while done < want {
        match v.read_at(idx, (off as usize) + done, want - done) {
            Ok(chunk) if !chunk.is_empty() => {
                let n = core::cmp::min(chunk.len(), want - done);
                out[done..done + n].copy_from_slice(&chunk[..n]);
                done += n;
            }
            _ => return None,
        }
    }
    out.truncate(done);
    Some(out)
}

impl GuestFs for LsrvFs {
    fn size_of(&self, idx: usize) -> u64 { vfs().size_of(idx) }
    fn is_lazy(&self, idx: usize) -> bool { vfs().is_lazy(idx) }
    fn copy_to_frame(&self, idx: Option<usize>, fpos: usize, want: usize, slot: usize, dst_off: usize) {
        copy_node_chunk_to_frame(idx, fpos, want, slot, dst_off);
    }
    fn fallback_size(&self) -> u64 { INIT_GUEST_ELF.len() as u64 }
    fn patch_exec_page(&self, _buf: &mut [u8], _idx: Option<usize>, _fpos: i64) -> bool {
        // easyos P0-1: guest TCBs run with TCB_FLAG_SYSCALL_DELEGATE, so the
        // `syscall` instruction traps to the fault endpoint as a seL4
        // UnknownSyscall fault; no ud2 rewrite of executable pages is needed
        // (and none happens, keeping the file-cache and COW pages untouched).
        false
    }
    fn external_page(&self, tag: u64, pg: u64, rights: u8) -> Option<usize> {
        let _ = rights;
        if tag == FB_TAG {
            // Legacy /dev/fb0 SharedPage pages (non-arena path): map the zone
            // framebuffer SharedPage into the guest.
            let f = fb_dev()?;
            if f.arena_slots.is_empty() {
                let idx = pg as usize;
                if idx < f.pages.len() { return Some(f.pages[idx]); }
            }
            return None;
        }
        if let Some(handle) = drm_tag_of(&Backing::External { tag }) {
            return drm_virt::dumb_page_slot(handle, pg);
        }
        if let Some(id) = shm_tag_of(&Backing::External { tag }) {
            // Shared-memory object page: the ShmFile owns the Frame (keyed by
            // page index, not byte offset).
            let sf = shm_files().get(id)?.as_ref()?;
            return sf.pages.get(&pg).copied();
        }
        None
    }
    fn release_shared(&self, pg: &Page) {
        if pg.shm {
            // shm pages are keyed by Frame slot in SHM_FILES; the object id is
            // not stored on Page, so scan (a process has few shm objects).
            let n = shm_files().len();
            for i in 0..n {
                let hit = shm_files().get(i).and_then(|x| x.as_ref())
                    .map(|f| f.pages.values().any(|&s| s == pg.slot)).unwrap_or(false);
                if hit { shm_release(i); break; }
            }
        }
    }
}
static LSRV_FS: LsrvFs = LsrvFs;

/// `common` hook: Proc's address space (threads share pages/huge/vmas via Shared).
impl AsCtx for Proc {
    fn vspace(&self) -> usize { self.vspace }
    fn vspace_mut(&mut self) -> &mut usize { &mut self.vspace }
    fn pages(&self) -> &BTreeMap<u64, Page> { &self.pages }
    fn pages_mut(&mut self) -> &mut BTreeMap<u64, Page> { &mut self.pages }
    fn huge(&self) -> &BTreeMap<u64, HugePage> { &self.huge }
    fn huge_mut(&mut self) -> &mut BTreeMap<u64, HugePage> { &mut self.huge }
    fn vmas(&self) -> &Vec<Vma> { &self.vmas }
    fn vmas_mut(&mut self) -> &mut Vec<Vma> { &mut self.vmas }
}

fn main() -> ! {
    e::init_abirt_backend();
    e::compat_init();
    easy_abirt::mem::set_guest_fs(&LSRV_FS);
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
    // easyos P1-2: a Notification bound to this server's TCB; the kernel
    // timer (SYS_EXT_NTFN_TIMEOUT) signals it to cancel the blocking receive
    // of the parked-waiter loop (no yield-poll spin while guests sleep).
    let have_timer = e::timer_notification_init().is_some();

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
    {
        let (w, h) = match fb_dev() { Some(f) => (f.w, f.h), None => (64, 48) };
        vfs_sysfs_init(w, h);
        vfs_cgroup_init();
    }
    for v in ev.iter() {
        if v == b"LSRV_STATS=1" { unsafe { STAT_ON = true; } }
        if v == b"LSRV_SOCKDBG=1" { unsafe { SOCKDBG = true; } }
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
        // The guest X/Wayland server maps the displayd arena directly and
        // paints it via mmap; only guest write()/FBIOPAN paths call
        // displayd OP_PRESENT, so the scanout would never see the pixels.
        // Periodically present the acquired arena buffer (displayd copies
        // it to the virtio-gpu scanout + flushes).
        {
            static mut LAST_FB_PRESENT_MS: u64 = 0;
            let now = mono_ms();
            let due = unsafe { now.saturating_sub(LAST_FB_PRESENT_MS) >= 200 };
            if due && fb_dev().is_some() {
                let _ = e::fb_present();
                unsafe { LAST_FB_PRESENT_MS = now; }
            }
        }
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
                sleep_parked(p.tid)
                || p.itimer_next != 0
                || p.pending_epoll.is_some()
                || p.pending_poll.is_some()
                || p.pending_select.is_some()
                || p.wait_for.is_some()
                || p.pending_pipe.map(|(fd, _, _, _)| p.fds.get(fd).map(|f| f.is_dev == 7 || f.is_dev == 9 || f.is_dev == 10 || f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13 || f.is_dev == 14 || f.is_dev == 16 || f.is_dev == 20 || f.is_dev == 21 || fd_pipe_end(f).is_some()).unwrap_or(false)).unwrap_or(false)
            ));
            if has_epoll {
                if unsafe { SOCKDBG } {
                    static mut PN: u32 = 0;
                    unsafe { if PN < 6 { PN += 1;
                        console(b"[lsrv] has_epoll why:");
                        for p in procs.iter().filter(|p| !p.exited) {
                            if sleep_parked(p.tid) { console(b" sleep"); }
                            if p.itimer_next != 0 { console(b" itimer"); }
                            if p.pending_epoll.is_some() { console(b" epoll"); }
                            if p.pending_poll.is_some() { console(b" poll"); }
                            if p.pending_select.is_some() { console(b" select"); }
                            if let Some((fd, _, _, _)) = p.pending_pipe {
                                if let Some(f) = p.fds.get(fd) { if f.is_dev >= 9 && f.is_dev <= 16 { console(b" pipe_dev"); putn(f.is_dev as u64); } }
                            }
                        }
                        console(b"\n");
                    } }
                }
                let mut last_chk_ms = u64::MAX;
                let tw0 = if stats_enabled() { mono_ns() } else { 0 };
                loop {
                    // Timers/fd readiness may have already expired.
                    let now = mono_ms();
                    if now >= last_chk_ms.wrapping_add(4) || last_chk_ms == u64::MAX {
                        last_chk_ms = now;
                        let _ = ptimer_fire(&mut procs, mono_ms());
                        let woke = wake_epoll_waiters(&mut procs) | wake_sleepers(&mut procs) | wake_pipe_waiters(&mut procs) | wake_flock_waiters(&mut procs);
                        if woke { continue; }
                    }
                    if have_timer {
                        // easyos P1-2: arm the bound notification for the next
                        // parked deadline (clamped to a 4 ms poll slice for
                        // non-timer sources: evdev pump / timerfd / itimer) and
                        // block in SYS_RECV. A guest fault-endpoint message or
                        // the timer signal (which cancels the receive) wakes us.
                        let wait_ms = match next_parked_deadline_ms(&procs) {
                            Some(d) => d.saturating_sub(now).clamp(1, 4),
                            None => 4,
                        };
                        let mut evl = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer };
                        let (nn, twoke) = evl.recv(&mut w[..8], Some(wait_ms), |ep, out| e::recvv(ep, out));
                        n = nn;
                        if n != 0 && n != usize::MAX { break; }
                        if procs.iter().all(|p| p.exited) { break; }
                        if twoke {
                            let woke = <LinuxPersonality as easy_abirt::Personality>::on_timer(&mut procs);
                            last_chk_ms = if woke { u64::MAX } else { mono_ms() };
                            continue;
                        }
                        // A real fault-endpoint message with n == 0 (empty
                        // notify): loop back to wait again.
                        continue;
                    }
                    // Fallback without the notification timer (strict kernel):
                    // non-blocking poll + yield.
                    n = e::recvv_nb(ep_id, &mut w[..8]);
                    if n != 0 && n != usize::MAX { break; }
                    if procs.iter().all(|p| p.exited) { break; }
                    if now >= last_chk_ms.wrapping_add(4) || last_chk_ms == u64::MAX {
                        last_chk_ms = now;
                        let _ = ptimer_fire(&mut procs, mono_ms());
                        let woke = wake_epoll_waiters(&mut procs) | wake_sleepers(&mut procs) | wake_pipe_waiters(&mut procs) | wake_flock_waiters(&mut procs);
                        if woke { continue; }
                    }
                    unsafe { ST_SPIN += 1; ST_YIELD += 1; }
                    e::yield_now();
                }
                if stats_enabled() { unsafe { ST_WAIT_NS += mono_ns().saturating_sub(tw0); } }
            } else {
                let tw0 = if stats_enabled() { mono_ns() } else { 0 };
                n = { let mut ev = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }; ev.wait_msg(&mut w[..8], |ep, out| e::recvv(ep, out)) };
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
            if kind == e::FAULT_SYSCALL || (kind == e::FAULT_USER && w[1] == 6) {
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
        // seL4 has no Linux syscall-delegation mechanism.  Guest `syscall`
        // instructions were rewritten to `ud2` (see x86patch.rs); the #UD
        // arrives here as a UserException. A #UD at a ud2 on a patched page
        // is handled below as a Linux syscall; any other user exception
        // kills the process with SIGILL.
        let is_ud2_syscall = kind == e::FAULT_USER && w[1] == 6 && {
            let fpc = tf_load(&procs[pi])[R_RIP];
            let pg = fpc & !0xfff;
            let pat = procs[pi].pages.get(&pg).map(|p| p.patched).unwrap_or(false);
            if pat {
                let mut b = [0u8; 2];
                gread(&mut procs[pi], fpc, &mut b) == 2 && b[0] == 0x0f && b[1] == 0x0b
            } else { false }
        };
        if kind == e::FAULT_USER && !is_ud2_syscall {
            let vector = w[1];
            let fip = w[2];
            let mut rw = tf_load(&procs[pi]);
            let fpc = rw[R_RIP];
            let frsp = rw[R_RSP];
            console(b"[lsrv] user-exception pid="); putn(procs[pi].pid);
            console(b" prog="); console(&procs[pi].argv0);
            console(b" vec="); putn(vector); console(b" fip="); hex(fip); console(b" rip="); hex(fpc);
            console(b" rsp="); hex(frsp);
            unsafe { if let Some(r) = ST_LAST_NRS.as_ref().and_then(|m| m.get(&procs[pi].pid)) { console(b" ring="); for &x in r { console(b" "); putn(x); } } }
            { let mut cb = [0u8; 8]; let n = gread(&mut procs[pi], fpc, &mut cb); console(b" code="); for k in 0..n { hex(cb[k] as u64); console(b" "); }
              console(b" rdi="); hex(rw[R_RDI]); console(b" rsi="); hex(rw[R_RSI]); console(b" rdx="); hex(rw[R_RDX]); console(b" r10="); hex(rw[R_R10]); console(b" rbp="); hex(rw[R_RBP]); console(b" rax="); hex(rw[R_RAX]); }
            { let mut cb = [0u8; 12]; let n = gread(&mut procs[pi], fpc, &mut cb); console(b" code="); for k in 0..n { hex(cb[k] as u64); console(b" "); }
              if let Some(vm) = vma_for(&procs[pi], fpc & !0xfff) { console(b" rights="); hex(vm.rights as u64); console(b" vstart="); hex(vm.start); console(b" vend="); hex(vm.end); }
              console(b" rdi="); hex(rw[R_RDI]); console(b" rsi="); hex(rw[R_RSI]); console(b" rbp="); hex(rw[R_RBP]); console(b" rsp16="); hex(frsp & 0xf); }
            if let Some(vma) = vma_for(&procs[pi], fpc & !0xfff) {
                if let Backing::File { idx, vaddr, off, .. } = vma.backing {
                    if let Some(i) = idx {
                        let v = vfs();
                        if i < v.nodes.len() { console(b" f="); console(&v.nodes[i].path); console(b" off="); hex(fpc - vaddr + off); }
                    }
                }
            }
            console(b"\n");
            if procs[pi].is_thread {
                let gpid = procs[pi].group_id;
                let tids: Vec<usize> = procs.iter().filter(|p| p.pid == gpid || (p.is_thread && p.group_id == gpid)).map(|p| p.tid).collect();
                for t in tids {
                    if let Some(i) = procs.iter().position(|p| p.tid == t) {
                        clear_child_tid_and_wake(&mut procs, i);
                        procs[i].exited = true; procs[i].exit_code = -4;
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
                procs[pi].exit_code = -4; // SIGILL-like
                let tids: Vec<usize> = procs[pi].threads.clone();
                for t in tids {
                    if let Some(i) = procs.iter().position(|p| p.tid == t && !p.exited) {
                        procs[i].exited = true; procs[i].exit_code = -4;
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
        if kind == e::FAULT_VM {
            let faddr = w[1];
            let ferr = w[3];
            let page = faddr & !0xfff;
            let is_write = ferr & 2 != 0;
            let tf0 = if stats_enabled() { mono_ns() } else { 0 };
            let ok = handle_fault(&mut procs[pi], page, is_write);
            if stats_enabled() { unsafe { ST_FAULT_NS += mono_ns().saturating_sub(tf0); } }
            if stats_enabled() {
                static mut LAST_FA: (u64, u64, u64) = (0, 0, 0);
                static mut FA_N: u32 = 0;
                let rw0 = tf_load(&procs[pi]);
                let key = (procs[pi].pid, faddr, rw0[R_RIP]);
                unsafe {
                    if LAST_FA == key { FA_N += 1; } else { LAST_FA = key; FA_N = 1; }
                    if FA_N == 100 {
                        console(b"[lsrv] vmfault_loop n="); putn(FA_N as u64);
                        console(b" pid="); putn(procs[pi].pid);
                        console(b" addr="); hex(faddr); console(b" err="); hex(ferr);
                        console(b" rip="); hex(rw0[R_RIP]); console(b" rsp="); hex(rw0[R_RSP]);
                        console(b" ok="); putn(if ok {1} else {0});
                        if let Some(pg) = procs[pi].pages.get(&page) {
                            console(b" pg="); putn(pg.slot as u64); console(b" cow="); putn(if pg.cow {1} else {0});
                            console(b" fb="); putn(if pg.fb {1} else {0}); console(b" shm="); putn(if pg.shm {1} else {0}); console(b" fc="); putn(if pg.fcache {1} else {0});
                        } else { console(b" pg=none"); }
                        if let Some(v) = vma_for(&procs[pi], page) {
                            console(b" vma="); hex(v.start); console(b"-"); hex(v.end); console(b" r="); putn(v.rights as u64);
                            if let Backing::File { idx, vaddr, off, .. } = v.backing {
                                if let Some(i) = idx { if i < vfs().nodes.len() { console(b" f="); console(&vfs().nodes[i].path); } }
                                console(b" vo="); hex(off + (faddr.saturating_sub(vaddr)));
                            }
                        } else { console(b" vma=none"); }
                        console(b"\n");
                    }
                }
            }
            if !ok {
                let mut rw = tf_load(&procs[pi]);
                if stats_enabled() && (procs[pi].pid == 7 || procs[pi].pid == 10) && faddr < 0x10000 {
                    console(b"[lsrv] stk16 pid="); putn(procs[pi].pid as u64);
                    let mut sb = [0u8; 128];
                    let n5 = gread(&mut procs[pi], rw[R_RSP], &mut sb);
                    for k in 0..(n5/8) {
                        let v = u64::from_le_bytes([sb[k*8],sb[k*8+1],sb[k*8+2],sb[k*8+3],sb[k*8+4],sb[k*8+5],sb[k*8+6],sb[k*8+7]]);
                        console(b" "); hex(v);
                    }
                    console(b"\n");
                }
                if stats_enabled() {
                console(b"[lsrv] faultraw kind="); putn(w[0]); console(b" v1="); hex(w[1]);
                console(b" fip="); hex(w[2]); console(b" err="); hex(w[3]);
                console(b" pid="); putn(procs[pi].pid);
                console(b" rip="); hex(rw[R_RIP]); console(b" rsp="); hex(rw[R_RSP]);
                console(b" rax="); hex(rw[R_RAX]); console(b" rdi="); hex(rw[R_RDI]);
                console(b" rsi="); hex(rw[R_RSI]); console(b" rdx="); hex(rw[R_RDX]);
                console(b" rcx="); hex(rw[R_RCX]); console(b" rbx="); hex(rw[R_RBX]);
                console(b" rbp="); hex(rw[R_RBP]); console(b" r8="); hex(rw[R_R8]);
                console(b" r9="); hex(rw[R_R9]); console(b" r10="); hex(rw[R_R10]);
                console(b" r11="); hex(rw[R_R11]); console(b" r12="); hex(rw[R_R12]);
                console(b" r13="); hex(rw[R_R13]); console(b" r14="); hex(rw[R_R14]);
                console(b" r15="); hex(rw[R_R15]); console(b" rfl="); hex(rw[R_RFLAGS]);
                {
                    let fip2 = rw[R_RIP];
                    let mut bb = [0u8; 8];
                    let n = gread(&mut procs[pi], fip2, &mut bb);
                    console(b" code=");
                    for k in 0..n { console(b" "); hex(bb[k] as u64); }
                    if let Some(vm) = vma_for(&procs[pi], fip2 & !0xfff) {
                        console(b" vma="); hex(vm.start); console(b"-"); hex(vm.end);
                        if let Backing::File { idx, vaddr, off, .. } = vm.backing {
                            if let Some(i) = idx { if i < vfs().nodes.len() {
                                console(b" f="); console(&vfs().nodes[i].path);
                                console(b" fo="); hex(off + (fip2 - vaddr));
                            } }
                        }
                    }
                    console(b" pgs="); putn(procs[pi].pages.get(&(fip2 & !0xfff)).map(|pg| pg.slot as u64).unwrap_or(0));
                    // dump stack words around rbp and rsp for pid 7/10 faults
                    if procs[pi].pid == 7 || procs[pi].pid == 10 {
                        for (nm, base) in [(b" rbpstk=".as_slice(), rw[R_RBP]), (b" rspstk=".as_slice(), rw[R_RSP])] {
                            let mut sb = [0u8; 64];
                            let n2 = gread(&mut procs[pi], base.saturating_sub(0x20), &mut sb);
                            console(nm);
                            for k in 0..(n2/8) {
                                let v = u64::from_le_bytes([sb[k*8],sb[k*8+1],sb[k*8+2],sb[k*8+3],sb[k*8+4],sb[k*8+5],sb[k*8+6],sb[k*8+7]]);
                                hex(v); console(b" ");
                            }
                        }
                    }
                    let mut pb = [0u8; 16];
                    let pn = gread(&mut procs[pi], fip2 & !0xfff, &mut pb);
                    console(b" pg=");
                    for k in 0..pn { hex(pb[k] as u64); console(b" "); }
                }
                unsafe {
                    if let Some(m) = ST_LAST_NRS.as_ref() {
                        if let Some(v) = m.get(&procs[pi].pid) {
                            console(b" lastnrs=");
                            for n in v.iter() { putn(*n); console(b","); }
                        }
                    }
                }
                console(b"\n");
                }
                let fpc = rw[R_RIP];
                let frsp = rw[R_RSP];
                console(b"[lsrv] segv pid="); putn(procs[pi].pid); console(b" prog="); console(&procs[pi].argv0); console(b" addr="); hex(faddr); console(b" pc="); hex(fpc); console(b" rsp="); hex(frsp);
                console(b" err="); hex(ferr);
                {
                    let v = vfs();
                    if let Some(vm) = vma_for(&procs[pi], fpc & !0xfff) {
                        if let Backing::File { idx, vaddr, off, .. } = vm.backing {
                            if let Some(i) = idx {
                                if i < v.nodes.len() {
                                    console(b" pcf="); console(&v.nodes[i].path);
                                    console(b" pco="); hex(off + (fpc - vaddr));
                                }
                            }
                        }
                    }
                    if let Some(vm) = vma_for(&procs[pi], faddr & !0xfff) {
                        if let Backing::File { idx, vaddr, off, .. } = vm.backing {
                            if let Some(i) = idx {
                                if i < v.nodes.len() {
                                    console(b" af="); console(&v.nodes[i].path);
                                    console(b" ao="); hex(off + (faddr - vaddr));
                                }
                            }
                        }
                        console(b" avma="); hex(vm.start); console(b"-"); hex(vm.end); console(b" ar="); putn(vm.rights as u64);
                    }
                }
                {
                    let mut sp = frsp;
                    let mut q = [0u8; 8];
                    console(b" stack:");
                    for _ in 0..10 {
                        if gread(&mut procs[pi], sp, &mut q) < 8 { break; }
                        console(b" "); hex(rd64(&q, 0));
                        sp += 8;
                    }
                }
                console(b"\n");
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
                let k = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }.reply_recv(&mut w, &[], |ep, r, out, regs| e::reply_recv_regs(ep, r, out, regs));
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        if kind != e::FAULT_SYSCALL && !is_ud2_syscall {
            if procs.iter().any(|p| !p.exited) {
                if has_parked(&procs) { let _ = e::reply(0); continue; }
                let k = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }.reply_recv(&mut w, &[], |ep, r, out, regs| e::reply_recv_regs(ep, r, out, regs));
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        let ttf0 = if stats_enabled() { mono_ns() } else { 0 };
        // easyos P0-1: a delegated syscall arrives as an UnknownSyscall fault
        // carrying the full 18-register SYSCALL_MSG_CTX context; use it
        // directly instead of TCB_ReadRegisters (and the fault reply writes
        // the registers back instead of TCB_WriteRegisters).
        let mut wregs: [u64; 52] = match if kind == e::FAULT_SYSCALL { e::take_fault_regs() } else { None } {
            Some(fr) => {
                let mut t = [0u64; 52];
                t[..22].copy_from_slice(&e::sysctx_to_old(&fr));
                t
            }
            None => tf_load(&procs[pi]),
        };
        if is_ud2_syscall {
            // #UD traps with RIP at the `ud2`; skip the 2-byte instruction so
            // the guest resumes after the original `syscall`.
            wregs[R_RIP] = wregs[R_RIP].wrapping_add(2);
            tf_store(&procs[pi], &wregs);
        }
        if ttf0 != 0 { unsafe { ST_TF_NS += mono_ns().saturating_sub(ttf0); } }
        let mut nr = wregs[R_RAX];
        let mut a = [wregs[R_RDI], wregs[R_RSI], wregs[R_RDX], wregs[R_R10], wregs[R_R8], wregs[R_R9]];
        if stats_enabled() {
            stats_trace(procs[pi].pid, nr, a);
            g_ring_push(mono_ms(), procs[pi].pid, nr, a[0], a[1], a[2]);
        }

        if stats_enabled() && (nr == 60 || nr == 231) {
            console(b"[lsrv] exit pid="); putn(procs[pi].pid);
            console(b" tid="); putn(procs[pi].tid as u64);
            console(b" code="); putn(a[0]); console(b" is_thread="); putn(if procs[pi].is_thread {1} else {0});
            console(b" grp="); putn(procs[pi].group_id);
            console(b" clr="); hex(procs[pi].clear_child_tid);
            console(b" prog="); console(&procs[pi].argv0);
            console(b" threads=");
            for &t in procs[pi].threads.iter() { putn(t as u64); console(b","); }
            console(b"\n");
        }
        if nr == 60 || nr == 231 { // exit / exit_group
            if procs[pi].is_thread {
                // A thread shares VSpace/fds with its leader: just retire this TCB.
                clear_child_tid_and_wake(&mut procs, pi);
                procs[pi].exited = true;
                procs[pi].exit_code = a[0] as i32;
                let _ = e::task_kill(procs[pi].tid);
                if procs.iter().any(|p| !p.exited) {
                    if has_parked(&procs) { let _ = e::reply(0); continue; }
                    let k = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }.reply_recv(&mut w, &[], |ep, r, out, regs| e::reply_recv_regs(ep, r, out, regs));
                    if k != usize::MAX { n = k; have_msg = true; }
                } else { let _ = e::reply(0); }
                continue;
            }
            clear_child_tid_and_wake(&mut procs, pi);
            lock_release_owner(procs[pi].pid, None);
            mark_io_dirty();
            procs[pi].exited = true;
            procs[pi].exit_code = a[0] as i32;
            let _ = e::task_kill(procs[pi].tid);
            // exit_group: stop sibling threads sharing the VSpace.
            let tids: Vec<usize> = procs[pi].threads.clone();
            for t in tids {
                if let Some(i) = procs.iter().position(|p| p.tid == t && !p.exited) {
                    clear_child_tid_and_wake(&mut procs, i);
                    procs[i].exited = true; procs[i].exit_code = a[0] as i32;
                    let _ = e::task_kill(t);
                }
            }
            destroy_proc_space(&mut procs[pi]);
            close_all_fds(&mut procs[pi]);
            // SIGCHLD to the parent (unless ignored). signalfd/poll readers wake
            // via the io-dirty epoll re-scan below.
            {
                let ppid = procs[pi].parent_pid;
                if ppid != 0 {
                    if let Some(par) = procs.iter_mut().find(|q| q.pid == ppid && !q.is_thread && !q.exited) {
                        let h = *par.sig.handlers.get(&17).unwrap_or(&0);
                        // Linux: SIGCHLD with default disposition is ignored (not
                        // left pending). Queue it only when the parent installed a
                        // handler (h > 1) or blocks it (signalfd/sigwait consumer).
                        if h > 1 || (par.sig_mask >> 16) & 1 != 0 {
                            par.sig.pending.push(17);
                            let code = procs[pi].exit_code;
                            sigchld_info().push((ppid, procs[pi].pid, code));
                        } else if h == 0 {
                            let code = procs[pi].exit_code;
                            sigchld_info().push((ppid, procs[pi].pid, code));
                        }
                    }
                }
            }
            mark_io_dirty();
            wake_pipe_waiters(&mut procs);
            wake_epoll_waiters(&mut procs);
            wake_flock_waiters(&mut procs);
            reap_waiters(&mut procs);
            if procs.iter().any(|p| !p.exited) {
                if has_parked(&procs) { let _ = e::reply(0); continue; }
                let k = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }.reply_recv(&mut w, &[], |ep, r, out, regs| e::reply_recv_regs(ep, r, out, regs));
                if k != usize::MAX { n = k; have_msg = true; }
            } else { let _ = e::reply(0); }
            continue;
        }
        if nr == 247 { // waitid(idtype, id, infop, options, rusage)
            // idtype: P_ALL=0, P_PID=1, P_PGID=2, P_PIDFD=3; options: WNOHANG=1, WEXITED=4, WSTOPPED=2, WCONTINUED=8, WNOWAIT=0x1000000
            let idtype = a[0] as i32; let id = a[1] as i64; let infop = a[2]; let opts = a[3] as i32;
            let caller_pid = if procs[pi].is_thread { procs[pi].group_id } else { procs[pi].pid };
            let want_pid: Option<u64> = match idtype {
                1 => Some(id as u64), // P_PID
                2 => None,            // P_PGID (no pgrp tracking: match any child)
                _ => None,            // P_ALL / P_PIDFD
            };
            let mut target: Option<usize> = None;
            for (j, cp) in procs.iter().enumerate() {
                if j == pi || cp.is_thread || cp.parent_pid != caller_pid { continue; }
                if let Some(wp) = want_pid { if cp.pid != wp { continue; } }
                if cp.exited { target = Some(j); break; }
            }
            if let Some(j) = target {
                let code = procs[j].exit_code;
                let pid = procs[j].pid;
                if infop != 0 {
                    // siginfo_t (128 bytes): si_signo=SIGCHLD(17), si_code=CLD_EXITED(1) /
                    // CLD_KILLED(2), si_pid, si_uid, si_status
                    let mut si = [0u8; 128];
                    si[0..4].copy_from_slice(&17i32.to_le_bytes());
                    let (si_code, si_status) = if code >= 0 { (1i32, code as i32) } else { (2i32, (-code) & 0x7f) };
                    si[8..12].copy_from_slice(&si_code.to_le_bytes());
                    si[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
                    si[20..24].copy_from_slice(&0u32.to_le_bytes());
                    si[24..28].copy_from_slice(&si_status.to_le_bytes());
                    gwrite(&mut procs[pi], infop, &si);
                }
                wregs[R_RAX] = 0;
                tf_store(&procs[pi], &wregs);
                if opts & 0x1000000 == 0 { // WNOWAIT: leave the child reapable
                    let mut dead = procs.remove(j);
                    destroy_proc_space(&mut dead);
                }
                let _ = e::reply(0);
            } else {
                let has_child = procs.iter().enumerate().any(|(j, cp)| {
                    j != pi && !cp.is_thread && cp.parent_pid == caller_pid
                        && want_pid.map_or(true, |wp| cp.pid == wp)
                });
                let nohang = opts & 1 != 0;
                if !has_child || nohang {
                    if !has_child { wregs[R_RAX] = (-10i64) as u64; } // -ECHILD
                    else {
                        if infop != 0 { gwrite(&mut procs[pi], infop, &[0u8; 128]); }
                        wregs[R_RAX] = 0;
                    }
                    tf_store(&procs[pi], &wregs);
                    let _ = e::reply(0);
                } else {
                    match e::save_caller() {
                        Some(rc) => { procs[pi].wait_for = Some((want_pid.map_or(0, |p| p as i64), infop)); procs[pi].wait_id = true; procs[pi].wait_reply = Some(rc); }
                        None => { wregs[R_RAX] = (-11i64) as u64; tf_store(&procs[pi], &wregs); let _ = e::reply(0); }
                    }
                }
            }
            continue;
        }
        if nr == 61 { // wait4
            let want = a[0] as i64;
            let st_ptr = a[1];
            // A non-leader thread calling wait4() waits for children of its
            // whole thread group: children forked by any thread record the
            // group id as parent_pid.
            let caller_pid = if procs[pi].is_thread { procs[pi].group_id } else { procs[pi].pid };
            let mut target: Option<usize> = None;
            for (j, cp) in procs.iter().enumerate() {
                if j == pi { continue; }
                if cp.is_thread { continue; } // threads share the leader: not waitable children
                if cp.parent_pid != caller_pid { continue; }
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
                    j != pi && !cp.is_thread && cp.parent_pid == caller_pid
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
        if nr == 57 || nr == 58 || nr == 56 || nr == 435 {
            let mut cflags = if nr == 56 { a[0] } else { 0x11 };
            let mut cstack = if nr == 56 { a[1] } else { 0 };
            let mut cptid = if nr == 56 { a[2] } else { 0 };
            let mut cctid = if nr == 56 { a[3] } else { 0 };
            let mut ctls = if nr == 56 { a[4] } else { 0 };
            let mut clone3_exit_sig = 0u64;
            if nr == 435 {
                // clone3(struct clone_args *cl_args, size_t size)
                let mut ca = [0u8; 88];
                gread(&mut procs[pi], a[0], &mut ca);
                let rd = |o: usize| u64::from_le_bytes([ca[o],ca[o+1],ca[o+2],ca[o+3],ca[o+4],ca[o+5],ca[o+6],ca[o+7]]);
                cflags = rd(0);
                cctid = rd(16);
                cptid = rd(24);
                clone3_exit_sig = rd(32);
                let stack = rd(40); let stack_size = rd(48);
                cstack = if stack != 0 { stack + stack_size } else { 0 };
                ctls = rd(56);
            }
            let flags = cflags;
            // A real thread is CLONE_VM + CLONE_THREAD. clone(CLONE_VM|CLONE_VFORK)
            // without CLONE_THREAD (glibc posix_spawn) is a separate process that
            // execs immediately: it must NOT share the parent's VSpace (its execve
            // would wipe the parent's address space).
            let is_thread = (nr == 56 || nr == 435) && (flags & 0x100 != 0) && (flags & 0x10000 != 0);
            if is_thread {
                // CLONE_VM: a thread sharing the parent's VSpace, pages, VMAs and
                // fds. New TCB in the same VSpace; entry = parent RIP after the
                // syscall, stack = child_stack (or parent RSP), arg = 0. The
                // thread shares the trap frame by mapping the same frames into
                // the same VSpace; it gets its own TCB and returns 0 from clone.
                let child_stack = cstack;
                let child_tid_ptr = cctid;
                let tls = ctls;
                let mut tw = wregs;
                tw[R_RAX] = 0; // thread sees clone() == 0
                if child_stack != 0 { tw[R_RSP] = child_stack; }
                let interp_entry = wregs[R_RIP];
                if stats_enabled() {
                    console(b"[lsrv] clone_thread nr="); putn(nr);
                    console(b" flags="); hex(flags); console(b" stack="); hex(child_stack);
                    console(b" ctid="); hex(child_tid_ptr); console(b" ptid="); hex(cptid);
                    console(b" tls="); hex(tls); console(b" rip="); hex(interp_entry);
                    console(b" parent="); putn(procs[pi].pid);
                    console(b" t="); putn(mono_ms());
                    for (nm, v) in [(" rdx=", tw[R_RDX]), (" r8=", tw[R_R8]), (" rdi=", tw[R_RDI])] {
                        console(nm.as_bytes()); hex(v);
                        if v > 0x1000 {
                            if let Some(vma) = vma_for(&procs[pi], (v-1) & !0xfff) {
                                if let Backing::File { idx, vaddr, off, .. } = vma.backing {
                                    if let Some(i) = idx {
                                        let vv = vfs();
                                        if i < vv.nodes.len() {
                                            let path = &vv.nodes[i].path;
                                            let bn = path.rsplit(|&c| c==b'/').next().unwrap_or(path);
                                            console(b"("); console(bn); console(b"+"); hex(off + (v - 1 - vaddr)); console(b")");
                                        }
                                    }
                                }
                            }
                        }
                    }
                    console(b"\n");
                }
                let ctid = do_clone_thread(&mut procs[pi], &tw, interp_entry, tls, child_tid_ptr, cptid);
                match ctid {
                    Some(t) => {
                        let ctid_pid = t.pid;
                        let gpid = t.group_id;
                        procs.push(t);
                        let new_tid = procs[procs.len() - 1].tid;
                        if let Some(li) = procs.iter().position(|p| p.pid == gpid) {
                            procs[li].threads.push(new_tid);
                        }
                        // CLONE_CHILD_CLEARTID: the new thread's exit zeroes the
                        // ctid word and futex-wakes pthread_join waiters.
                        if child_tid_ptr != 0 { let li = procs.len() - 1; procs[li].clear_child_tid = child_tid_ptr; }
                        if stats_enabled() {
                            console(b"[lsrv] cloned_thread pid="); putn(ctid_pid);
                            console(b" tid="); putn(new_tid as u64);
                            console(b" ctid="); hex(child_tid_ptr); console(b"\n");
                        }
                        // CLONE_CHILD_SETTID / CLONE_PARENT_SETTID were written in
                        // do_clone_thread BEFORE start_task (Linux writes the child
                        // tid before waking the child; writing after start_task races
                        // with a fast-exiting thread that already freed its TCB and
                        // corrupts a reused stack address).
                        // CLONE_SETTLS: the NEW thread gets `tls`; the parent's TLS is untouched.
                        wregs[R_RAX] = ctid_pid;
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
            // posix_spawn/vfork-style clone(CLONE_VM|CLONE_VFORK without
            // CLONE_THREAD) passes the new child stack in `stack`: the child
            // must run on it (running on the parent's stack corrupts both).
            if stats_enabled() {
                console(b"[lsrv] clone nr="); putn(nr); console(b" flags="); hex(flags);
                console(b" stack="); hex(cstack); console(b" ctid="); hex(cctid); console(b" ptid="); hex(cptid);
                console(b" tls="); hex(ctls); console(b" parent_pid="); putn(procs[pi].pid); console(b"\n");
            }
            let child_rsp = if cstack != 0 { cstack } else { wregs[R_RSP] };
            let child_opt = do_fork_settid(&mut procs[pi], &wregs, child_rsp, cctid, cptid);
            match child_opt {
                Some(mut child) => {
                    let child_pid = child.pid;
                    if cctid != 0 { child.clear_child_tid = cctid; }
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

        // kill(pid, sig): self is handled in do_syscall; killing another task
        // needs cross-process state, so handle it here like futex. A fatal
        // signal (SIGKILL, or a default-action signal with no handler) retires
        // the target immediately so waitpid()/exit_group see it.
        if nr == 62 {
            let target_pid = a[0] as i64;
            let sig = a[1] as u32;
            let pi_pid = procs[pi].pid as i64;
            let caller_tid = procs[pi].tid;
            if target_pid != pi_pid && target_pid > 0 {
                let mut killed = false;
                for j in 0..procs.len() {
                    if j == pi || procs[j].exited || procs[j].pid as i64 != target_pid { continue; }
                    if sig == 0 { killed = true; break; }
                    let has_handler = procs[j].sig.handlers.get(&sig).map(|&h| h > 1).unwrap_or(false);
                    if sig == 9 || sig == 15 || !has_handler {
                        procs[j].exited = true;
                        procs[j].exit_code = if sig == 9 { -9 } else { 128 + sig as i32 };
                        let t = procs[j].tid;
                        let _ = e::task_kill(t);
                        // exit_group: stop sibling threads sharing the VSpace.
                        let tids: Vec<usize> = procs[j].threads.clone();
                        for tt in tids {
                            if let Some(i) = procs.iter().position(|p| p.tid == tt && !p.exited) {
                                procs[i].exited = true; procs[i].exit_code = procs[j].exit_code;
                                let _ = e::task_kill(tt);
                            }
                        }
                        destroy_proc_space(&mut procs[j]);
                        close_all_fds(&mut procs[j]);
                        killed = true;
                    } else {
                        procs[j].sig.pending.push(sig);
                        killed = true;
                    }
                    break;
                }
                if killed {
                    wake_pipe_waiters(&mut procs);
                    reap_waiters(&mut procs);
                    // reap_waiters may remove entries before pi: re-locate the
                    // caller by its tid before writing back the result.
                    if let Some(ci) = procs.iter().position(|p| p.tid == caller_tid && !p.exited) {
                        wregs[R_RAX] = 0;
                        tf_store(&procs[ci], &wregs);
                    }
                    let _ = e::reply(0);
                    continue;
                }
                wregs[R_RAX] = (-3i64) as u64; // ESRCH
                tf_store(&procs[pi], &wregs);
                let _ = e::reply(0);
                continue;
            }
        }

        // futex operations need cross-process state (waiters/wakers), so they are
        // handled here in the outer loop rather than in do_syscall.
        if nr == 202 {
            let op = a[1] & 0x7f;
            let op = if op == 9 { 0 } else if op == 10 { 1 } else { op };
            let uaddr = a[0];
            let my_gid = if procs[pi].is_thread { procs[pi].group_id } else { procs[pi].pid };
            if op == 0 {
                let mut b = [0u8; 4];
                gread(&mut procs[pi], uaddr, &mut b);
                let cur = u32::from_le_bytes(b);
                if cur != a[2] as u32 {
                    wregs[R_RAX] = (-11i64) as u64;
                } else {
                    if stats_enabled() {
                        console(b"[lsrv] futex_wait pid="); putn(procs[pi].pid);
                        console(b" u="); hex(uaddr); console(b" val="); putn(a[2]);
                        console(b" op="); putn(a[1]); console(b" t="); putn(mono_ms()); console(b"\n");
                        if procs[pi].pid == 58 { g_ring_dump(); }
                    }
                    match e::save_caller() {
                        Some(rc) => {
                            // Re-check the word after save_caller(): the kernel
                            // call yields, so another thread may have changed
                            // the word and called FUTEX_WAKE in between (it saw
                            // no waiter and woke 0). Parking on the stale check
                            // would lose that wake -> deadlock (node worker
                            // join hang). If the value changed, return EAGAIN
                            // instead of sleeping.
                            let mut b2 = [0u8; 4];
                            gread(&mut procs[pi], uaddr, &mut b2);
                            if u32::from_le_bytes(b2) != a[2] as u32 {
                                wregs[R_RAX] = (-11i64) as u64;
                                tf_store(&procs[pi], &wregs);
                                let _ = e::reply_cap(rc, 0);
                            } else {
                                procs[pi].futex_wait = Some((uaddr, a[2] as u32, rc));
                            }
                        }
                        None => { wregs[R_RAX] = (-11i64) as u64; tf_store(&procs[pi], &wregs); let _ = e::reply(0); }
                    }
                    if procs[pi].futex_wait.is_some() { continue; }
                }
                tf_store(&procs[pi], &wregs);
                let _ = e::reply(0);
                continue;
            } else if op == 3 || op == 4 {
                // FUTEX_REQUEUE(uaddr, nr_wake, nr_requeue, uaddr2) /
                // FUTEX_CMP_REQUEUE(uaddr, nr_wake, nr_requeue, uaddr2, val3):
                // wake up to nr_wake waiters on uaddr, then move up to
                // nr_requeue remaining waiters from uaddr to uaddr2 (musl's
                // pthread_cond_broadcast uses CMP_REQUEUE to move waiters to
                // the mutex queue). CMP_REQUEUE first checks *uaddr == val3.
                let nr_wake = a[2] as u32;
                let nr_requeue = a[3] as u32;
                let uaddr2 = a[4];
                let mut ok = true;
                if op == 4 {
                    let mut b = [0u8; 4];
                    gread(&mut procs[pi], uaddr, &mut b);
                    if u32::from_le_bytes(b) != a[5] as u32 { ok = false; }
                }
                if !ok {
                    wregs[R_RAX] = (-11i64) as u64; // EAGAIN
                } else {
                    let mut woke = 0u32;
                    let mut moved = 0u32;
                    for j in 0..procs.len() {
                        if j == pi || procs[j].exited { continue; }
                        let j_gid = if procs[j].is_thread { procs[j].group_id } else { procs[j].pid };
                        if j_gid != my_gid { continue; }
                        if let Some((wa, exp, rc)) = procs[j].futex_wait {
                            if wa == uaddr {
                                if woke < nr_wake {
                                    procs[j].futex_wait = None;
                                    let mut tw = tf_load(&procs[j]);
                                    tw[R_RAX] = 0;
                                    tf_store(&procs[j], &tw);
                                    let _ = e::reply_cap(rc, 0);
                                    woke += 1;
                                } else if moved < nr_requeue {
                                    procs[j].futex_wait = Some((uaddr2, exp, rc));
                                    moved += 1;
                                }
                            }
                        }
                    }
                    wregs[R_RAX] = (woke + moved) as u64;
                }
                tf_store(&procs[pi], &wregs);
                let _ = e::reply(0);
                continue;
            } else if op == 1 {
                // FUTEX_WAKE(uaddr, val)
                let max = a[2] as u32;
                let mut woke = 0u32;
                for j in 0..procs.len() {
                    if j == pi || procs[j].exited { continue; }
                    let j_gid = if procs[j].is_thread { procs[j].group_id } else { procs[j].pid };
                    if j_gid != my_gid { continue; } // futex is per address space (barrier/private)
                    let fw = procs[j].futex_wait;
                    if let Some((wa, _exp, rc)) = fw {
                        if wa == uaddr && woke < max {
                            procs[j].futex_wait = None;
                            let mut tw = tf_load(&procs[j]);
                            tw[R_RAX] = 0;
                            tf_store(&procs[j], &tw);
                            let _ = e::reply_cap(rc, 0);
                            woke += 1;
                        }
                    }
                }
                if stats_enabled() {
                    console(b"[lsrv] futex_wake pid="); putn(procs[pi].pid);
                    console(b" u="); hex(uaddr); console(b" max="); putn(max as u64);
                    console(b" woke="); putn(woke as u64); console(b" t="); putn(mono_ms()); console(b"\n");
                }
                wregs[R_RAX] = woke as u64;
                tf_store(&procs[pi], &wregs);
                let _ = e::reply(0);
                continue;
            }
        }
        let ts0 = if stats_enabled() { mono_ns() } else { 0 };
        let ret = do_syscall(&mut procs, pi, nr, a, &mut wregs);
        if stats_enabled() {
            let dt = mono_ns().saturating_sub(ts0);
            unsafe { ST_SYSCALL_NS += dt; if (nr as usize) < 512 { ST_NR_NS[nr as usize] += dt; } }
        }
        // Deliver a pending signal: if a handler is installed, push the return
        // state (rip/rsp) on the guest stack and jump to the handler. The
        // restorer is not executed (handler usually calls _exit or returns once);
        // default action for unhandled signals is ignored except SIGKILL.
        deliver_pending_signal(&mut procs, pi, &mut wregs);
        {
            let v = ret;
            if v == i64::MIN && (nr == 73 || nr == 72) {
                // Blocking lock (flock LOCK_EX without LOCK_NB, or fcntl
                // F_SETLKW): park the task on its saved Reply cap. The lock
                // table's current owner will wake it when it releases (wake
                // on unlock is handled below); we also wake on timer so a
                // stale waiter cannot sleep forever.
                match e::save_caller() {
                    Some(rc) => {
                        if nr == 73 {
                            let typ = a[1] & 3;
                            procs[pi].flock_wait = Some((a[0] as i32, 0x100 | typ as u32, rc));
                        } else {
                            // fcntl F_SETLKW: read l_type from the flock struct
                            let mut fb = [0u8; 32];
                            let ltype = if gread(&mut procs[pi], a[2], &mut fb) >= 32 { u16::from_le_bytes([fb[0], fb[1]]) as u32 } else { 1 };
                            procs[pi].flock_wait = Some((a[0] as i32, ltype, rc));
                        }
                    }
                    None => {
                        wregs[R_RAX] = (-11i64) as u64;
                        tf_store(&procs[pi], &wregs);
                        let _ = e::reply(0);
                    }
                }
                if procs[pi].flock_wait.is_some() { continue; }
                continue;
            }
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
                    Some(rc) => {
                        sleep_waiters().park(easy_abirt::Waiter {
                            tid: procs[pi].tid as u64, token: rc as u64, key: 0,
                            deadline_ms: mono_ms() + total_ms,
                        });
                    }
                    None => { wregs[R_RAX] = (-11i64) as u64; tf_store(&procs[pi], &wregs); let _ = e::reply(0); }
                }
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
            if v == i64::MIN && (nr == 23 || nr == 270) {
                // select/pselect6 with no ready fd: park until ready or timeout.
                let nfds = (a[0] as usize).min(1024);
                let timeout: i64 = if a[4] == 0 { -1 } else if nr == 23 {
                    let mut tb = [0u8; 16];
                    if gread(&mut procs[pi], a[4], &mut tb) == 16 {
                        let sec = i64::from_le_bytes([tb[0],tb[1],tb[2],tb[3],tb[4],tb[5],tb[6],tb[7]]);
                        let usec = i64::from_le_bytes([tb[8],tb[9],tb[10],tb[11],tb[12],tb[13],tb[14],tb[15]]);
                        sec.saturating_mul(1000).saturating_add(usec / 1000)
                    } else { -1 }
                } else {
                    let mut tb = [0u8; 16];
                    if gread(&mut procs[pi], a[4], &mut tb) == 16 {
                        let sec = i64::from_le_bytes([tb[0],tb[1],tb[2],tb[3],tb[4],tb[5],tb[6],tb[7]]);
                        let nsec = i64::from_le_bytes([tb[8],tb[9],tb[10],tb[11],tb[12],tb[13],tb[14],tb[15]]);
                        sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
                    } else { -1 }
                };
                let deadline = if timeout < 0 { u64::MAX } else { mono_ms() + timeout as u64 };
                match e::save_caller() {
                    Some(rc) => {
                        procs[pi].pending_select = Some((nfds, a[1], a[2], a[3], deadline, rc));
                    }
                    None => {
                        wregs[R_RAX] = (-11i64) as u64;
                        tf_store(&procs[pi], &wregs);
                        let _ = e::reply(0);
                    }
                }
                if procs[pi].pending_select.is_some() { continue; }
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
                    let nrx = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }.reply_recv(&mut w, &wregs[..TF_WORDS], |ep, r, out, regs| e::reply_recv_regs(ep, r, out, regs));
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
            let _ = wake_flock_waiters(&mut procs);
            let a0 = if stats_enabled() { mono_ns() } else { 0 };
            let _ = wake_pipe_waiters(&mut procs);
            if a0 != 0 { unsafe { ST_WK_PIPE_NS += mono_ns().saturating_sub(a0); } }
            let a1 = if stats_enabled() { mono_ns() } else { 0 };
            let _ = wake_epoll_waiters(&mut procs);
            if a1 != 0 { unsafe { ST_WK_EPOLL_NS += mono_ns().saturating_sub(a1); } }
        }
        {
            let a2 = if stats_enabled() { mono_ns() } else { 0 };
            let _ = wake_sleepers(&mut procs);
            if a2 != 0 { unsafe { ST_WK_SLEEP_NS += mono_ns().saturating_sub(a2); } }
        }
        if twk0 != 0 { unsafe { ST_WAKE_NS += mono_ns().saturating_sub(twk0); } }
        // One syscall: write the edited register context into the TCB, reply to
        // the guest, and block for the next fault-endpoint message (L4
        // reply_and_wait + seL4 ReplyRecv).
        let tsc0 = if stats_enabled() { mono_ns() } else { 0 };
        let has_evdev_waiter = procs.iter().any(|p| {
            p.pending_pipe.map(|(fd, _, _, _)| p.fds.get(fd).map(|f| f.is_dev == 9 || f.is_dev == 10 || f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13 || f.is_dev == 16 || f.is_dev == 20 || f.is_dev == 21).unwrap_or(false)).unwrap_or(false)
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
        let nrx = easy_abirt::EventLoop { ep: 0, ep_id: ep_id as u64, have_timer }.reply_recv(&mut w, &wregs[..TF_WORDS], |ep, r, out, regs| e::reply_recv_regs(ep, r, out, regs));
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
            let out = unsafe { e::slice_at_mut(va, (pages as usize) * 4096) };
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
            let parent_pid = if procs[i].is_thread { procs[i].group_id } else { procs[i].pid };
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
            if procs[i].wait_id {
                if st_ptr != 0 {
                    let mut si = [0u8; 128];
                    si[0..4].copy_from_slice(&17i32.to_le_bytes()); // SIGCHLD
                    let (si_code, si_status) = if code >= 0 { (1i32, code as i32) } else { (2i32, (-code) & 0x7f) };
                    si[8..12].copy_from_slice(&si_code.to_le_bytes());
                    si[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
                    si[24..28].copy_from_slice(&si_status.to_le_bytes());
                    gwrite(&mut procs[i], st_ptr, &si);
                }
                w[R_RAX] = 0;
                procs[i].wait_id = false;
            } else {
                if st_ptr != 0 {
                    let st = ((code as u32) & 0xff) << 8;
                    gwrite(&mut procs[i], st_ptr, &st.to_le_bytes());
                }
                w[R_RAX] = pid;
            }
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
    if addr == 0 { return; }
    procs[idx].clear_child_tid = 0;
    // Linux clear_child_tid: only clear + futex-wake when the word is still
    // non-zero. glibc's start_thread zeroes pd->tid and futex_wakes the joiner
    // itself right before the exit syscall; by the time the exit arrives the
    // joiner may already have freed the TCB and a new thread may have reused
    // the same stack address. Writing/waking unconditionally would clobber
    // the new thread's tid word and wake its joiner early (double free).
    let mut b = [0u8; 4];
    gread(&mut procs[idx], addr, &mut b);
    if u32::from_le_bytes(b) == 0 { return; }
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

/// Deliver one pending signal to task `idx` (invoke its handler by rewriting
/// the register frame, or apply the default action for SIGKILL).
fn deliver_pending_signal(procs: &mut Vec<Proc>, idx: usize, wregs: &mut [u64; 52]) {
        // Blocked signals stay pending (signalfd reads them); only deliver an
        // unblocked signal. SIGKILL is never blocked.
        let mask = procs[idx].sig_mask;
        let pos = procs[idx].sig.pending.iter().position(|&sg| sg == 9 || (mask >> ((sg.wrapping_sub(1)) & 63)) & 1 == 0);
        if let Some(pos) = pos {
            let sig = procs[idx].sig.pending.remove(pos);
            if sig == 9 { procs[idx].exited = true; procs[idx].exit_code = -9; }
            // Signals whose default action is "ignore" (SIGCHLD/SIGURG/SIGWINCH/
            // SIGCONT) still run an installed handler; only skip when there is
            // no handler.
            else if (sig == 17 || sig == 23 || sig == 28 || sig == 18)
                && procs[idx].sig.handlers.get(&sig).map(|&h| h <= 1).unwrap_or(true) { /* default: ignore */ }
            else if let Some(&h) = procs[idx].sig.handlers.get(&sig) {
                if h == 1 { /* SIG_IGN */ }
                else if h == 0 {
                    // Default action for a terminating signal: terminate the
                    // process (Linux: SIGABRT/SIGSEGV/SIGILL/SIGFPE/SIGBUS/
                    // SIGTRAP/SIGSYS/SIGTERM/SIGINT/SIGQUIT/SIGPIPE/... all
                    // terminate when unhandled; only SIGCHLD/SIGCONT/SIGURG/
                    // SIGWINCH/STOP-class ignore or stop).
                    if matches!(sig, 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 11 | 13 | 15 | 16 | 24 | 25 | 26 | 27 | 29 | 30 | 31) {
                        procs[idx].exited = true;
                        procs[idx].exit_code = -(sig as i32);
                    }
                }
                else if h > 1 {
                    // Full sigframe: [rax,rdi,rsi,rdx,rcx,r8,r9,r10,r11,rflags,rsp,rip]
                    // After the handler `ret`s to the restorer, RSP points at
                    // this frame, and rt_sigreturn restores it.
                    let mut frame = [0u8; 96];
                    let vals = [wregs[R_RAX], wregs[R_RDI], wregs[R_RSI], wregs[R_RDX],
                                wregs[R_RCX], wregs[R_R8], wregs[R_R9], wregs[R_R10],
                                wregs[R_R11], wregs[R_RFLAGS], wregs[R_RSP], wregs[R_RIP]];
                    for (i, v) in vals.iter().enumerate() { frame[i*8..i*8+8].copy_from_slice(&v.to_le_bytes()); }
                    let sp = (wregs[R_RSP] - 128) & !0xf;
                    gwrite(&mut procs[idx], sp, &frame);
                    // SA_SIGINFO handlers expect valid `siginfo_t *` in RSI (128
                    // bytes) and `ucontext_t *` in RDX. Synthesize both on the
                    // guest stack below the frame: handlers like libecore's
                    // SIGPIPE handler read si_signo/si_code from RSI.
                    let si = sp - 0x100;
                    let uc = si - 0x200;
                    let mut siginfo = [0u8; 128];
                    siginfo[0..4].copy_from_slice(&(sig as i32).to_le_bytes()); // si_signo
                    siginfo[8..12].copy_from_slice(&0i32.to_le_bytes());        // si_code = SI_USER
                    if sig == 11 || sig == 7 || sig == 8 || sig == 4 {
                        siginfo[16..24].copy_from_slice(&0u64.to_le_bytes());   // si_addr
                    } else {
                        siginfo[16..20].copy_from_slice(&(procs[idx].pid as i32).to_le_bytes()); // si_pid
                        siginfo[20..24].copy_from_slice(&0u32.to_le_bytes());   // si_uid
                    }
                    gwrite(&mut procs[idx], si, &siginfo);
                    let uctx = [0u8; 0x200];
                    gwrite(&mut procs[idx], uc, &uctx);
                    // Return address at the top of the handler stack is the restorer
                    // (if set) so a plain `ret` from the handler runs rt_sigreturn.
                    let sp2 = sp - 8;
                    let rest = procs[idx].sig.restorer;
                    gwrite(&mut procs[idx], sp2, &rest.to_le_bytes());
                    wregs[R_RSP] = sp2;
                    wregs[R_RDI] = sig as u64;
                    wregs[R_RSI] = si;
                    wregs[R_RDX] = uc;
                    wregs[R_RIP] = h;
                }
            }
        }
}

/// Earliest finite timer deadline (mono_ms) among parked tasks: nanosleep,
/// itimer, epoll/poll/select timeouts and armed timerfds. None when every
/// parked waiter has an infinite timeout (only external input can wake it).
fn next_parked_deadline_ms(procs: &[Proc]) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut consider = |d: u64| {
        if d != u64::MAX { best = Some(match best { Some(b) => b.min(d), None => d }); }
    };
    for p in procs.iter() {
        if p.exited { continue; }
        if p.itimer_next != 0 { consider(p.itimer_next); }
        if let Some((_, _, _, to, dl, _)) = p.pending_epoll { if to >= 0 { consider(dl); } }
        if let Some((_, _, _, dl, _)) = p.pending_poll { consider(dl); }
        if let Some((_, _, _, _, dl, _)) = p.pending_select { consider(dl); }
    }
    for (_, tf) in timerfds().iter() {
        if tf.armed && tf.next_ns != 0 { consider(tf.next_ns / 1_000_000); }
    }
    if let Some(d) = sleep_waiters().earliest_deadline_ms() { consider(d); }
    if let Some(d) = ptimer_next_deadline() { consider(d); }
    best
}

/// True when some guest task is parked (epoll/poll/nanosleep/evdev read) and
/// therefore needs the server's polling loop to run wakers rather than a
/// blocking reply_recv_regs (which would never observe timer deadlines).
fn has_parked(procs: &[Proc]) -> bool {
    procs.iter().any(|p| !p.exited && (
        p.pending_epoll.is_some() || p.pending_poll.is_some() || p.pending_select.is_some() || sleep_parked(p.tid) ||
        p.pending_pipe.map(|(fd, _, _, _)| p.fds.get(fd).map(|f| (f.is_dev >= 9 && f.is_dev <= 13) || f.is_dev == 16 || f.is_dev == 20 || f.is_dev == 21).unwrap_or(false)).unwrap_or(false)
    ))
}

/// Wake tasks parked on a blocking flock/fcntl lock: re-check the lock table
/// and, when the lock is now free (or the task's fd closed), resume the
/// syscall by re-dispatching the original call is complex, so we simply
/// complete the lock acquisition here (callers retry on EAGAIN).
fn wake_flock_waiters(procs: &mut Vec<Proc>) -> bool {
    let mut woke = false;
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (fd, typ, rc) = match procs[i].flock_wait { Some(v) => v, None => continue };
        let f = match procs[i].fds.get(fd).cloned() { Some(f) => f, None => {
            procs[i].flock_wait = None;
            let mut tw = tf_load(&procs[i]); tw[R_RAX] = (-9i64) as u64; tf_store(&procs[i], &tw);
            let _ = e::reply_cap(rc, 0); woke = true; continue;
        } };
        let key = fd_lock_key(&f);
        let is_flock = typ & 0x100 != 0; // flock parked as 0x100|op; fcntl as l_type
        let base = typ & 0xff;
        let kind = if is_flock { if base == 1 { LockKind::Read } else { LockKind::Write } }
                   else { if base == 0 { LockKind::Read } else { LockKind::Write } };
        let ident = if is_flock { proc_open_key(&procs[i], fd).unwrap_or(0) } else { procs[i].pid };
        let conflict = lock_conflicts(procs[i].pid, ident, key, kind, 0, u64::MAX, is_flock);
        if conflict.is_none() {
            procs[i].flock_wait = None;
            if is_flock {
                lock_table().retain(|(_, e)| !(e.flock && e.owner_ident == ident));
                lock_table().push((key, LockEntry { owner_pid: procs[i].pid, owner_ident: ident, kind, start: 0, len: 0, ofd: true, flock: true }));
            } else {
                lock_table().retain(|(_, e)| !(e.flock == false && e.owner_ident == ident));
                lock_table().push((key, LockEntry { owner_pid: procs[i].pid, owner_ident: ident, kind, start: 0, len: 0, ofd: false, flock: false }));
            }
            let mut tw = tf_load(&procs[i]); tw[R_RAX] = 0; tf_store(&procs[i], &tw);
            let _ = e::reply_cap(rc, 0);
            woke = true;
        }
    }
    woke
}

/// Resume tasks parked in nanosleep whose deadline passed (or with a pending
/// signal, which interrupts the sleep with -EINTR). Returns true if any woke.
fn wake_sleepers(procs: &mut Vec<Proc>) -> bool {
    let q = sleep_waiters();
    if q.is_empty() { return false; }
    let now = mono_ms();
    let mut woke = false;
    // Interrupt a parked sleep whose task has a pending signal (-EINTR).
    let mut sig_tids: Vec<u64> = Vec::new();
    for w in q.waiters() {
        if let Some(p) = procs.iter().find(|p| p.tid as u64 == w.tid && !p.exited) {
            if !p.sig.pending.is_empty() { sig_tids.push(w.tid); }
        }
    }
    for tid in sig_tids {
        if let Some(w) = q.cancel(tid) {
            if let Some(idx) = procs.iter().position(|p| p.tid as u64 == tid && !p.exited) {
                let mut ww = tf_load(&procs[idx]);
                ww[R_RAX] = (-4i64) as u64;
                // Deliver the pending signal to the interrupted task's frame
                // (handler runs instead of just returning EINTR; a handler
                // that returns continues at the interrupted RIP).
                deliver_pending_signal(procs, idx, &mut ww);
                tf_store(&procs[idx], &ww);
                let _ = e::reply_cap(w.token as usize, 0);
                woke = true;
            }
        }
    }
    for w in q.take_expired(now) {
        if let Some(p) = procs.iter_mut().find(|p| p.tid as u64 == w.tid && !p.exited) {
            let mut ww = tf_load(p);
            ww[R_RAX] = 0;
            tf_store(p, &ww);
            let _ = e::reply_cap(w.token as usize, 0);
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
/// Evaluate a select(2)/pselect6(2) fd_set set: `which` 0=read, 1=write, 2=except.
/// Returns the number of bits set in `out` (and fills the 128-byte fd_set).
fn select_scan(p: &Proc, nfds: usize, rp: u64, wp: u64, ep: u64, out_r: &mut [u8; 128], out_w: &mut [u8; 128], out_e: &mut [u8; 128]) -> i64 {
    let mut ready = 0i64;
    for fd in 0..nfds.min(1024) {
        let bit = (fd / 8, 1u8 << (fd % 8));
        if rp != 0 && (out_r[bit.0] & bit.1) != 0 {
            // fd 0 is only the zone console when the process has no explicit
            // fd 0 (children of a pipe/pty get fd 0 in their fd table).
            let r = if fd == 0 && !p.fds.get(0).is_some() {
                if !stdin_buf().is_empty() { EPOLLIN } else { 0 }
            } else { fd_ready(p, fd as i32, EPOLLIN) };
            if r & (EPOLLIN | EPOLLHUP | EPOLLERR) != 0 { ready += 1; } else { out_r[bit.0] &= !bit.1; }
        }
        if wp != 0 && (out_w[bit.0] & bit.1) != 0 {
            let r = fd_ready(p, fd as i32, EPOLLOUT);
            if r & (EPOLLOUT | EPOLLERR | EPOLLHUP) != 0 { ready += 1; } else { out_w[bit.0] &= !bit.1; }
        }
        if ep != 0 && (out_e[bit.0] & bit.1) != 0 {
            let r = fd_ready(p, fd as i32, EPOLLERR | EPOLLHUP);
            if r & (EPOLLERR | EPOLLHUP) != 0 { ready += 1; } else { out_e[bit.0] &= !bit.1; }
        }
    }
    ready
}

fn wake_epoll_waiters(procs: &mut Vec<Proc>) -> bool {
    // Fast path: most syscalls have no poll/epoll waiter at all.
    if !procs.iter().any(|p| !p.exited && (p.pending_epoll.is_some() || p.pending_poll.is_some() || p.pending_select.is_some())) {
        return false;
    }
    let mut woke = false;
    // select/pselect6 waiters: re-scan the fd_sets.
    for i in 0..procs.len() {
        if procs[i].exited { continue; }
        let (nfds, rp, wp, ep, deadline, cap) = match procs[i].pending_select { Some(v) => v, None => continue };
        let mut out_r = [0u8; 128]; let mut out_w = [0u8; 128]; let mut out_e = [0u8; 128];
        if rp != 0 { gread(&mut procs[i], rp, &mut out_r); }
        if wp != 0 { gread(&mut procs[i], wp, &mut out_w); }
        if ep != 0 { gread(&mut procs[i], ep, &mut out_e); }
        let ready = select_scan(&procs[i], nfds, rp, wp, ep, &mut out_r, &mut out_w, &mut out_e);
        let timed_out = deadline != u64::MAX && mono_ms() >= deadline;
        let res = if ready > 0 {
            if rp != 0 { gwrite(&mut procs[i], rp, &out_r); }
            if wp != 0 { gwrite(&mut procs[i], wp, &out_w); }
            if ep != 0 { gwrite(&mut procs[i], ep, &out_e); }
            Some(ready)
        } else if !procs[i].sig.pending.is_empty() { Some(-4) } else if timed_out {
            // On timeout Linux clears all fd_set bits.
            if rp != 0 { gwrite(&mut procs[i], rp, &out_r); }
            if wp != 0 { gwrite(&mut procs[i], wp, &out_w); }
            if ep != 0 { gwrite(&mut procs[i], ep, &out_e); }
            Some(0)
        } else { None };
        if let Some(r) = res {
            procs[i].pending_select = None;
            let mut w = tf_load(&procs[i]);
            w[R_RAX] = r as u64;
            tf_store(&procs[i], &w);
            let _ = e::reply_cap(cap, 0);
            woke = true;
        }
    }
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
            if fd == 0 && procs[i].fds.get(0).is_none() {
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
        let epid = procs[i].fds.get(epfd).filter(|f| f.is_dev == 8).map(|f| f.file);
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
        } else if !procs[i].sig.pending.is_empty() {
            result = Some(-4);
        } else if procs[i].itimer_next != 0 && mono_ms() >= procs[i].itimer_next {
            procs[i].sig.pending.push(14);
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
        let f = match procs[i].fds.get(fd).cloned() { Some(f) => f, None => {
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
        if procs[i].pending_pipe_nr == 43 || procs[i].pending_pipe_nr == 288 || procs[i].pending_pipe_nr == 46 || procs[i].pending_pipe_nr == 47 {
            let pnr = procs[i].pending_pipe_nr;
            let pargs = procs[i].pending_pipe_args;
            let mut dummy = [0u64; 52];
            let res = do_syscall(procs, i, pnr, pargs, &mut dummy);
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
        if f.is_dev == 16 {
            // AF_INET TCP socket parked on read/write: retry once netstack state
            // is established (poll timers first).
            let _ = e::net_call(8 /* OP_IDLE */, &[], 0);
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
        if f.is_dev == 7 || f.is_dev == 9 || f.is_dev == 10 || f.is_dev == 11 || f.is_dev == 12 || f.is_dev == 13 || f.is_dev == 14 || f.is_dev == 16 || f.is_dev == 20 || f.is_dev == 21 {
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
    let ids: Vec<i32> = p.fds.iter().filter(|(_, f)| fd_pipe_end(f).is_some()).map(|(fd, _)| fd as i32).collect();
    for fd in ids {
        if let Some(f) = p.fds.close(fd) { close_fd_entry(&f); }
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
        let shared = p.huge.get(&hb).map(|h| h.shared).unwrap_or(false);
        if shared || (hb >= addr && hb + 0x20_0000 <= addr + len) {
            if let Some(hp) = p.huge.remove(&hb) {
                let _ = e::vspace_unmap_va(p.vspace, hb);
                if !hp.shared {
                    let rf = frame_refs();
                    let last = match rf.get(&hp.objid) { Some(&c) => c <= 1, None => true };
                    if last { rf.remove(&hp.objid); free_frame_maybe_huge(hp.slot, hp.objid); }
                    else { *rf.get_mut(&hp.objid).unwrap() -= 1; }
                }
            }
        } else {
            let _ = split_huge_page(p, hb);
        }
    }
    let victims: Vec<u64> = p.pages.keys().copied()
        .filter(|&va| va >= addr && va < addr + len).collect();
    for va in victims { remove_page(p, va); }
}

/// Linux page-fault policy (easy_abirt::fault::FaultPolicy): a PROT_NONE VMA
/// (VMA_NOACCESS) is a SIGSEGV, a guard VMA (VMA_GUARD, Linux mprotect
/// PROT_NONE + MAP_GROWSDOWN style) is reported as a guard fault; ordinary
/// demand paging lets the generic runtime materialise the page.
struct LinuxFaultPolicy;

impl easy_abirt::fault::FaultPolicy for LinuxFaultPolicy {
    fn on_fault(&self, ev: easy_abirt::fault::FaultEvent) -> easy_abirt::fault::FaultAction {
        let _ = ev;
        easy_abirt::fault::FaultAction::Resolved
    }
}

/// easy-abirt personality for the Linux ABI: the lator's guest state is the
/// `Vec<Proc>` table, so the trait's associated functions take it directly.
struct LinuxPersonality;

impl easy_abirt::Personality for LinuxPersonality {
    type State = Vec<Proc>;

    fn syscall(state: &mut Vec<Proc>, tid: u64, nr: u64, args: &[u64; 6]) -> easy_abirt::Outcome {
        let pi = match state.iter().position(|p| p.tid as u64 == tid && !p.exited) {
            Some(i) => i,
            None => return easy_abirt::Outcome::Exited(0),
        };
        let mut w = tf_load(&state[pi]);
        let v = do_syscall(state, pi, nr, *args, &mut w);
        tf_store(&state[pi], &w);
        easy_abirt::Outcome::Done(v)
    }

    fn fault(state: &mut Vec<Proc>, ev: easy_abirt::FaultEvent) -> easy_abirt::FaultAction {
        if let Some(vma) = state.iter().find_map(|p| if !p.exited { vma_for(p, ev.addr & !0xfff) } else { None }) {
            return easy_abirt::fault::vma_fault_action(vma.flags, vma.committed, ev.is_write);
        }
        easy_abirt::FaultAction::Signal
    }

    fn has_parked(state: &mut Vec<Proc>) -> bool { has_parked(state) }
    fn parked_deadline_ms(state: &mut Vec<Proc>) -> Option<u64> { next_parked_deadline_ms(state) }
    fn on_timer(state: &mut Vec<Proc>) -> bool {
        ptimer_fire(state, mono_ms());
        wake_epoll_waiters(state) | wake_sleepers(state) | wake_pipe_waiters(state) | wake_flock_waiters(state)
    }
    fn poll_waiters(state: &mut Vec<Proc>) -> bool {
        ptimer_fire(state, mono_ms());
        wake_epoll_waiters(state) | wake_sleepers(state) | wake_pipe_waiters(state) | wake_flock_waiters(state)
    }
}

/// True when the VMA covering `page` is a guard/no-access VMA: such a fault is
/// never demand-paged (Linux raises SIGSEGV; a lator with guard exceptions
/// reports its own status). Also honours Windows-style `!committed`.
#[inline]
fn vma_fault_denied(vma: &Vma) -> bool {
    use easy_abirt::fault::{vma_fault_action, FaultAction};
    matches!(vma_fault_action(vma.flags, vma.committed, false), FaultAction::Signal | FaultAction::Guard)
}

fn handle_fault(p: &mut Proc, page: u64, is_write: bool) -> bool {
    let vma = match vma_for(p, page) {
        Some(v) => v,
        None => {
            // MAP_GROWSDOWN stack: a fault within the grow limit (up to 1 MiB
            // below the VMA start) extends the VMA downwards and faults the page.
            if let Some(mut gv) = p.vmas.iter().find(|v| v.flags & (1 << 8) != 0 && page < v.start && v.start - page <= 0x10_0000).copied() {
                let new_start = page;
                gv.start = new_start;
                push_vma(p, gv);
                if let Some(pg) = p.pages.get(&page) { let _ = pg; return true; }
                return map_fresh_page(p, page, gv.rights).is_some();
            }
            // Legacy permissive pager: a fault on an unmapped page with no VMA
            // gets a fresh RW page (kept for raw guests that touch fixed high
            // addresses without mmap). A fault on an already-mapped page with no
            // VMA is a protection violation -> SIGSEGV.
            if p.pages.contains_key(&page) { return false; }
            return map_fresh_page(p, page, P_READ | P_WRITE | P_USER).is_some();
        }
    };
    if vma_fault_denied(&vma) { return false; }
    if is_write && vma.rights & P_WRITE == 0 { return false; }
    // A page already covered by a 2 MiB huge page: mapping is installed, just
    // re-execute (the kernel refuses to map a 4 KiB page over a huge leaf).
    if p.huge.contains_key(&(page & !(0x20_0000u64 - 1))) { return true; }
    if let Some(pg) = p.pages.get(&page).copied() {
        if pg.cow && is_write {
            if stats_enabled() {
                console(b"[lsrv] cowbreak pid="); putn(p.pid as u64); console(b" pg="); hex(page);
                console(b" oldslot="); putn(pg.slot as u64); console(b"\n");
            }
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
            // Keep `patched`: the copied frame still contains the ud2-rewritten
            // syscall sites (the shared frame was patched), so the page must
            // stay marked as patched for is_ud2_syscall to recognise them.
            p.pages.insert(page, Page { slot: nslot, objid: 0, cow: false, fb: false, shm: false, fcache: false, patched: pg.patched });
            return true;
        }
        // Already mapped and writable (or a read fault): re-execute.
        return true;
    }
    // Anonymous VMAs that fully cover a 2 MiB-aligned range get one huge Frame
    // (one fault for 512 pages). Otherwise fall through to the 4 KiB path.
    if try_map_huge(p, page, &vma) { return true; }
    // /dev/fb0 VMA: map the zone framebuffer SharedPage at this VA (zero-copy).
    // displayd arena frames are pre-mapped as shared 2 MiB huge pages at
    // mmap time; only the legacy SharedPage path faults pages in lazily.
    if matches!(vma.backing, Backing::External { tag } if tag == FB_TAG) {
        if let Some(f) = fb_dev() {
            if f.arena_slots.is_empty() {
                let idx = ((page - vma.start) / 0x1000) as usize;
                if idx < f.pages.len() && p.tid != 0 {
                    if e::map_into(p.tid, f.pages[idx], page).is_some() {
                        p.pages.insert(page, Page { slot: f.pages[idx], objid: 0, cow: false, fb: true, shm: false, fcache: false , patched: false });
                        return true;
                    }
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
    // Keep the forward-fault window small: each page in the window costs a
    // VSpace_Map invoke (and, for file pages, a 4 KiB Frame from the limited
    // untyped budget). A 512-page prefetch made every file fault take ~16 ms
    // and pinned far more file pages in FCACHE than the session actually
    // touches.
    let win_pages: u64 = match vma.backing {
        // Read-only file segments (rootfs .text/.rodata and shared libraries)
        // are dense and shared through FCACHE, so a bigger forward window
        // amortises the per-fault trap + VSPACE_MAP_RANGE over more pages.
        Backing::File { .. } => if vma.rights & P_WRITE != 0 { 4 } else { 32 },
        Backing::Anon | Backing::External { .. } => 16,
    };
    if drm_tag_of(&vma.backing).is_some() {
        // DRM dumb buffer: materialise only the faulting page (its frame is
        // owned by DrmState; see common::populate_page).
        return populate_window(p, page, 1, &vma);
    }
    populate_window(p, page, win_pages, &vma)
}

/// Materialise the faulting page and a forward window of its VMA, mapping the
/// new Frames in batches (VSPACE_MAP_RANGE: up to 64 pages per invoke) instead
/// of one VSPACE_MAP per page. The faulting page is mandatory; the rest of the
/// window is best-effort (stops at the first page that cannot be materialised).

static mut FRAME_ALLOC_FAILS: u64 = 0;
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
                Backing::File { idx, vaddr, off, filesz } => {
                    if q >= vaddr && q + 0x1000 <= vaddr + filesz {
                        let fpos = off + (q - vaddr);
                        match idx {
                            Some(i) => fpos + 0x1000 <= vfs().size_of(i),
                            None => fpos + 0x1000 <= INIT_GUEST_ELF.len() as u64,
                        }
                    } else { false }
                }
                Backing::Anon | Backing::External { .. } => false,
            };
            let (slot, objid) = match if full_page { alloc_frame_uninit() } else { alloc_frame_zeroed() } {
                Some(x) => x,
                None => {
                    // Out of untyped memory for guest frames: diagnose once in a while
                    // so a later SIGSEGV on a missing page can be attributed.
                    unsafe {
                        if FRAME_ALLOC_FAILS % 4096 == 0 {
                            console(b"[lsrv] frame alloc fail n="); putn(FRAME_ALLOC_FAILS);
                            console(b" pid="); putn(p.pid); console(b" va="); hex(page);
                            console(b" fc="); putn(fcache_map().len() as u64); console(b"\n");
                        }
                        FRAME_ALLOC_FAILS += 1;
                    }
                    break;
                }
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
            // Mixed cached/private batch: map page by page and count the
            // prefix that actually mapped. A partial failure must NOT free the
            // frames of pages already mapped (their PTEs would stay pointing at
            // frames recycled for other pages -> aliasing/corruption).
            for k in 0..n {
                let r = if cached[k] { vma.rights & !P_WRITE } else { vma.rights };
                if e::vspace_map_rights(p.vspace, slots[k], va_list[k], r) { ok = k + 1; }
                else { break; }
            }
        }
        // Copy contents and register the successfully mapped pages.
        for k in 0..ok {
            let va = va_list[k];
            if cached[k] {
                let patched = fcache_is_patched(slots[k]);
                p.pages.insert(va, Page { slot: slots[k], objid: 0, cow: true, fb: false, shm: false, fcache: true, patched });
                continue;
            }
            if let Backing::File { idx, vaddr, off, filesz } = vma.backing {
                let poff = va + 0x1000;
                let lo = core::cmp::max(va, vaddr);
                let hi = core::cmp::min(poff, vaddr + filesz);
                if hi > lo {
                    let fpos = (off + (lo - vaddr)) as usize;
                    let want = (hi - lo) as usize;
                    copy_node_chunk_to_frame(idx, fpos, want, slots[k], (lo - va) as usize);
                }
            }
            let (pidx, pfpos) = match vma.backing {
                Backing::File { idx, vaddr, off, .. } => (idx, off as i64 + va as i64 - vaddr as i64),
                _ => (None, 0i64),
            };
            let patched = if vma.rights & P_EXEC != 0 { patch_private_exec_page(slots[k], pidx, pfpos) } else { false };
            p.pages.insert(va, Page { slot: slots[k], objid: 0, cow: false, fb: false, shm: false, fcache: false, patched });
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
fn do_clone_thread(parent: &mut Proc, tw: &[u64; 52], entry: u64, tls: u64,
                   child_tid_ptr: u64, parent_tid_ptr: u64) -> Option<Proc> {
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let tid = e::create_task_in_vspace(parent.vspace, entry, tw[R_RSP], 0)?;
    let mut t = Proc {
        pid, tid, vspace: parent.vspace, pages: parent.pages.clone_shallow(), huge: parent.huge.clone_shallow(),
        vmas: parent.vmas.clone_shallow(), brk_base: parent.brk_base, brk_cur: parent.brk_cur.clone_shallow(),
        mmap_next: parent.mmap_next.clone_shallow(), fs_base: if tls != 0 { tls } else { parent.fs_base }, fds: parent.fds.clone_shallow(), closed012: parent.closed012,
        exited: false, exit_code: 0, parent_pid: parent.pid, argv0: parent.argv0.clone(),
        wait_for: None, wait_id: false, wait_reply: None, vdso_base: parent.vdso_base, cwd: parent.cwd.clone(), open_key: parent.open_key.clone(), mnt_ns: parent.mnt_ns.clone_shallow(), ns_flags: parent.ns_flags, seccomp_mode: parent.seccomp_mode, seccomp_filters: parent.seccomp_filters, cap_permitted: parent.cap_permitted, cap_effective: parent.cap_effective, sig_mask: parent.sig_mask, pid_ns: parent.pid_ns, pending_pid_ns: 0, net_ns: parent.net_ns, pending_net_ns: 0, uts: parent.uts.clone_shallow(), fd_written: parent.fd_written.clone(),
        pending_pipe: None, pending_pipe_reply: None, pending_pipe_nr: 0, pending_pipe_args: [0; 6],
        pending_epoll: None, pending_poll: None, pending_select: None,
        futex_wait: None, flock_wait: None, sig: parent.sig.clone(),
        threads: Vec::new(), is_thread: true, group_id: if parent.is_thread { parent.group_id } else { parent.pid },
        itimer_next: 0, itimer_interval: 0, clear_child_tid: 0, first_sys_ms: 0, last_sys_ms: 0,
        uid: parent.uid, euid: parent.euid, gid: parent.gid, egid: parent.egid,
    };
    // Threads share the leader's fd table (CLONE_FILES): no refcount change.
    // Wire the thread's TCB exactly like a process task: fault endpoint,
    // syscall delegation, TLS, then start it at the clone return point.
    let ep = unsafe { HANDLER_EP };
    if !e::set_fault_endpoint(tid, Some(ep)) { let _ = e::task_kill(tid); return None; }
    if !e::set_delegate(tid, true) { let _ = e::task_kill(tid); return None; }
    if t.fs_base != 0 { let _ = e::set_tls(tid, t.fs_base); }
    if e::write_regs(tid, &tw[..TF_WORDS]).is_none() { let _ = e::task_kill(tid); return None; }
    // CLONE_CHILD_SETTID / CLONE_PARENT_SETTID: publish the child's tid in the
    // shared address space BEFORE the thread is runnable (Linux does the same;
    // the new thread may exit and free its TCB immediately).
    if child_tid_ptr != 0 { gwrite(parent, child_tid_ptr, &(pid as u32).to_le_bytes()); }
    if parent_tid_ptr != 0 { gwrite(parent, parent_tid_ptr, &(pid as u32).to_le_bytes()); }
    if !e::start_task(tid) { let _ = e::task_kill(tid); return None; }
    Some(t)
}

/// copy VMAs, create a TCB with the parent's full register state.
fn do_fork(parent: &mut Proc, parent_w: &[u64; 52], child_rsp: u64) -> Option<Proc> {
    do_fork_settid(parent, parent_w, child_rsp, 0, 0)
}

/// fork/clone child with CLONE_CHILD_SETTID / CLONE_PARENT_SETTID publication.
fn do_fork_settid(parent: &mut Proc, parent_w: &[u64; 52], child_rsp: u64, cctid: u64, cptid: u64) -> Option<Proc> {
    let vspace = e::vspace_create()?;
    let pid = unsafe { let p = NEXT_PID; NEXT_PID += 1; p };
    let child_pid_ns = if parent.pending_pid_ns != 0 { let ns = parent.pending_pid_ns; parent.pending_pid_ns = 0; ns } else { parent.pid_ns };
    let child_net_ns = if parent.pending_net_ns != 0 { let ns = parent.pending_net_ns; parent.pending_net_ns = 0; ns } else { parent.net_ns };
    if child_pid_ns != 0 { pid_ns_alloc(child_pid_ns, pid); }
    let mut child = Proc {
        pid, tid: 0, vspace, pages: Shared::new(BTreeMap::new()), huge: Shared::new(BTreeMap::new()), vmas: parent.vmas.clone(),
        brk_base: parent.brk_base, brk_cur: Shared::new(*parent.brk_cur), mmap_next: Shared::new(*parent.mmap_next),
        fs_base: parent.fs_base, fds: Shared::new(fork_copy_fds(&parent.fds)), closed012: parent.closed012, exited: false, exit_code: 0,
        parent_pid: if parent.is_thread { parent.group_id } else { parent.pid }, argv0: parent.argv0.clone(), wait_for: None, wait_id: false, wait_reply: None, vdso_base: 0, cwd: parent.cwd.clone(), open_key: parent.open_key.clone(), mnt_ns: parent.mnt_ns.clone_shallow(), ns_flags: parent.ns_flags, seccomp_mode: parent.seccomp_mode, seccomp_filters: parent.seccomp_filters, cap_permitted: parent.cap_permitted, cap_effective: parent.cap_effective, sig_mask: parent.sig_mask, pid_ns: child_pid_ns, pending_pid_ns: 0, net_ns: child_net_ns, pending_net_ns: 0, uts: parent.uts.clone_shallow(), fd_written: parent.fd_written.clone(),
        pending_pipe: None, pending_pipe_reply: None, pending_pipe_nr: 0, pending_pipe_args: [0; 6],
        pending_epoll: None,
        pending_poll: None,
        pending_select: None,
        futex_wait: None, flock_wait: None, sig: parent.sig.clone(),
        threads: Vec::new(), is_thread: false, group_id: 0,
        itimer_next: 0, itimer_interval: 0, clear_child_tid: 0, first_sys_ms: 0, last_sys_ms: 0,
        uid: parent.uid, euid: parent.euid, gid: parent.gid, egid: parent.egid,
    };
    for (_, f) in child.fds.iter() { inc_pipe_end(f); }
    // COW fork: share the parent's materialised Frames read-only with the child.
    // /dev/fb0 pages are zone framebuffer SharedPages: they are NOT COW-shared
    // (writes must stay visible to the zone). Drop them from the COW set and let
    // the child fault them in via the fb External tag / handle_fault.
    for (&va, pg) in parent.pages.iter() { let _ = (va, pg); }
    // (fb pages keep fb=true; see the mapping loop below)
    // and protect the parent's PTEs read-only. The first write in either process
    // faults and handle_fault copies the page. Kernel c035a4f fixed the #PF
    // shared-IST stack bug that corrupted the child's trap frame (#18), and
    // #16 (cf76bcc) made VSPACE_PROTECT invalidate the parent's writable TLB.
    split_all_huge(parent);
    // Shared 2 MiB huge frames (e.g. the displayd framebuffer arena) are
    // mapped into the child at the same 2 MiB VAs, never COW-split.
    let shared_huge: Vec<(u64, HugePage)> = parent.huge.iter()
        .filter(|(_, hp)| hp.shared).map(|(&hb, &hp)| (hb, hp)).collect();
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
            child.pages.insert(va, Page { slot: pg.slot, objid: oid, cow: np0, fb: false, shm: false, fcache: false, patched: pg.patched });
        }
        if np0 {
            let r = e::vspace_protect_range(parent.vspace, va0, n as u64, ro0);
            if stats_enabled() && parent.pid == 1 && va0 <= 0x801fff3000 && 0x801fff3000 < va0 + (n as u64) * 0x1000 {
                console(b"[lsrv] fork protect stack pid=1 va0="); hex(va0);
                console(b" n="); putn(n as u64); console(b" r="); putn(r);
                console(b" ro0="); hex(ro0 as u64); console(b" np0="); putn(if np0 {1} else {0});
                console(b"\n");
            }
            if r != n as u64 {
                for k in i..j {
                    let (va, _) = pages_sorted[k];
                    let _ = e::vspace_protect(parent.vspace, va, ro0);
                }
                if stats_enabled() {
                    console(b"[lsrv] fork protect partial pid="); putn(parent.pid as u64);
                    console(b" va0="); hex(va0); console(b" n="); putn(n as u64);
                    console(b" r="); putn(r); console(b"\n");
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
    for &(hb, hp) in shared_huge.iter() {
        if e::vspace_map_rights(child.vspace, hp.slot, hb, hp.rights) {
            child.huge.insert(hb, hp);
        }
    }
    // Map the zone framebuffer SharedPages into the child VSpace (zero-copy
    // shared with the parent; /dev/fb0 is shared memory, not COW).
    for (&va, pg) in parent.pages.iter() {
        if pg.fb {
            if e::map_into(tid, pg.slot, va).is_some() {
                child.pages.insert(va, Page { slot: pg.slot, objid: 0, cow: false, fb: true, shm: false, fcache: false , patched: false });
            }
            continue;
        }
        if pg.shm {
            // Shared-memory object mapping (or DRM dumb buffer): both
            // processes share the same Frame writable (no COW break).
            let r = vma_for(parent, va).map(|v| v.rights).unwrap_or(P_READ | P_WRITE | P_USER);
            if e::vspace_map_rights(child.vspace, pg.slot, va, r) {
                if let Some(vm) = vma_for(parent, va) {
                    if let Some(id) = shm_tag_of(&vm.backing) {
                        if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) { sf.refs += 1; }
                    }
                }
                child.pages.insert(va, Page { slot: pg.slot, objid: 0, cow: false, fb: false, shm: true, fcache: false , patched: false });
            }
            continue;
        }
        if pg.fcache {
            // Shared read-only file-cache page: map the same Frame read-only
            // in the child (writes on either side break COW privately).
            let r = vma_for(parent, va).map(|v| v.rights & !P_WRITE).unwrap_or(P_READ | P_USER);
            if e::vspace_map_rights(child.vspace, pg.slot, va, r) {
                child.pages.insert(va, Page { slot: pg.slot, objid: 0, cow: true, fb: false, shm: false, fcache: true, patched: pg.patched });
            }
        }
    }
    child.tid = tid;
    if e::write_regs(tid, &w[..TF_WORDS]).is_none() { return None; }
    // NOTE: CLONE_CHILD_SETTID / CLONE_PARENT_SETTID publication for fork
    // children was tried here (gwrite(&mut child, cctid, ...)) but reverted:
    // gwrite writes the shared COW Frame directly without a COW break, so the
    // parent's stack got corrupted (x11_launcher stack smashing).  The child
    // inherits the parent's register state and the kernel/glibc fork path does
    // not need the settid word for correctness here.
    if stats_enabled() {
        let mut rb = [0u64; 52];
        if e::read_regs(tid, &mut rb).is_some() {
            if rb[R_RIP] != w[R_RIP] || rb[R_RSP] != w[R_RSP] || rb[R_RAX] != 0 {
                console(b"[lsrv] fork regs mismatch tid="); putn(tid as u64);
                console(b" rip="); hex(rb[R_RIP]); console(b"/"); hex(w[R_RIP]);
                console(b" rsp="); hex(rb[R_RSP]); console(b"/"); hex(w[R_RSP]);
                console(b" rax="); hex(rb[R_RAX]); console(b"\n");
            }
        }
    }
    if !e::set_fault_endpoint(tid, Some(unsafe { HANDLER_EP })) { return None; }
    if !e::set_delegate(tid, true) { return None; }
    if child.fs_base != 0 { let _ = e::set_tls(tid, child.fs_base); }
    if !e::start_task(tid) { return None; }
    if stats_enabled() {
        static mut FDBG: u32 = 0;
        unsafe {
            if FDBG < 12 {
                FDBG += 1;
                console(b"[lsrv] fork child pid="); putn(pid as u64);
                console(b" tid="); putn(tid as u64);
                console(b" rip="); hex(w[R_RIP]);
                console(b" rsp="); hex(w[R_RSP]);
                console(b" fs="); hex(child.fs_base);
                console(b" parent="); putn(parent.pid as u64);
                console(b"\n");
            }
        }
    }
    Some(child)
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    e::console_write(b"[lsrv] panic: ");
    if let Some(m) = info.message().as_str() {
        e::console_write(m.as_bytes());
        e::console_write(b" @ ");
    }
    if let Some(l) = info.location() {
        e::console_write(l.file().as_bytes()); e::console_write(b":");
        let mut n = l.line(); let mut b = [0u8; 12]; let mut k = 0;
        if n == 0 { b[0] = b'0'; k = 1; }
        while n > 0 { b[k] = b'0' + (n % 10) as u8; k += 1; n /= 10; }
        let mut i = k; while i > 0 { i -= 1; e::console_write(&b[i..i+1]); }
    }
    e::console_write(b"\n");
    loop { e::yield_now(); }
}

e::easy_entry!(main);

// ---- P1 helpers: positional file IO / raw byte writes / pipe buffer append ----
fn proc_read_at(p: &mut Proc, fd: i32, ptr: u64, len: usize, off: usize) -> i64 {
    if let Some(f) = p.fds.get(fd).cloned() {
        let v = vfs();
        if f.file >= v.nodes.len() { return -9; }
        let size = v.size_of(f.file);
        if off as u64 >= size { return 0; }
        let n = core::cmp::min(len as u64, size - off as u64) as usize;
        match vfs().read_at(f.file, off, n) {
            Ok(tmp) => gwrite(p, ptr, &tmp) as i64,
            Err(_) => 0,
        }
    } else { -9 }
}
fn proc_write_at(p: &mut Proc, fd: i32, ptr: u64, len: usize, off: usize) -> i64 {
    if let Some(f) = p.fds.get(fd).cloned() {
        let mut tmp = alloc::vec![0u8; len];
        let got = gread(p, ptr, &mut tmp);
        let v = vfs();
        let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(e) => return e };
        let d = &mut v.nodes[i].data;
        let end = off + got;
        if end > d.len() { d.resize(end, 0); }
        d[off..end].copy_from_slice(&tmp[..got]);
        got as i64
    } else { -9 }
}
/// Write raw bytes to an fd (regular file / shm / pipe write end / stdout).
fn proc_write_bytes(p: &mut Proc, fd: i32, data: &[u8]) -> usize {
    if data.is_empty() { return 0; }
    if (fd == 1 || fd == 2) && p.fds.get(fd).is_none() {
        crate::abi::console_write(data);
        return data.len();
    }
    if let Some(f) = p.fds.get(fd).cloned() {
        // Console copy (dup'ed 0/1/2): write through to the console.
        if f.is_dev == 23 {
            crate::abi::console_write(data);
            return data.len();
        }
        if f.is_dev == 1 || f.is_dev == 22 { return data.len(); } // /dev/null, /dev/kmsg
        if let Some((id, is_write)) = fd_pipe_end(&f) {
            if !is_write { return 0; }
            let ps = pipes();
            if id >= ps.len() || ps[id].readers == 0 { return 0; }
            let room = PIPE_CAP.saturating_sub(ps[id].buf.len());
            let n = core::cmp::min(data.len(), room);
            ps[id].buf.extend_from_slice(&data[..n]);
            return n;
        }
        if f.is_dev == 14 {
            let id = f.file;
            let end = f.pos + data.len();
            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) {
                if end > sf.size { sf.size = end; }
            } else { return 0; }
            let mut done = 0usize;
            while done < data.len() {
                let off = f.pos + done;
                let pg = (off / 4096) as u64;
                let poff = off % 4096;
                let n = core::cmp::min(data.len() - done, 4096 - poff);
                if let Some(slot) = shm_page_slot(id, pg) {
                    frame_write(slot, poff, &data[done..done + n]);
                } else {
                    break;
                }
                done += n;
            }
            if let Some(ff) = p.fds.get_mut(fd) { ff.pos += done; }
            return done;
        }
        // regular file: append at current pos
        let v = vfs();
        let i = match v.upper_materialised(f.file) { Ok(i) => i, Err(_) => return 0 };
        let d = &mut v.nodes[i].data;
        let pos = f.pos;
        let end = pos + data.len();
        if end > d.len() { d.resize(end, 0); }
        d[pos..end].copy_from_slice(data);
        if let Some(ff) = p.fds.get_mut(fd) { ff.pos = end; }
        return data.len();
    }
    0
}
