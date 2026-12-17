//! linuxserver — a user-space Linux ABI kernel server on easyos (route B).
//!
//! The server embeds a static Linux ELF (built at 0x80_0000_0000), parses its
//! PT_LOAD segments itself, builds a VSpace out of Frame objects, creates a TCB
//! bound to that VSpace, and delegates the guest's Linux syscalls through the
//! kernel's shared trap-frame page (TCB.SetTrapFrame/SetHandler/Resume).
//!
//! It implements the minimal Linux syscall set needed by the guest:
//!   write(1), mmap(9), exit(60), exit_group(231), getpid(39), brk(12)
//! plus a demand-pager: a fault event allocates a frame and maps it into the
//! guest VSpace at the faulting address, then resumes.
//!
//! No SUP_* debugger syscalls and no cross-address-space copies: the server
//! holds the Frame caps and maps them into its own space to read/write guest
//! memory, and into the guest VSpace with VSPACE_MAP.
#![no_std]
#![no_main]

use easyrt as e;

const GUEST: &[u8] = include_bytes!("guest.elf");

// x86_64 TrapFrame word indices inside the shared trap-frame page.
const R_RAX: usize = 14;
const R_RDI: usize = 9;
const R_RSI: usize = 10;
const R_RDX: usize = 11;
const R_R10: usize = 5;
const R_R8: usize = 7;
const R_R9: usize = 6;

// map:: permission bits (kernel arch-neutral).
const P_READ: u8 = 1;
const P_WRITE: u8 = 2;
const P_USER: u8 = 4;

const MAX_PAGES: usize = 1024;

#[derive(Clone, Copy)]
struct Page { va: u64, slot: usize }
static mut PAGES: [Page; MAX_PAGES] = [Page { va: 0, slot: 0 }; MAX_PAGES];
static mut NPAGES: usize = 0;

fn add_page(va: u64, slot: usize) {
    unsafe {
        let n = NPAGES;
        if n < MAX_PAGES {
            PAGES[n] = Page { va: va & !0xfff, slot };
            NPAGES = n + 1;
        }
    }
}

fn page_for(va: u64) -> Option<usize> {
    let va = va & !0xfff;
    unsafe {
        let n = NPAGES;
        for i in 0..n {
            if PAGES[i].va == va { return Some(PAGES[i].slot); }
        }
    }
    None
}

fn rd64(va: usize, idx: usize) -> u64 {
    let s = e::slice_at(va, 64 * 8);
    let mut v = 0u64;
    for k in 0..8 { v |= (s[idx * 8 + k] as u64) << (k * 8); }
    v
}

fn wr64(va: usize, idx: usize, v: u64) {
    let s = e::slice_at_mut(va, 64 * 8);
    for k in 0..8 { s[idx * 8 + k] = ((v >> (k * 8)) & 0xff) as u8; }
}

/// Read `len` bytes from guest VA using the server's page table. Each page's
/// Frame is mapped into the server via map_frame (same physical page).
fn guest_read(va: u64, out: &mut [u8]) -> usize {
    let mut done = 0usize;
    while done < out.len() {
        let cur = va + done as u64;
        let slot = match page_for(cur) { Some(s) => s, None => break };
        let sva = match e::map_frame(slot) { Some(v) => v as u64, None => break };
        let off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - off, out.len() - done);
        let src = e::slice_at((sva + off as u64) as usize, chunk);
        out[done..done + chunk].copy_from_slice(src);
        done += chunk;
    }
    done
}

fn guest_write(va: u64, data: &[u8]) -> usize {
    let mut done = 0usize;
    while done < data.len() {
        let cur = va + done as u64;
        let slot = match page_for(cur) { Some(s) => s, None => break };
        let sva = match e::map_frame(slot) { Some(v) => v as u64, None => break };
        let off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - off, data.len() - done);
        let dst = e::slice_at_mut((sva + off as u64) as usize, chunk);
        dst.copy_from_slice(&data[done..done + chunk]);
        done += chunk;
    }
    done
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

/// Map one fresh zeroed Frame at guest `va` with `rights`, record it in the
/// server's VA table, and return its cap slot.
fn map_fresh(vspace: usize, va: u64, rights: u8) -> Option<usize> {
    let slot = e::frame_create()?;
    if !e::vspace_map_rights(vspace, slot, va & !0xfff, rights) { return None; }
    add_page(va, slot);
    Some(slot)
}

/// Map an existing frame cap at guest `va`.
fn map_existing(vspace: usize, slot: usize, va: u64, rights: u8) -> bool {
    if !e::vspace_map_rights(vspace, slot, va & !0xfff, rights) { return false; }
    add_page(va, slot);
    true
}

fn rd16(d: &[u8], o: usize) -> u64 { u16::from_le_bytes([d[o], d[o+1]]) as u64 }
fn rd32(d: &[u8], o: usize) -> u64 { u32::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3]]) as u64 }
fn rd64b(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3],d[o+4],d[o+5],d[o+6],d[o+7]])
}

fn main() -> ! {
    console(b"[lsrv] linux server up\n");

    // --- parse the guest ELF (ET_EXEC, static, no PT_INTERP) ---
    if GUEST.len() < 64 || &GUEST[0..4] != b"\x7fELF" || GUEST[4] != 2 {
        console(b"[lsrv] bad guest ELF\n"); e::exit(1);
    }
    let e_entry = rd64b(GUEST, 24);
    let e_phoff = rd64b(GUEST, 32);
    let e_phent = rd16(GUEST, 54) as usize;
    let e_phnum = rd16(GUEST, 56) as usize;

    let vspace = match e::vspace_create() { Some(v) => v, None => { console(b"[lsrv] vspace_create fail\n"); e::exit(2) } };

    let mut stack_top: u64 = 0;
    for i in 0..e_phnum {
        let o = e_phoff as usize + i * e_phent;
        if o + 56 > GUEST.len() { break; }
        let p_type = rd32(GUEST, o);
        if p_type != 1 { continue; } // PT_LOAD
        let p_offset = rd64b(GUEST, o + 8);
        let p_vaddr = rd64b(GUEST, o + 16);
        let p_filesz = rd64b(GUEST, o + 32);
        let p_memsz = rd64b(GUEST, o + 40);
        let p_flags = rd32(GUEST, o + 4);
        let rights = P_READ | P_USER | if p_flags & 2 != 0 { P_WRITE } else { 0 };
        let start = p_vaddr & !0xfff;
        let end = (p_vaddr + p_memsz + 0xfff) & !0xfff;
        let mut va = start;
        while va < end {
            let slot = match map_fresh(vspace, va, rights) {
                Some(s) => s, None => { console(b"[lsrv] map segment fail\n"); e::exit(3) }
            };
            // copy the file bytes that fall in this page
            let page_lo = va;
            let page_hi = va + 0x1000;
            let f_lo = core::cmp::max(page_lo, p_vaddr);
            let f_hi = core::cmp::min(page_hi, p_vaddr + p_filesz);
            if f_hi > f_lo {
                let len = (f_hi - f_lo) as usize;
                let foff = (p_offset + (f_lo - p_vaddr)) as usize;
                let sva = match e::map_frame(slot) { Some(v) => v as usize, None => e::exit(4) };
                let dst = e::slice_at_mut(sva + (f_lo - page_lo) as usize, len);
                dst.copy_from_slice(&GUEST[foff..foff + len]);
            }
            va += 0x1000;
        }
    }

    // --- guest stack: 8 pages ending at 0x80_2000_0000 ---
    stack_top = 0x80_2000_0000;
    let stack_pages: u64 = 8;
    let stack_lo = stack_top - stack_pages * 0x1000;
    let mut sva = stack_lo;
    while sva < stack_top {
        if map_fresh(vspace, sva, P_READ | P_WRITE | P_USER).is_none() {
            console(b"[lsrv] stack map fail\n"); e::exit(5);
        }
        sva += 0x1000;
    }
    // initial Linux stack: argc=1, argv=[path], NULL, envp NULL, auxv AT_NULL
    let sp0 = stack_top - 16;
    // write argv string at sp0-64
    let argstr = b"/bin/guest\0";
    let arg_va = sp0 - 64;
    guest_write(arg_va, argstr);
    // layout: [argc][argv0][0][0][AT_NULL,0]
    let frame_va = sp0 - 8 * 5;
    let mut w = [0u64; 5];
    w[0] = 1; w[1] = arg_va; w[2] = 0; w[3] = 0; w[4] = 0;
    let mut bytes = [0u8; 40];
    for i in 0..5 { bytes[i*8..i*8+8].copy_from_slice(&w[i].to_le_bytes()); }
    guest_write(frame_va, &bytes);
    let init_sp = frame_va;

    // --- trap-frame page + notification ---
    let notif = match e::create_notification(e::CAP_RECV | e::CAP_GRANT) {
        Some(n) => n, None => { console(b"[lsrv] notif fail\n"); e::exit(6) }
    };
    let tf_slot = match e::frame_create() { Some(f) => f, None => { console(b"[lsrv] tf fail\n"); e::exit(7) } };
    let tf_va = match e::map_frame(tf_slot) { Some(v) => v as usize, None => { console(b"[lsrv] tf map fail\n"); e::exit(8) } };

    // --- create the guest TCB in the VSpace ---
    let tid = match e::create_task_in_vspace(vspace, e_entry, init_sp, 0) {
        Some(t) => t, None => { console(b"[lsrv] create_task fail\n"); e::exit(9) }
    };
    if !e::set_trap_frame(tid, Some(tf_slot)) { console(b"[lsrv] set_trap_frame fail\n"); e::exit(10); }
    if !e::set_handler(tid, notif) { console(b"[lsrv] set_handler fail\n"); e::exit(11); }
    if !e::start_task(tid) { console(b"[lsrv] start_task fail\n"); e::exit(12); }

    // --- serve syscalls / faults ---
    loop {
        let _ = e::wait_notify(notif);
        let event = rd64(tf_va, e::TF_EVENT);
        if event == e::TF_EVENT_SYSCALL {
            let nr = rd64(tf_va, R_RAX);
            let a0 = rd64(tf_va, R_RDI);
            let a1 = rd64(tf_va, R_RSI);
            let a2 = rd64(tf_va, R_RDX);
            let a3 = rd64(tf_va, R_R10);
            let a4 = rd64(tf_va, R_R8);
            let mut ret: u64 = (-38i64) as u64; // -ENOSYS
            match nr {
                1 => { // write(fd, buf, len)
                    let fd = a0;
                    let ptr = a1;
                    let len = core::cmp::min(a2 as usize, 4096);
                    let mut buf = [0u8; 4096];
                    let n = guest_read(ptr, &mut buf[..len]);
                    if fd == 1 || fd == 2 {
                        console(&buf[..n]);
                        ret = n as u64;
                    } else { ret = (-9i64) as u64; }
                }
                9 => { // mmap(addr, len, prot, flags, fd, off)

                    let addr = a0;
                    let len = (a1 + 0xfff) & !0xfff;
                    let flags = a3;
                    let fixed = flags & 0x10 != 0;
                    let base = if fixed && addr != 0 { addr & !0xfff } else {
                        // simple bump: 0x7000_0000_0000 + pages*0x1000
                        let n = unsafe { NPAGES } as u64;
                        0x7000_0000_0000u64 + n * 0x1000
                    };
                    let mut va = base;
                    let mut ok = true;
                    let mut rights = P_READ | P_USER;
                    if a2 & 2 != 0 { rights |= P_WRITE; }
                    while va < base + len {
                        if map_fresh(vspace, va, rights).is_none() { ok = false; break; }
                        va += 0x1000;
                    }
                    ret = if ok { base } else { (-12i64) as u64 };
                }
                12 => { // brk(addr): return current-ish end (we don't grow; report a fixed heap)
                    ret = 0x80_5000_0000;
                }
                39 => { ret = 1; } // getpid
                60 | 231 => { // exit / exit_group
                    console(b"[lsrv] guest exit\n");
                    let _ = e::task_kill(tid);
                    e::exit(0);
                }
                _ => {
                    console(b"[lsrv] unhandled syscall nr="); putn(nr); console(b"\n");
                    ret = (-38i64) as u64;
                }
            }
            wr64(tf_va, R_RAX, ret);
            if !e::resume_task(tid) {
                console(b"[lsrv] resume fail\n"); e::exit(13);
            }
        } else if event == e::TF_EVENT_FAULT {
            let faddr = rd64(tf_va, e::TF_FAULT_ADDR);
            let ferr = rd64(tf_va, e::TF_FAULT_ERR);
            let _ = (faddr, ferr);
            // Demand-pager: back the faulting page with a fresh frame.
            if map_fresh(vspace, faddr & !0xfff, P_READ | P_WRITE | P_USER).is_none() {
                console(b"[lsrv] pager map fail\n");
                let _ = e::task_kill(tid);
                e::exit(14);
            }
            if !e::resume_task(tid) { console(b"[lsrv] fault resume fail\n"); e::exit(15); }
        } else {
            console(b"[lsrv] unknown event\n");
            e::exit(16);
        }
    }
}

e::easy_entry!(main);
