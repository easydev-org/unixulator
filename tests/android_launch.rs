//! android_launch.rs — base-linux launcher for the Android-on-linuxserver test.
//!
//! Mirrors easy-os-cube\tests\zone_linux_rootfs.rs but lives in the unixulator
//! repo so Android ABI work is self-contained here. Embeds imagefs_rs,
//! linuxserver and a CUBEIMG1 rootfs image; spawns both servers through the
//! easyrt microkernel mechanism emulation and waits for the guest command.
#![no_std]
#![no_main]
#![allow(unsafe_code)]

use easyrt as e;

const IMAGEFS_ELF: &[u8] = include_bytes!("embed/imagefs");
const LINUXSERVER_ELF: &[u8] = include_bytes!("embed/linuxserver");
const ROOTFS_IMG: &[u8] = include_bytes!("embed/rootfs.img");

fn find_ep(name: &[u8]) -> u64 {
    let slot = match e::cap_slot_named(e::CAP_ENDPOINT, name) {
        Some(s) => s,
        None => { e::log(0xCE01); e::exit(1) }
    };
    match e::cap_objid(slot) { Some(x) => x, None => { e::log(0xCE02); e::exit(1) } }
}

fn main() -> ! {
    e::log(0xCE00);
    let fs_open = match e::create_endpoint(e::CAP_SEND | e::CAP_RECV | e::CAP_GRANT) {
        Some(s) => s, None => { e::log(0xCE03); e::exit(1) }
    };
    let pages = ((ROOTFS_IMG.len() + 4095) / 4096) as u64;
    let rgn = match e::region_create_scatter(pages) { Some(r) => r, None => { e::log(0xCE04); e::exit(1) } };
    let va = match e::region_map(rgn) { Some(v) => v, None => { e::log(0xCE05); e::exit(1) } };
    unsafe { core::ptr::copy_nonoverlapping(ROOTFS_IMG.as_ptr(), va as *mut u8, ROOTFS_IMG.len()); }
    e::log(0xCE10);

    let fpid = match e::spawn_suspended(IMAGEFS_ELF) { Some(p) => p, None => { e::log(0xCE06); e::exit(1) } };
    let _ = e::cap_copy_named(rgn, fpid as usize, e::CAP_READ | e::CAP_WRITE, b"cube-image");
    let _ = e::cap_copy_named(fs_open, fpid as usize, e::CAP_SEND | e::CAP_RECV | e::CAP_GRANT, b"fs-open");
    if let Some(sp) = e::build_startup_page(&[b"imagefs"], &[], &[]) { let _ = e::map_into(fpid as usize, sp, e::STARTUP_VA); }
    let _ = e::start_task(fpid);
    e::log(0xCE11);

    let lpid = match e::spawn_suspended(LINUXSERVER_ELF) { Some(p) => p, None => { e::log(0xCE07); e::exit(1) } };
    let _ = e::cap_copy_named(fs_open, lpid as usize, e::CAP_SEND, b"fs-open-send");
    if let Some(sp) = e::build_startup_page(&[b"linuxserver"], &[], &[]) { let _ = e::map_into(lpid as usize, sp, e::STARTUP_VA); }
    let _ = e::start_task(lpid);
    e::log(0xCE12);
    #[cfg(target_os = "linux")]
    let code = e::linux::wait_child(lpid as isize);
    #[cfg(not(target_os = "linux"))]
    let code = e::wait(lpid);
    e::log(0xCE20 | (((code & 0xff) as u64) << 16));
    e::exit(if code == 0 { 0 } else { 1 })
}

e::easy_entry!(main);
