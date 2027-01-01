//! freebsdserver — the second lator binary (P3-5): a ring-3 service built on
//! `easy-svc::session` that runs the FreeBSD personality self-test over
//! `easy-abirt` + `ux-unix` at startup and prints `FREEBSD_LATOR_OK`.

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use easyrt as e;
use easy_svc::{session, startup, Request, Server};
// easy-alloc provides the #[global_allocator] required by the alloc crate.
extern crate easy_alloc;

const OP_PING: u32 = 1;
const OP_SELFTEST: u32 = 2;
const PING_MAGIC: u64 = 0x4642_5344_4c54; // "FBSDLT"

struct FreeBsdSrv;

impl Server for FreeBsdSrv {
    fn handle(&mut self, req: Request) -> session::Action {
        match req.op {
            OP_PING => session::Action::Reply(session::Reply::ok(PING_MAGIC)),
            OP_SELFTEST => {
                let ok = freebsd_lator::selftest(|b| e::console_write(b));
                session::Action::Reply(session::Reply::ok(if ok { 1 } else { 0 }))
            }
            _ => session::Action::Reply(session::Reply::err(easy_svc::errno::ENOSYS)),
        }
    }
}

fn main() -> ! {
    unsafe {
        let ep = startup::cap_slot(0).unwrap_or(0);
        let reply = startup::cap_slot(1).unwrap_or(0);
        if ep == 0 || reply == 0 {
            e::console_write(b"[freebsdserver] missing caps\n");
            e::exit(1);
        }
        let ok = freebsd_lator::selftest(|b| e::console_write(b));
        if ok {
            e::console_write(b"[freebsdserver] easy-abirt + ux-unix selftest ok\n");
            e::console_write(b"FREEBSD_LATOR_OK\n");
        } else {
            e::console_write(b"FREEBSD_LATOR_FAIL\n");
            e::exit(1);
        }
        session::serve(ep, reply, FreeBsdSrv)
    }
}

e::easy_entry!(main);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    e::console_write(b"[freebsdserver] panic\n");
    e::exit(127)
}
