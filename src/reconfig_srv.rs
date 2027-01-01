//! `/dev/easyos-reconfig` bridge + optional `IF_RECONFIG` server endpoint.
//!
//! The guest `reconfigured` process publishes the evaluated per-zone service
//! plan through the device (ioctl RECONF_PLAN_SET), and linuxserver exposes
//! that plan over an optional `IF_RECONFIG` endpoint (interface kind 27) so
//! each zone's `zoned` manager can reconcile its own dynamic instances
//! (P0-2 shared configuration evaluator: one evaluator, many zones).
//!
//! Plan wire format written by the guest (non-zero bytes):
//!   [u32 zone_count] then per zone: [u32 zone][u32 nsvc][u64 name_hash]...
//! IF_RECONFIG ops (word messages):
//!   OP_PING (1)             -> PING_MAGIC
//!   OP_PLAN_COUNT (2) w0=zone -> number of desired instances (0 = none)
//!   OP_PLAN_ITEM (3) w0=zone, w1=i -> service name hash (u32) or ENOENT
//!   OP_GEN (4)              -> plan generation (incremented per RECONF_PLAN_SET)

use crate::alloc::vec::Vec;
use easy_svc::reconfig as proto;

pub struct ReconfPlan {
    zones: Vec<(u32, Vec<u32>)>,
    pub gen: u64,
}

impl ReconfPlan {
    pub const fn new() -> ReconfPlan { ReconfPlan { zones: Vec::new(), gen: 0 } }

    pub fn set(&mut self, data: &[u8]) {
        let rd32 = |o: usize| -> Option<u32> {
            if o + 4 <= data.len() {
                Some(u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]))
            } else { None }
        };
        let rd64 = |o: usize| -> Option<u64> {
            if o + 8 <= data.len() {
                Some(u64::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3],
                                          data[o + 4], data[o + 5], data[o + 6], data[o + 7]]))
            } else { None }
        };
        let Some(zc) = rd32(0) else { return };
        let mut off = 4usize;
        let mut zones: Vec<(u32, Vec<u32>)> = Vec::new();
        for _ in 0..zc.min(64) {
            let (Some(z), Some(n)) = (rd32(off), rd32(off + 4)) else { break };
            off += 8;
            let mut hashes: Vec<u32> = Vec::new();
            for _ in 0..n.min(32) {
                let Some(h) = rd64(off) else { break };
                off += 8;
                hashes.push(h as u32);
            }
            zones.push((z, hashes));
        }
        self.zones = zones;
        self.gen += 1;
    }

    fn zone(&self, z: u32) -> Option<&Vec<u32>> {
        self.zones.iter().find(|(id, _)| *id == z).map(|(_, v)| v)
    }

    pub fn count(&self, z: u32) -> u64 { self.zone(z).map(|v| v.len() as u64).unwrap_or(0) }

    pub fn item(&self, z: u32, i: u32) -> Option<u32> { self.zone(z).and_then(|v| v.get(i as usize).copied()) }

    /// Handle one IF_RECONFIG request; returns the reply envelope word.
    pub fn call(&self, op: u32, w0: u64, w1: u64) -> u64 {
        match op {
            proto::OP_PING => proto::PING_MAGIC,
            proto::OP_PLAN_COUNT => self.count(w0 as u32),
            proto::OP_PLAN_ITEM => match self.item(w0 as u32, w1 as u32) {
                Some(h) => h as u64,
                None => (1u64 << 63) | proto::ENOENT as u64,
            },
            proto::OP_GEN => self.gen,
            _ => (1u64 << 63) | easy_svc::errno::ENOSYS as u64,
        }
    }
}
