// ashmem.rs — /dev/ashmem + memfd sealing emulation (included from main.rs).
//
// Android 15 libcutils (ashmem-dev.cpp) first probes /proc/sys/kernel/random/boot_id
// to build /dev/ashmem<boot_id>, falls back to /dev/ashmem, then checks that the
// fd is a character device with a non-zero st_rdev.  ASHMEM_SET_SIZE carries the
// size by value; ASHMEM_GET_SIZE / ASHMEM_GET_PROT_MASK return the value as the
// ioctl result.
//
// The backing store is the existing ShmFile object (shared frames), so MAP_SHARED
// mappings and fd passing through binder work unchanged.

const ASHMEM_SET_NAME: u64 = 0x4100_7701;
const ASHMEM_GET_NAME: u64 = 0x8100_7702;
const ASHMEM_SET_SIZE: u64 = 0x4008_7703;
const ASHMEM_GET_SIZE: u64 = 0x0000_7704;
const ASHMEM_SET_PROT_MASK: u64 = 0x4008_7705;
const ASHMEM_GET_PROT_MASK: u64 = 0x0000_7706;
const ASHMEM_PIN: u64 = 0x4008_7707;
const ASHMEM_UNPIN: u64 = 0x4008_7708;
const ASHMEM_GET_PIN_STATUS: u64 = 0x0000_7709;
const ASHMEM_PURGE_ALL_CACHES: u64 = 0x0000_770a;
const ASHMEM_GET_FILE_ID: u64 = 0x8008_770b;

/// st_rdev reported for every ashmem fd (major 10, minor 55 — a plausible
/// misc-device number; only equality with the value read at open matters).
const ASHMEM_RDEV: u64 = (10 << 8) | 55;

/// ioctl handler for an ashmem/memfd/shm fd (is_dev == 14).
fn ashmem_ioctl(p: &mut Proc, id: usize, req: u64, arg: u64) -> i64 {
    let is_ashmem = match shm_files().get(id).and_then(|x| x.as_ref()) {
        Some(f) => f.ashmem,
        None => return -9,
    };
    match req {
        ASHMEM_SET_NAME => {
            if arg == 0 { return -14; }
            let mut b = [0u8; 256];
            let n = gread(p, arg, &mut b).min(256);
            let len = b[..n].iter().position(|&c| c == 0).unwrap_or(n);
            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) {
                sf.name = b[..len].to_vec();
            }
            0
        }
        ASHMEM_GET_NAME => {
            if arg == 0 { return -14; }
            let mut out = [0u8; 256];
            if let Some(sf) = shm_files().get(id).and_then(|x| x.as_ref()) {
                let n = sf.name.len().min(255);
                out[..n].copy_from_slice(&sf.name[..n]);
            }
            gwrite(p, arg, &out);
            0
        }
        ASHMEM_SET_SIZE => {
            let size = arg as usize;
            if size > (256 << 20) { return -22; }
            if !is_ashmem { return -22; }
            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) {
                if sf.size != 0 && sf.size != size { return -22; }
                sf.size = size;
            }
            0
        }
        ASHMEM_GET_SIZE => {
            match shm_files().get(id).and_then(|x| x.as_ref()) {
                Some(sf) => sf.size as i64,
                None => -9,
            }
        }
        ASHMEM_SET_PROT_MASK => {
            if let Some(sf) = shm_files().get_mut(id).and_then(|x| x.as_mut()) {
                sf.prot_mask = arg as u32 & 3;
            }
            0
        }
        ASHMEM_GET_PROT_MASK => {
            match shm_files().get(id).and_then(|x| x.as_ref()) {
                Some(sf) => sf.prot_mask as i64,
                None => -9,
            }
        }
        ASHMEM_PIN | ASHMEM_UNPIN => {
            // struct ashmem_pin { u32 offset; u32 len; } — all pages stay resident
            0
        }
        ASHMEM_GET_PIN_STATUS => 0,
        ASHMEM_PURGE_ALL_CACHES => 0,
        ASHMEM_GET_FILE_ID => {
            if arg != 0 { gwrite(p, arg, &(id as u64).to_le_bytes()); }
            0
        }
        _ => -25, // ENOTTY
    }
}

/// Allocate a new ashmem region (open("/dev/ashmem")).
fn ashmem_create() -> Option<usize> {
    shm_create_ex(0, None, true)
}

/// fstat for an fd whose is_dev == 14 (ashmem char device / memfd regular file).
fn shm_fstat(f: &Fd, st: &mut [u8; 144]) -> bool {
    let sf = match shm_files().get(f.file).and_then(|x| x.as_ref()) {
        Some(s) => s,
        None => return false,
    };
    if sf.ashmem {
        stat_mode(st, 0o020666, sf.size as u64, 800 + f.file as u64);
        st[40..48].copy_from_slice(&ASHMEM_RDEV.to_le_bytes());
    } else {
        stat_mode(st, 0o100777, sf.size as u64, 800 + f.file as u64);
    }
    true
}

/// fcntl F_GET_SEALS / F_ADD_SEALS on memfd / ashmem shm fds.
fn shm_fcntl_seals(id: usize, cmd: i32, arg: u64) -> i64 {
    let sf = match shm_files().get_mut(id).and_then(|x| x.as_mut()) {
        Some(s) => s,
        None => return -9,
    };
    const F_SEAL_SEAL: u32 = 0x0001;
    const F_SEAL_SHRINK: u32 = 0x0002;
    const F_SEAL_GROW: u32 = 0x0004;
    const F_SEAL_WRITE: u32 = 0x0008;
    const F_SEAL_FUTURE_WRITE: u32 = 0x0010;
    match cmd {
        1033 => { // F_ADD_SEALS
            if sf.seals & F_SEAL_SEAL != 0 { return -1; } // EPERM
            let want = arg as u32;
            if want & !(F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
                return -22;
            }
            sf.seals |= want;
            0
        }
        1034 => sf.seals as i64, // F_GET_SEALS
        _ => -25,
    }
}
