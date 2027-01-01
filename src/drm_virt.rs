// drm_virt.rs — synthetic DRM/KMS device for Zone guests.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
//
// Some Wayland compositors (Hyprland/Aquamarine, mangowm/scenefx, cinnamon
// native) require a real DRM fd to build a GBM/EGL allocator or renderer.
// The zone has no `/dev/dri` (the displayd framebuffer is only /dev/fb0), so
// we synthesize:
//   * /dev/dri/card0      (char 226:0)   KMS primary node
//   * /dev/dri/renderD128 (char 226:128) render node
//   * /sys/class/drm/card0, /sys/bus/.../drm/card0, /sys/dev/char/226:*,
//     /sys/bus/pci/devices/0000:00:02.0/{uevent,vendor,...} so libudev,
//     libdrm drmGetDevices2 and Mesa's loader find the device.
//   * ioctl handling for the DRM core/KMS subset used by libdrm, GBM and
//     Aquamarine: VERSION, GET_CAP, SET_CLIENT_CAP, MASTER, MODE_GETRESOURCES,
//     GETCRTC/SETCRTC, GETENCODER, GETCONNECTOR, GETPROPERTY/PROPBLOB,
//     OBJ_GETPROPERTIES, GETPLANERESOURCES/GETPLANE, CREATE_DUMB/MAP_DUMB,
//     ADDFB2, PAGE_FLIP, ATOMIC, SYNCOBJ stubs.
//
// Dumb buffers are backed by host heap memory; mmap() of the DRM fd maps
// pages on first touch.


pub const DRM_DEV_CARD: u8 = 18;
pub const DRM_DEV_RENDER: u8 = 19;

pub const DRM_MAJOR: u32 = 226;
pub const DRM_CARD_MINOR: u32 = 0;
pub const DRM_RENDER_MINOR: u32 = 128;

// ---- KMS object ids ----
const CRTC_ID: u32 = 0x100;
const CONNECTOR_ID: u32 = 0x200;
const ENCODER_ID: u32 = 0x300;
const PLANE_PRIMARY: u32 = 0x400;
const PLANE_CURSOR: u32 = 0x401;
const FB_ID_BASE: u32 = 0x500;
const BLOB_MODE: u32 = 0x600;
const BLOB_IN_FORMATS: u32 = 0x601;

// ---- property ids (any unique values; names matter to userspace) ----
const PROP_CRTC_ID: u32 = 1;
const PROP_ACTIVE: u32 = 2;
const PROP_MODE_ID: u32 = 3;
const PROP_FB_ID: u32 = 4;
const PROP_CRTC_X: u32 = 5;
const PROP_CRTC_Y: u32 = 6;
const PROP_CRTC_W: u32 = 7;
const PROP_CRTC_H: u32 = 8;
const PROP_SRC_X: u32 = 9;
const PROP_SRC_Y: u32 = 10;
const PROP_SRC_W: u32 = 11;
const PROP_SRC_H: u32 = 12;
const PROP_PLANE_TYPE: u32 = 13;
const PROP_IN_FORMATS: u32 = 14;
const PROP_EDID: u32 = 15;
const PROP_DPMS: u32 = 16;
const PROP_LINK_STATUS: u32 = 17;
const PROP_PATH: u32 = 18;
const PROP_CRTC_OUT_FENCE: u32 = 19;
const PROP_PLANE_IN_FENCE: u32 = 20;
const PROP_PLANE_FB_DAMAGE: u32 = 21;
const PROP_PLANE_HOTSPOT_X: u32 = 22;
const PROP_PLANE_HOTSPOT_Y: u32 = 23;
const PROP_PLANE_COLOR_RANGE: u32 = 24;
const PROP_PLANE_ROTATION: u32 = 25;

const OBJ_CRTC: u32 = 0xcccc_cccc;
const OBJ_CONNECTOR: u32 = 0xcccc_cccc; // libdrm passes ANY in practice
const OBJ_PLANE: u32 = 0xeeee_eeee;

#[derive(Clone)]
pub struct DrmDumb {
    pub handle: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub size: u64,
    /// pages of the dumb buffer (allocated lazily). key page -> Frame slot
    pub pages: BTreeMap<u64, usize>,
}

#[derive(Clone)]
pub struct DrmFb {
    pub id: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub handle: u32,
    pub pixel_format: u32,
}

pub struct DrmState {
    pub next_handle: u32,
    pub next_fb: u32,
    pub dumbs: BTreeMap<u32, DrmDumb>,
    pub fbs: BTreeMap<u32, DrmFb>,
    pub crtc_fb: u32,
    pub crtc_active: bool,
    pub crtc_mode_blob: u32,
    pub connector_crtc: u32,
    pub atomic_capable: bool,
}

static mut DRM: Option<DrmState> = None;

pub fn state() -> &'static mut DrmState {
    unsafe {
        if DRM.is_none() {
            DRM = Some(DrmState {
                next_handle: 1,
                next_fb: FB_ID_BASE,
                dumbs: BTreeMap::new(),
                fbs: BTreeMap::new(),
                crtc_fb: 0,
                crtc_active: false,
                crtc_mode_blob: 0,
                connector_crtc: 0,
                atomic_capable: false,
            });
        }
        DRM.as_mut().unwrap()
    }
}

fn put_u32(b: &mut [u8], off: usize, v: u32) { if off + 4 <= b.len() { b[off..off + 4].copy_from_slice(&v.to_le_bytes()); } }
fn put_u64(b: &mut [u8], off: usize, v: u64) { if off + 8 <= b.len() { b[off..off + 8].copy_from_slice(&v.to_le_bytes()); } }
fn get_u32(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() { return 0; }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn get_u64(b: &[u8], off: usize) -> u64 {
    if off + 8 > b.len() { return 0; }
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}

/// Write the 1024x768@60 modeline into a 68-byte drm_mode_modeinfo.
fn fill_modeinfo(b: &mut [u8]) {
    for x in b.iter_mut().take(68) { *x = 0; }
    put_u32(b, 0, 65000);          // clock kHz
    let w: u16 = 1024; let h: u16 = 768;
    let ha: u16 = 1024 + 24; let hb: u16 = 1024 + 160; let ht: u16 = 1344;
    let va: u16 = 768 + 3; let vb: u16 = 768 + 29; let vt: u16 = 806;
    b[4..6].copy_from_slice(&w.to_le_bytes());
    b[6..8].copy_from_slice(&ha.to_le_bytes());
    b[8..10].copy_from_slice(&hb.to_le_bytes());
    b[10..12].copy_from_slice(&ht.to_le_bytes());
    b[14..16].copy_from_slice(&h.to_le_bytes());
    b[16..18].copy_from_slice(&va.to_le_bytes());
    b[18..20].copy_from_slice(&vb.to_le_bytes());
    b[20..22].copy_from_slice(&vt.to_le_bytes());
    put_u32(b, 24, 60);            // vrefresh
    put_u32(b, 28, 5);             // flags: PHSYNC|NVSYNC
    put_u32(b, 32, 1 | 8);         // type: PREFERRED|DRIVER
    let name = b"1024x768";
    b[36..36 + name.len()].copy_from_slice(name);
}

fn write_str_field<F: FnOnce(&[u8])>(dst: &mut [u8], s: &[u8], f: F) {
    let n = core::cmp::min(s.len(), dst.len());
    dst[..n].copy_from_slice(&s[..n]);
    let _ = f(&dst[..n]);
}

/// Fill uevent content for a DRM node under drm_dir (e.g. "/sys/devices/.../drm/card0").
pub fn node_uevent(name: &str, minor: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"MAJOR=226\nMINOR=");
    let mut d = [0u8; 12]; let mut n = 0; let mut x = minor;
    if x == 0 { d[0] = b'0'; n = 1; }
    while x > 0 { d[n] = b'0' + (x % 10) as u8; n += 1; x /= 10; }
    for i in (0..n).rev() { v.push(d[i]); }
    v.extend_from_slice(b"\nDEVNAME=dri/");
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(b"\nDEVTYPE=drm_minor\n");
    v
}

/// Allocate (or return) the shared Frame slot backing page `pg` of dumb handle.
pub fn dumb_page_slot(handle: u32, pg: u64) -> Option<usize> {
    let st = state();
    let d = st.dumbs.get_mut(&handle)?;
    if let Some(&slot) = d.pages.get(&pg) { return Some(slot); }
    let (slot, _o) = crate::alloc_frame_zeroed()?;
    d.pages.insert(pg, slot);
    Some(slot)
}

pub fn dumb_meta(handle: u32) -> Option<(u32, u32, u32)> {
    let st = state();
    let d = st.dumbs.get(&handle)?;
    Some((d.width, d.height, d.pitch))
}

/// Add an fb and return its id; also marks the CRTC active.
pub fn add_fb(width: u32, height: u32, format: u32, handle: u32, pitches: [u32; 4]) -> u32 {
    let st = state();
    let id = st.next_fb;
    st.next_fb += 1;
    st.fbs.insert(id, DrmFb { id, width, height, pitch: pitches[0], handle, pixel_format: format });
    id
}

/// Full ioctl dispatch for a DRM fd (is_dev 18 = card0, 19 = renderD128).
/// Returns the kernel-style return value (0 or -errno). `req` is the raw
/// ioctl request word, `arg` the userspace pointer.
pub fn drm_ioctl(p: &mut crate::Proc, is_render: bool, req: u64, arg: u64) -> i64 {
    // Core DRM ioctls use type 0x64; high bits carry size/direction.
    let nr = (req & 0xff) as u32;
    let ty = ((req >> 8) & 0xff) as u32;
    let _sz = ((req >> 16) & 0x3fff) as usize;
    if ty != 0x64 { return -25; } // only 'd' (DRM) ioctls
    match nr {
        // ---- core ----
        0x00 => { // VERSION (struct drm_version, 64 bytes on x86_64)
            // layout: major@0 minor@4 patchlevel@8 name_len@16 name@24
            //         date_len@32 date@40 desc_len@48 desc@56
            let mut b = [0u8; 64];
            if crate::gread(p, arg, &mut b) < 64 { return -14; }
            let name: &[u8] = b"easyos-vdrm";
            let desc = b"easyos virtual DRM/KMS";
            let date = b"20260101";
            let name_len = get_u32(&b, 16) as usize;
            let date_len = get_u32(&b, 32) as usize;
            let desc_len = get_u32(&b, 48) as usize;
            put_u32(&mut b, 0, 2);
            put_u32(&mut b, 4, 0);
            put_u32(&mut b, 8, 0);
            put_u32(&mut b, 16, name.len() as u32);
            put_u32(&mut b, 32, date.len() as u32);
            put_u32(&mut b, 48, desc.len() as u32);
            if name_len > 0 { crate::gwrite(p, get_u64(&b, 24), &name); }
            if date_len > 0 { crate::gwrite(p, get_u64(&b, 40), date); }
            if desc_len > 0 { crate::gwrite(p, get_u64(&b, 56), desc); }
            crate::gwrite(p, arg, &b);
            0
        }
        0x0a => { // GEM_FLINK (drm_gem_flink: handle, name)
            let mut b = [0u8; 8];
            if crate::gread(p, arg, &mut b) < 8 { return -14; }
            let h = get_u32(&b, 0);
            put_u32(&mut b, 4, h.wrapping_add(0x1000));
            crate::gwrite(p, arg, &b);
            0
        }
        0x0b => { // GEM_OPEN (name, handle)
            let mut b = [0u8; 8];
            if crate::gread(p, arg, &mut b) < 8 { return -14; }
            let nm = get_u32(&b, 0);
            put_u32(&mut b, 4, nm.wrapping_sub(0x1000));
            crate::gwrite(p, arg, &b);
            0
        }
        0x09 => { 0 } // GEM_CLOSE
        0x0c => { // GET_CAP (drm_get_cap: capability u64, value u64)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) < 16 { return -14; }
            let cap = get_u64(&b, 0);
            let val: u64 = match cap {
                0x1 => 1,    // DUMB_BUFFER
                0x2 => 1,    // VBLANK_HIGH_CRTC
                0x3 => 24,   // DUMB_PREFERRED_DEPTH
                0x4 => 0,    // DUMB_PREFER_SHADOW
                0x5 => 3,    // PRIME (IMPORT|EXPORT)
                0x6 => 1,    // TIMESTAMP_MONOTONIC
                0x7 => 1,    // ASYNC_PAGE_FLIP
                0x8 => 64,   // CURSOR_WIDTH
                0x9 => 64,   // CURSOR_HEIGHT
                0x10 => 1,   // ADDFB2_MODIFIERS
                0x11 => 1,   // PAGE_FLIP_TARGET
                0x12 => 1,   // CRTC_IN_VBLANK_EVENT
                0x13 => 0,   // SYNCOBJ
                0x14 => 1,   // SYNCOBJ_TIMELINE
                0x15 => 1,   // ATOMIC_ASYNC_PAGE_FLIP
                _ => 0,
            };
            put_u64(&mut b, 8, val);
            crate::gwrite(p, arg, &b);
            0
        }
        0x0d => { // SET_CLIENT_CAP (capability u64, value u64)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) < 16 { return -14; }
            let cap = get_u64(&b, 0);
            let val = get_u64(&b, 8);
            match cap {
                2 => { state().atomic_capable = val != 0; 0 } // ATOMIC
                3 => { 0 }                                     // UNIVERSAL_PLANES
                4 => { 0 }                                     // STEREO
                5 => { 0 }                                     // ASPECT
                6 => { 0 }                                     // WRITEBACK_CONNECTOR
                _ => 0,
            }
        }
        0x1e | 0x1f => { 0 } // SET_MASTER / DROP_MASTER
        0x02 => { // GET_MAGIC (drm_auth: magic u32)
            let mut b = [0u8; 4];
            if crate::gread(p, arg, &mut b) < 4 { return -14; }
            put_u32(&mut b, 0, 0x1234);
            crate::gwrite(p, arg, &b);
            0
        }
        0x11 => { // AUTH_MAGIC: drmIsMaster() calls this with magic 0 -> must fail EINVAL (not EACCES) so it reports master
            let mut b = [0u8; 4];
            if crate::gread(p, arg, &mut b) < 4 { return -14; }
            let m = get_u32(&b, 0);
            if m == 0 { return -22; } // EINVAL: master fd per libdrm convention
            0
        }
        // ---- KMS ----
        0xa0 => { // MODE_GETRESOURCES (drm_mode_card_res 64 bytes)
            let mut b = [0u8; 64];
            if crate::gread(p, arg, &mut b) < 64 { return -14; }
            let nfb = state().fbs.len() as u32;
            put_u32(&mut b, 32, 0); // count_fbs handled below: count pointers
            // layout: fb_id_ptr 0, crtc_id_ptr 8, connector_id_ptr 16, encoder_id_ptr 24,
            //         count_fbs 32, count_crtcs 36, count_connectors 40, count_encoders 44,
            //         min_width 48, max_width 52, min_height 56, max_height 60
            let fbs_cap = get_u32(&b, 32);
            let crtcs_cap = get_u32(&b, 36);
            let conns_cap = get_u32(&b, 40);
            let encs_cap = get_u32(&b, 44);
            put_u32(&mut b, 32, nfb);
            put_u32(&mut b, 36, 1);
            put_u32(&mut b, 40, 1);
            put_u32(&mut b, 44, 1);
            put_u32(&mut b, 48, 1);
            put_u32(&mut b, 52, 16384);
            put_u32(&mut b, 56, 1);
            put_u32(&mut b, 60, 16384);
            if fbs_cap >= nfb && nfb > 0 {
                let ptr = get_u64(&b, 0);
                let ids: Vec<u32> = state().fbs.keys().copied().collect();
                let mut raw = Vec::with_capacity(ids.len() * 4);
                for id in ids { raw.extend_from_slice(&id.to_le_bytes()); }
                crate::gwrite(p, ptr, &raw);
            }
            if crtcs_cap >= 1 { let ptr = get_u64(&b, 8); crate::gwrite(p, ptr, &CRTC_ID.to_le_bytes()); }
            if conns_cap >= 1 { let ptr = get_u64(&b, 16); crate::gwrite(p, ptr, &CONNECTOR_ID.to_le_bytes()); }
            if encs_cap >= 1 { let ptr = get_u64(&b, 24); crate::gwrite(p, ptr, &ENCODER_ID.to_le_bytes()); }
            crate::gwrite(p, arg, &b);
            0
        }
        0xa1 => { // MODE_GETCRTC (drm_mode_crtc 104 bytes)
            // layout: set_connectors_ptr@0, count_connectors@8, crtc_id@12,
            //         fb_id@16, x@20, y@24, gamma_size@28, mode_valid@32, mode@36
            let mut b = [0u8; 104];
            if crate::gread(p, arg, &mut b) < 104 { return -14; }
            let id = get_u32(&b, 12);
            if id != CRTC_ID { return -19; }
            let st = state();
            put_u32(&mut b, 28, 0);                    // gamma_size
            put_u32(&mut b, 32, if st.crtc_active { 1 } else { 0 }); // mode_valid
            if st.crtc_active { let mut m = [0u8; 68]; fill_modeinfo(&mut m); b[36..104].copy_from_slice(&m); }
            put_u32(&mut b, 12, CRTC_ID);
            put_u32(&mut b, 16, st.crtc_fb);
            put_u32(&mut b, 20, 0);
            put_u32(&mut b, 24, 0);
            crate::gwrite(p, arg, &b);
            0
        }
        0xa2 | 0xb0 => { // MODE_SETCRTC / PAGE_FLIP
            if nr == 0xa2 {
                let mut b = [0u8; 104];
                if crate::gread(p, arg, &mut b) < 104 { return -14; }
                let fb = get_u32(&b, 16);
                let st = state();
                if fb == 0 { st.crtc_active = false; st.crtc_fb = 0; }
                else { st.crtc_active = true; st.crtc_fb = fb; }
            } else {
                let mut b = [0u8; 24];
                if crate::gread(p, arg, &mut b) < 24 { return -14; }
                let fb = get_u32(&b, 4);
                let st = state();
                if fb != 0 { st.crtc_fb = fb; st.crtc_active = true; }
            }
            0
        }
        0xa3 => { 0 } // MODE_CURSOR
        0xa6 => { // MODE_GETENCODER (drm_mode_get_encoder 20 bytes)
            let mut b = [0u8; 20];
            if crate::gread(p, arg, &mut b) < 20 { return -14; }
            let id = get_u32(&b, 0);
            if id != ENCODER_ID { return -19; }
            put_u32(&mut b, 4, 1);         // encoder_type: DAC
            put_u32(&mut b, 8, CRTC_ID);   // crtc_id
            put_u32(&mut b, 12, 1);        // possible_crtcs
            put_u32(&mut b, 16, 1);        // possible_clones
            crate::gwrite(p, arg, &b);
            0
        }
        0xa7 => { // MODE_GETCONNECTOR (drm_mode_get_connector 80 bytes)
            let mut b = [0u8; 80];
            if crate::gread(p, arg, &mut b) < 80 { return -14; }
            let id = get_u32(&b, 48);
            if id != CONNECTOR_ID { return -19; }
            // caps
            let modes_cap = get_u32(&b, 32);
            let props_cap = get_u32(&b, 36);
            let enc_cap = get_u32(&b, 40);
            put_u32(&mut b, 32, 1);        // count_modes
            put_u32(&mut b, 36, 3);        // count_props: CRTC_ID, EDID, DPMS
            put_u32(&mut b, 40, 1);        // count_encoders
            put_u32(&mut b, 44, ENCODER_ID);
            put_u32(&mut b, 48, CONNECTOR_ID);
            put_u32(&mut b, 52, 11);       // connector_type = HDMI_A (11)
            put_u32(&mut b, 56, 1);        // connector_type_id
            put_u32(&mut b, 60, 1);        // connection = CONNECTED
            put_u32(&mut b, 64, 340);      // mm_width
            put_u32(&mut b, 68, 270);      // mm_height
            put_u32(&mut b, 72, 0);        // subpixel
            if modes_cap >= 1 { let mut m = [0u8; 68]; fill_modeinfo(&mut m); crate::gwrite(p, get_u64(&b, 8), &m); }
            if props_cap >= 3 {
                let props = [PROP_CRTC_ID, PROP_EDID, PROP_DPMS];
                let mut raw = Vec::new();
                for pv in props { raw.extend_from_slice(&pv.to_le_bytes()); }
                crate::gwrite(p, get_u64(&b, 16), &raw);
                let mut vals = Vec::new();
                for pv in [state().connector_crtc as u64, 0u64, 0u64] { vals.extend_from_slice(&pv.to_le_bytes()); }
                crate::gwrite(p, get_u64(&b, 24), &vals);
            }
            if enc_cap >= 1 { crate::gwrite(p, get_u64(&b, 0), &ENCODER_ID.to_le_bytes()); }
            crate::gwrite(p, arg, &b);
            0
        }
        0xaa | 0xb4 => { // MODE_GETPROPERTY (drm_mode_get_property 64 bytes)
            // layout: values_ptr 0, enum_blob_ptr 8, prop_id 16, flags 20,
            //         name[32] 24, count_values 56, count_enum_blobs 60
            let mut b = [0u8; 64];
            if crate::gread(p, arg, &mut b) < 64 { return -14; }
            let pid = get_u32(&b, 16);
            let (name, flags, count_values, count_enums): (&[u8], u32, u32, u32) = match pid {
                PROP_CRTC_ID => (b"CRTC_ID", 1, 0, 0),          // RANGE
                PROP_ACTIVE => (b"ACTIVE", 3, 0, 0),             // RANGE
                PROP_MODE_ID => (b"MODE_ID", 0x8000_0000, 0, 0), // BLOB|IMMUTABLE
                PROP_FB_ID => (b"FB_ID", 0x2000_0000, 0, 0),     // OBJECT
                PROP_CRTC_X => (b"CRTC_X", 2, 0, 0),             // SIGNED_RANGE
                PROP_CRTC_Y => (b"CRTC_Y", 2, 0, 0),
                PROP_CRTC_W => (b"CRTC_W", 1, 0, 0),
                PROP_CRTC_H => (b"CRTC_H", 1, 0, 0),
                PROP_SRC_X => (b"SRC_X", 1, 0, 0),
                PROP_SRC_Y => (b"SRC_Y", 1, 0, 0),
                PROP_SRC_W => (b"SRC_W", 1, 0, 0),
                PROP_SRC_H => (b"SRC_H", 1, 0, 0),
                PROP_PLANE_TYPE => (b"type", 1 | (1 << 3), 4, 4), // ENUM
                PROP_IN_FORMATS => (b"IN_FORMATS", 0x8000_0000, 0, 0),
                PROP_EDID => (b"EDID", 0xc000_0000, 0, 0),        // BLOB|IMMUTABLE
                PROP_DPMS => (b"DPMS", 1 | (1 << 3), 4, 4),
                PROP_LINK_STATUS => (b"link-status", 1 | (1 << 3), 2, 2),
                PROP_PATH => (b"PATH", 0xc000_0000, 0, 0),
                PROP_CRTC_OUT_FENCE => (b"OUT_FENCE_PTR", 1, 0, 0),
                PROP_PLANE_IN_FENCE => (b"IN_FENCE_FD", 2, 0, 0),
                PROP_PLANE_FB_DAMAGE => (b"FB_DAMAGE_CLIPS", 0x8000_0000, 0, 0),
                PROP_PLANE_HOTSPOT_X => (b"HOTSPOT_X", 2, 0, 0),
                PROP_PLANE_HOTSPOT_Y => (b"HOTSPOT_Y", 2, 0, 0),
                PROP_PLANE_COLOR_RANGE => (b"COLOR_RANGE", 1 | (1 << 3), 2, 2),
                PROP_PLANE_ROTATION => (b"rotation", 0x8000_0000, 0, 0),
                _ => return -22,
            };
            b[24..24 + name.len()].copy_from_slice(name);
            put_u32(&mut b, 20, flags);
            put_u32(&mut b, 56, count_values);
            put_u32(&mut b, 60, count_enums);
            if flags & (1 | (1 << 3)) != 0 && count_values > 0 {
                let vptr = get_u64(&b, 0);
                if vptr != 0 {
                    let vals: &[u64] = match pid {
                        PROP_PLANE_TYPE => &[1, 2, 0xffff_ffff, 0], // OVERLAY, PRIMARY, CURSOR, ...
                        PROP_DPMS => &[0, 1, 2, 3],
                        PROP_LINK_STATUS => &[0, 1],
                        PROP_PLANE_COLOR_RANGE => &[0, 1],
                        _ => &[],
                    };
                    let mut raw = Vec::new();
                    for v in vals.iter().take(count_values as usize) { raw.extend_from_slice(&v.to_le_bytes()); }
                    crate::gwrite(p, vptr, &raw);
                }
            }
            if count_enums > 0 {
                let eptr = get_u64(&b, 8);
                if eptr != 0 {
                    let mut raw = Vec::new();
                    let names: &[(&str, u64)] = match pid {
                        PROP_PLANE_TYPE => &[("Overlay", 0), ("Primary", 1), ("Cursor", 2)],
                        PROP_DPMS => &[("On", 0), ("Standby", 1), ("Suspend", 2), ("Off", 3)],
                        PROP_LINK_STATUS => &[("Good", 0), ("Bad", 1)],
                        PROP_PLANE_COLOR_RANGE => &[("Full", 0), ("Limited", 1)],
                        _ => &[],
                    };
                    for &(nm, val) in names.iter().take(count_enums as usize) {
                        let mut e = [0u8; 40];
                        put_u64(&mut e, 0, val);
                        let nb = nm.as_bytes();
                        let n = core::cmp::min(nb.len(), 31);
                        e[8..8 + n].copy_from_slice(&nb[..n]);
                        raw.extend_from_slice(&e);
                    }
                    crate::gwrite(p, eptr, &raw);
                }
            }
            crate::gwrite(p, arg, &b);
            0
        }
        0xac => { // MODE_GETPROPBLOB (drm_mode_get_blob 16 bytes: blob_id u32, length u32, data u64)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) < 16 { return -14; }
            let id = get_u32(&b, 0);
            let data: Vec<u8> = if id == BLOB_MODE {
                let mut m = [0u8; 68]; fill_modeinfo(&mut m); m.to_vec()
            } else if id == BLOB_IN_FORMATS {
                // drm_format_modifier_blob: version=2? layout:
                // u32 version; u32 count_formats; u32 formats_offset;
                // u32 count_modifiers; u32 modifiers_offset;
                // then formats[], then drm_format_modifier {u64 modifier; u32 offset; u32 pad; u64 formats;}
                let formats: [u32; 4] = [0x34325258 /* XRGB8888 */, 0x34324258 /* XBGR8888 */, 0x34325241 /* ARGB8888 */, 0x34324241 /* ABGR8888 */];
                let mut out = alloc::vec![0u8; 20 + formats.len() * 4 + 16];
                let fmt_off = 20u32;
                let mod_off = 20 + (formats.len() as u32) * 4;
                put_u32(&mut out, 0, 1);
                put_u32(&mut out, 4, formats.len() as u32);
                put_u32(&mut out, 8, fmt_off);
                put_u32(&mut out, 12, 1);
                put_u32(&mut out, 16, mod_off);
                for (i, f) in formats.iter().enumerate() {
                    put_u32(&mut out, fmt_off as usize + i * 4, *f);
                }
                // one modifier entry: modifier=0 (LINEAR), offset=0, pad=0, formats mask = all
                put_u64(&mut out, mod_off as usize, 0);
                put_u32(&mut out, mod_off as usize + 8, 0);
                put_u32(&mut out, mod_off as usize + 12, 0);
                put_u64(&mut out, mod_off as usize + 16 - 4, 0);
                // fix: real struct is {u64 modifier; u32 offset; u32 pad; u64 formats;}
                put_u64(&mut out, mod_off as usize + 0, 0);
                put_u32(&mut out, mod_off as usize + 8, 0);
                put_u32(&mut out, mod_off as usize + 12, 0);
                put_u64(&mut out, mod_off as usize + 16, (1u64 << formats.len()) - 1);
                out
            } else if id == 0 {
                Vec::new()
            } else {
                Vec::new()
            };
            put_u32(&mut b, 4, data.len() as u32);
            let cap = get_u32(&b, 4) as usize; // after write, equals required len
            let dptr = get_u64(&b, 8);
            if dptr != 0 && cap > 0 && !data.is_empty() {
                let n = core::cmp::min(cap, data.len());
                crate::gwrite(p, dptr, &data[..n]);
            }
            crate::gwrite(p, arg, &b);
            0
        }
        0xb2 => { // MODE_CREATE_DUMB (32 bytes: height u32, width u32, bpp u32, flags u32, handle u32, pitch u32, size u64)
            let mut b = [0u8; 32];
            if crate::gread(p, arg, &mut b) < 32 { return -14; }
            let height = get_u32(&b, 0);
            let width = get_u32(&b, 4);
            let bpp = get_u32(&b, 8);
            if width == 0 || height == 0 || (bpp != 32 && bpp != 16 && bpp != 24) { return -22; }
            let pitch = width * (bpp / 8);
            let size = (pitch as u64) * (height as u64);
            let st = state();
            let handle = st.next_handle; st.next_handle += 1;
            st.dumbs.insert(handle, DrmDumb { handle, width, height, pitch, size, pages: BTreeMap::new() });
            put_u32(&mut b, 16, handle);
            put_u32(&mut b, 20, pitch);
            put_u64(&mut b, 24, size);
            crate::gwrite(p, arg, &b);
            0
        }
        0xb3 => { // MODE_MAP_DUMB (16 bytes: handle u32, pad u32, offset u64)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) < 16 { return -14; }
            let handle = get_u32(&b, 0);
            if !state().dumbs.contains_key(&handle) { return -19; }
            // Offset is an opaque token: we encode the handle here and let
            // mmap() on the DRM fd map the dumb buffer at its own VA.
            put_u64(&mut b, 8, (handle as u64) << 32);
            crate::gwrite(p, arg, &b);
            0
        }
        0xb4 => { // MODE_DESTROY_DUMB (u32 handle)
            let mut b = [0u8; 4];
            if crate::gread(p, arg, &mut b) < 4 { return -14; }
            let handle = get_u32(&b, 0);
            if let Some(d) = state().dumbs.remove(&handle) {
                for (_, slot) in d.pages.into_iter() { crate::free_frame(slot, 0); }
            }
            0
        }
        0xb8 => { // MODE_ADDFB2 (drm_mode_fb_cmd2 104 bytes)
            let mut b = [0u8; 104];
            if crate::gread(p, arg, &mut b) < 104 { return -14; }
            let width = get_u32(&b, 4);
            let height = get_u32(&b, 8);
            let pixel_format = get_u32(&b, 12);
            let handle = get_u32(&b, 20);
            let pitches = [get_u32(&b, 36), get_u32(&b, 40), get_u32(&b, 44), get_u32(&b, 48)];
            let id = add_fb(width, height, pixel_format, handle, pitches);
            put_u32(&mut b, 0, id);
            crate::gwrite(p, arg, &b);
            0
        }
        0xae => { // MODE_ADDFB (drm_mode_fb_cmd 28 bytes)
            let mut b = [0u8; 28];
            if crate::gread(p, arg, &mut b) < 28 { return -14; }
            let width = get_u32(&b, 4);
            let height = get_u32(&b, 8);
            let pitch = get_u32(&b, 12);
            let handle = get_u32(&b, 24);
            let id = add_fb(width, height, 0, handle, [pitch, 0, 0, 0]);
            put_u32(&mut b, 0, id);
            crate::gwrite(p, arg, &b);
            0
        }
        0xaf => { // MODE_RMFB (u32 fb_id)
            let mut b = [0u8; 4];
            if crate::gread(p, arg, &mut b) < 4 { return -14; }
            let id = get_u32(&b, 0);
            state().fbs.remove(&id);
            0
        }
        0xad => { // MODE_GETFB (drm_mode_fb_cmd 28 bytes)
            let mut b = [0u8; 28];
            if crate::gread(p, arg, &mut b) < 28 { return -14; }
            let id = get_u32(&b, 0);
            if let Some(fb) = state().fbs.get(&id).cloned() {
                put_u32(&mut b, 4, fb.width);
                put_u32(&mut b, 8, fb.height);
                put_u32(&mut b, 12, fb.pitch);
                put_u32(&mut b, 16, 32);
                put_u32(&mut b, 20, 24);
                put_u32(&mut b, 24, fb.handle);
                crate::gwrite(p, arg, &b);
                0
            } else { -19 }
        }
        0xce => { // MODE_GETFB2 (drm_mode_fb_cmd2 104 bytes)
            let mut b = [0u8; 104];
            if crate::gread(p, arg, &mut b) < 104 { return -14; }
            let id = get_u32(&b, 0);
            if let Some(fb) = state().fbs.get(&id).cloned() {
                put_u32(&mut b, 4, fb.width);
                put_u32(&mut b, 8, fb.height);
                put_u32(&mut b, 12, fb.pixel_format);
                put_u32(&mut b, 20, fb.handle);
                put_u32(&mut b, 36, fb.pitch);
                crate::gwrite(p, arg, &b);
                0
            } else { -19 }
        }
        0xb5 => { // MODE_GETPLANERESOURCES (drm_mode_get_plane_res 16 bytes)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) < 16 { return -14; }
            let cap = get_u32(&b, 8);
            put_u32(&mut b, 8, 2);
            if cap >= 2 {
                let ptr = get_u64(&b, 0);
                let mut raw = Vec::new();
                raw.extend_from_slice(&PLANE_PRIMARY.to_le_bytes());
                raw.extend_from_slice(&PLANE_CURSOR.to_le_bytes());
                crate::gwrite(p, ptr, &raw);
            }
            crate::gwrite(p, arg, &b);
            0
        }
        0xb6 => { // MODE_GETPLANE (drm_mode_get_plane 32 bytes)
            let mut b = [0u8; 32];
            if crate::gread(p, arg, &mut b) < 32 { return -14; }
            let pid = get_u32(&b, 0);
            if pid != PLANE_PRIMARY && pid != PLANE_CURSOR { return -19; }
            let cap = get_u32(&b, 20);
            let formats: [u32; 4] = if pid == PLANE_CURSOR {
                [0x34325241, 0x34324241, 0x34325258, 0x34324258]
            } else {
                [0x34325258, 0x34324258, 0x34325241, 0x34324241]
            };
            put_u32(&mut b, 4, if pid == PLANE_PRIMARY { CRTC_ID } else { 0 });
            put_u32(&mut b, 8, if pid == PLANE_PRIMARY { state().crtc_fb } else { 0 });
            put_u32(&mut b, 12, 1); // possible_crtcs
            put_u32(&mut b, 16, 0); // gamma_size
            put_u32(&mut b, 20, formats.len() as u32);
            if cap >= formats.len() as u32 {
                let ptr = get_u64(&b, 24);
                let mut raw = Vec::new();
                for f in formats.iter() { raw.extend_from_slice(&f.to_le_bytes()); }
                crate::gwrite(p, ptr, &raw);
            }
            crate::gwrite(p, arg, &b);
            0
        }
        0xb9 => { // MODE_OBJ_GETPROPERTIES (32 bytes)
            let mut b = [0u8; 32];
            if crate::gread(p, arg, &mut b) < 32 { return -14; }
            let obj_id = get_u32(&b, 20);
            let obj_type = get_u32(&b, 24);
            let _ = obj_type;
            let props: &[u32] = if obj_id == CRTC_ID {
                &[PROP_ACTIVE, PROP_MODE_ID, PROP_CRTC_OUT_FENCE]
            } else if obj_id == CONNECTOR_ID {
                &[PROP_CRTC_ID, PROP_EDID, PROP_DPMS, PROP_LINK_STATUS, PROP_PATH]
            } else if obj_id == PLANE_PRIMARY || obj_id == PLANE_CURSOR {
                &[PROP_CRTC_ID, PROP_FB_ID, PROP_CRTC_X, PROP_CRTC_Y, PROP_CRTC_W, PROP_CRTC_H,
                  PROP_SRC_X, PROP_SRC_Y, PROP_SRC_W, PROP_SRC_H, PROP_PLANE_TYPE,
                  PROP_IN_FORMATS, PROP_PLANE_IN_FENCE, PROP_PLANE_FB_DAMAGE,
                  PROP_PLANE_HOTSPOT_X, PROP_PLANE_HOTSPOT_Y, PROP_PLANE_COLOR_RANGE,
                  PROP_PLANE_ROTATION]
            } else {
                &[]
            };
            let cap = get_u32(&b, 16);
            put_u32(&mut b, 16, props.len() as u32);
            let st = state();
            let vals: Vec<u64> = props.iter().map(|&pid| -> u64 {
                if obj_id == CRTC_ID {
                    match pid {
                        PROP_ACTIVE => if st.crtc_active { 1 } else { 0 },
                        PROP_MODE_ID => st.crtc_mode_blob as u64,
                        PROP_CRTC_OUT_FENCE => 0,
                        _ => 0,
                    }
                } else if obj_id == CONNECTOR_ID {
                    match pid {
                        PROP_CRTC_ID => st.connector_crtc as u64,
                        PROP_EDID => 0,
                        PROP_DPMS => 0,
                        PROP_LINK_STATUS => 0,
                        PROP_PATH => 0,
                        _ => 0,
                    }
                } else {
                    match pid {
                        PROP_PLANE_TYPE => if obj_id == PLANE_CURSOR { 2 } else { 1 },
                        PROP_IN_FORMATS => if st.atomic_capable { BLOB_IN_FORMATS as u64 } else { 0 },
                        _ => 0,
                    }
                }
            }).collect();
            if cap >= props.len() as u32 && !props.is_empty() {
                let pptr = get_u64(&b, 0);
                let vptr = get_u64(&b, 8);
                let mut praw = Vec::new();
                for &pid in props { praw.extend_from_slice(&pid.to_le_bytes()); }
                crate::gwrite(p, pptr, &praw);
                let mut vraw = Vec::new();
                for &v in vals.iter() { vraw.extend_from_slice(&v.to_le_bytes()); }
                crate::gwrite(p, vptr, &vraw);
            }
            crate::gwrite(p, arg, &b);
            0
        }
        0xab => { // MODE_SETPROPERTY (16 bytes: value u64, prop_id u32, obj_id u32, obj_type u32) -- actually 24?
            // struct drm_mode_obj_set_property { u64 value; u32 prop_id; u32 obj_id; u32 obj_type; } = 24 bytes? (8+4+4+4=20->24 align)
            let mut b = [0u8; 24];
            if crate::gread(p, arg, &mut b) < 20 { return -14; }
            let val = get_u64(&b, 0);
            let pid = get_u32(&b, 8);
            let oid = get_u32(&b, 12);
            let st = state();
            if oid == CONNECTOR_ID && pid == PROP_CRTC_ID { st.connector_crtc = val as u32; }
            if oid == CRTC_ID && pid == PROP_ACTIVE { st.crtc_active = val != 0; }
            if oid == CRTC_ID && pid == PROP_MODE_ID { st.crtc_mode_blob = val as u32; }
            0
        }
        0xbc => { // MODE_ATOMIC (drm_mode_atomic 56 bytes)
            let mut b = [0u8; 56];
            if crate::gread(p, arg, &mut b) < 56 { return -14; }
            let flags = get_u32(&b, 0);
            let count_objs = get_u32(&b, 4);
            let objs_ptr = get_u64(&b, 8);
            let count_props_ptr = get_u64(&b, 16);
            let props_ptr = get_u64(&b, 24);
            let prop_values_ptr = get_u64(&b, 32);
            let mut objs = alloc::vec![0u32; count_objs as usize];
            if count_objs > 0 {
                let mut raw = alloc::vec![0u8; count_objs as usize * 4];
                crate::gread(p, objs_ptr, &mut raw);
                for i in 0..count_objs as usize {
                    objs[i] = get_u32(&raw, i * 4);
                }
            }
            // Walk per-object property counts and values; update CRTC/connector/plane state.
            let mut cnt_raw = Vec::new();
            if count_objs > 0 {
                cnt_raw = alloc::vec![0u8; count_objs as usize * 4];
                crate::gread(p, count_props_ptr, &mut cnt_raw);
            }
            let total: u32 = (0..count_objs as usize).map(|i| get_u32(&cnt_raw, i * 4)).sum();
            let mut p_raw = alloc::vec![0u8; total as usize * 4];
            let mut v_raw = alloc::vec![0u8; total as usize * 8];
            if total > 0 {
                crate::gread(p, props_ptr, &mut p_raw);
                crate::gread(p, prop_values_ptr, &mut v_raw);
            }
            let st = state();
            let mut k = 0usize;
            for i in 0..count_objs as usize {
                let oid = objs[i];
                let n = get_u32(&cnt_raw, i * 4) as usize;
                for _ in 0..n {
                    let pid = get_u32(&p_raw, k * 4);
                    let val = get_u64(&v_raw, k * 8);
                    k += 1;
                    match (oid, pid) {
                        (CRTC_ID, PROP_ACTIVE) => st.crtc_active = val != 0,
                        (CRTC_ID, PROP_MODE_ID) => st.crtc_mode_blob = val as u32,
                        (_, PROP_FB_ID) => { if val != 0 { st.crtc_fb = val as u32; } },
                        (_, PROP_CRTC_ID) => { if oid == CONNECTOR_ID { st.connector_crtc = val as u32; } },
                        _ => {}
                    }
                }
            }
            if flags & 2 != 0 { // ALLOW_MODESET / NONBLOCK etc: accept
            }
            0
        }
        0xc6 => { // MODE_CREATE_LEASE (drm_mode_create_lease 24 bytes)
            // drmModeCreateLease(fd, objects, count, flags, &lessee_id):
            //   u64 objects_ptr; u32 object_count; u32 flags; u32 lessee_id; u32 fd
            // Return a fresh fd for the leased device (a duplicate DRM fd).
            let mut b = [0u8; 24];
            if crate::gread(p, arg, &mut b) < 24 { return -14; }
            let mut nfd = 3i32;
            while p.fds.get(nfd as u64).is_some() { nfd += 1; }
            // lease fd behaves like the primary card node
            crate::fd_put(&mut p.fds, nfd, crate::Fd { file: 0, pos: 0, is_dir: false, is_dev: crate::DRM_DEV_CARD, flags: 0x80000 });
            // struct drm_mode_create_lease: object_ids u64 @0, object_count u32 @8,
            // flags u32 @12, lessee_id u32 @16, fd u32 @20
            put_u32(&mut b, 16, 1);            // lessee_id
            put_u32(&mut b, 20, nfd as u32);   // fd
            crate::gwrite(p, arg, &b);
            0
        }
        0xc7 => { // LIST_LESSEES: count_lessees u32 @0, pad @4, lessees_ptr u64 @8
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) >= 16 {
                let cap = get_u32(&b, 0);
                put_u32(&mut b, 0, 1);
                if cap >= 1 { let ptr = get_u64(&b, 8); crate::gwrite(p, ptr, &1u64.to_le_bytes()); }
                crate::gwrite(p, arg, &b);
            }
            0
        }
        0xc8 => { // GET_LEASE: count_objects u32 @0, pad @4, objects_ptr u64 @8
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) >= 16 {
                let cap = get_u32(&b, 0);
                put_u32(&mut b, 0, 0);
                let _ = cap;
                crate::gwrite(p, arg, &b);
            }
            0
        }
        0xc9 => { // REVOKE_LEASE (u32)
            0
        }
        0xbf => { // SYNCOBJ_CREATE (handle u32)
            let mut b = [0u8; 4];
            if crate::gread(p, arg, &mut b) < 4 { return -14; }
            put_u32(&mut b, 0, 1);
            crate::gwrite(p, arg, &b);
            0
        }
        0xc0 => { 0 } // SYNCOBJ_DESTROY
        0xc1 => { // SYNCOBJ_HANDLE_TO_FD: 24 bytes {handle u32, flags u32, fd i32, pad u32, point u64}
            let mut b = [0u8; 24];
            if crate::gread(p, arg, &mut b) < 24 { return -14; }
            let mut fd = 3i32;
            // create an eventfd-like dummy fd via memfd-less: use /dev/null style via a timerfd?
            // simplest: create a pipe-less dummy eventfd object in the fd table (is_dev 11 unused by this path)
            while p.fds.get(fd as u64).is_some() { fd += 1; }
            let id = crate::drm_new_eventfd();
            crate::fd_put(&mut p.fds, fd, crate::Fd { file: id, pos: 0, is_dir: false, is_dev: 11, flags: 0x800 });
            put_u32(&mut b, 8, fd as u32);
            crate::gwrite(p, arg, &b);
            0
        }
        0xc2 => { // SYNCOBJ_FD_TO_HANDLE (24 bytes)
            let mut b = [0u8; 24];
            if crate::gread(p, arg, &mut b) < 24 { return -14; }
            put_u32(&mut b, 0, 1);
            crate::gwrite(p, arg, &b);
            0
        }
        0xc3 | 0xca => { 0 } // SYNCOBJ_WAIT / TIMELINE_WAIT
        0xc4 | 0xcd => { 0 } // RESET / TIMELINE_SIGNAL
        0xcb => { // SYNCOBJ_QUERY (16 bytes)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) >= 4 {
                // count_handles u32 at 0
                let cap = get_u32(&b, 0);
                put_u32(&mut b, 0, 0);
                crate::gwrite(p, arg, &b);
                let _ = cap;
            }
            0
        }
        0x2d => { // PRIME_HANDLE_TO_FD (drm_prime_handle: handle u32, flags u32, fd i32) 12 bytes
            let mut b = [0u8; 12];
            if crate::gread(p, arg, &mut b) < 12 { return -14; }
            let handle = get_u32(&b, 0);
            // Export the dumb buffer's backing store as a shm/memfd object fd
            // (real DRM PRIME returns a dma-buf fd; the closest guest-usable
            // equivalent is a shared-memory fd of the buffer size).  Muffin
            // (meta_anonymous_file_open_fd) passes the returned fd to
            // anonymous-file helpers that expect a real mmap-able fd.
            let size = state().dumbs.get(&handle).map(|d| d.size as usize).unwrap_or(4096).max(4096);
            let shm_id = match crate::shm_create(size, None) { Some(i) => i, None => return -12 };
            if let Some(sf) = crate::shm_files().get_mut(shm_id).and_then(|x| x.as_mut()) { sf.refs += 1; }
            let mut fd = 3i32;
            while p.fds.get(fd as u64).is_some() { fd += 1; }
            crate::fd_put(&mut p.fds, fd, crate::Fd { file: shm_id, pos: 0, is_dir: false, is_dev: 14, flags: 0x800 });
            put_u32(&mut b, 8, fd as u32);
            crate::gwrite(p, arg, &b);
            0
        }
        0x2e => { // PRIME_FD_TO_HANDLE (drm_prime_handle 12 bytes)
            let mut b = [0u8; 12];
            if crate::gread(p, arg, &mut b) < 12 { return -14; }
            let fd = get_u32(&b, 8) as i32;
            let handle = p.fds.get(fd as u64).and_then(|f| {
                if f.is_dev == 14 { Some(1u32) } else { None }
            }).unwrap_or(0);
            put_u32(&mut b, 0, handle);
            put_u32(&mut b, 8, fd as u32);
            crate::gwrite(p, arg, &b);
            0
        }
        0x05 => { // GET_CLIENT (40 bytes)
            let mut b = [0u8; 40];
            crate::gwrite(p, arg, &b);
            0
        }
        0x06 => { // GET_STATS (1016 bytes)
            let mut b = alloc::vec![0u8; 1016];
            crate::gread(p, arg, &mut b);
            crate::gwrite(p, arg, &b);
            0
        }
        0x07 => { // SET_VERSION (16 bytes)
            let mut b = [0u8; 16];
            if crate::gread(p, arg, &mut b) >= 12 {
                put_u32(&mut b, 4, 1); // drm_set_version: set drm_version_major/minor to 1.0
                put_u32(&mut b, 8, 0);
            }
            crate::gwrite(p, arg, &b);
            0
        }
        0x01 => { 0 } // GET_UNIQUE
        0x10 => { 0 } // SET_UNIQUE
        0xb1 => { 0 } // MODE_DIRTYFB
        0xb7 => { 0 } // MODE_CLOSEFB / CURSOR2 etc.
        0xc5 => { 0 } // unknown syncobj
        _ => -25, // ENOTTY
    }
}
