// prop.rs — synthesised Android property service (included from main.rs).
//
// Bionic's __system_property_set() connects to /dev/socket/property_service and
// speaks one of two protocols:
//   v2 (PROP_MSG_SETPROP2): u32 cmd, u32 keylen, key, u32 vallen, value
//                           -> server replies i32 result (0 = success)
//   v1 (PROP_MSG_SETPROP):  128-byte prop_msg{cmd,name[32],value[92]} -> no reply
// The service updates the mmap'd property area file in the VFS (the same binary
// format tools/android_props.py generates), bumps the serial words and
// invalidates any already-materialised pages of that file in every process so
// the next read faults in the new bytes.

const PROP_MSG_SETPROP: u32 = 1;
const PROP_MSG_SETPROP2: u32 = 0x0002_0001;
const SYNTH_PROPD: u8 = 5;

const PA_HDR: usize = 128;
const TRIE_HDR: usize = 20;
const PROP_INFO_SZ: usize = 96;
const PROP_VALUE_MAX: usize = 92;

fn p_rd32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o+1], b[o+2], b[o+3]]) }
fn p_rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3],b[o+4],b[o+5],b[o+6],b[o+7]])
}
fn p_wr32(b: &mut [u8], o: usize, v: u32) { b[o..o+4].copy_from_slice(&v.to_le_bytes()); }
fn p_wr64(b: &mut [u8], o: usize, v: u64) { b[o..o+8].copy_from_slice(&v.to_le_bytes()); }

/// Look up the property context name for `name` using the serialized
/// property_info trie in /dev/__properties__/property_info.
fn prop_context_for(name: &[u8]) -> Option<Vec<u8>> {
    let v = vfs();
    let (rp, kind, sz, _) = v.resolve(b"/dev/__properties__/property_info", true).ok()?;
    let info_idx = v.node_for_lower(&rp, kind, 0).ok()?;
    let mut info = alloc::vec![0u8; sz as usize];
    let mut off = 0usize;
    while off < info.len() {
        let n = core::cmp::min(info.len() - off, 65536);
        match vfs().read_at(info_idx, off, n) {
            Ok(c) if !c.is_empty() => { let k = c.len().min(n); info[off..off+k].copy_from_slice(&c[..k]); off += k; }
            _ => break,
        }
    }
    if info.len() < 24 { return None; }
    let ctx_off = p_rd32(&info, 12) as usize;
    let root_off = p_rd32(&info, 20) as usize;
    let nctx = p_rd32(&info, ctx_off) as usize;
    let cstr = |idx: usize| -> Option<&[u8]> {
        if idx >= nctx { return None; }
        let so = p_rd32(&info, ctx_off + 4 + 4 * idx) as usize;
        if so >= info.len() { return None; }
        let end = info[so..].iter().position(|&c| c == 0)? + so;
        Some(&info[so..end])
    };
    // walk the trie
    let mut rem: &[u8] = name;
    let mut node = root_off;
    let mut ctx_idx: u32 = 0xffff_ffff;
    loop {
        if node + 28 > info.len() { break; }
        let pe = p_rd32(&info, node) as usize;
        if pe + 16 <= info.len() {
            let c = p_rd32(&info, pe + 8);
            if c != 0xffff_ffff { ctx_idx = c; }
        }
        // prefix matches
        let npref = p_rd32(&info, node + 12) as usize;
        let parr = p_rd32(&info, node + 16) as usize;
        for k in 0..npref {
            let eo = p_rd32(&info, parr + 4 * k) as usize;
            if eo + 16 > info.len() { continue; }
            let no = p_rd32(&info, eo) as usize;
            let nl = p_rd32(&info, eo + 4) as usize;
            if no + nl <= info.len() && nl <= rem.len() && &info[no..no+nl] == &rem[..nl] {
                let c = p_rd32(&info, eo + 8);
                if c != 0xffff_ffff { ctx_idx = c; }
                break;
            }
        }
        let sep = match rem.iter().position(|&c| c == b'.') { Some(i) => i, None => break };
        let piece = &rem[..sep];
        let nchild = p_rd32(&info, node + 4) as usize;
        let carr = p_rd32(&info, node + 8) as usize;
        let mut found = None;
        for k in 0..nchild {
            let co = p_rd32(&info, carr + 4 * k) as usize;
            if co + 28 > info.len() { continue; }
            let cpe = p_rd32(&info, co) as usize;
            if cpe + 16 > info.len() { continue; }
            let cno = p_rd32(&info, cpe) as usize;
            let cnl = p_rd32(&info, cpe + 4) as usize;
            if cno + cnl <= info.len() && &info[cno..cno+cnl] == piece { found = Some(co); break; }
        }
        match found { Some(co) => { node = co; rem = &rem[sep+1..]; }, None => break }
    }
    // exact matches
    let nexact = p_rd32(&info, node + 20) as usize;
    let earr = p_rd32(&info, node + 24) as usize;
    for k in 0..nexact {
        let eo = p_rd32(&info, earr + 4 * k) as usize;
        if eo + 16 > info.len() { continue; }
        let no = p_rd32(&info, eo) as usize;
        let nl = p_rd32(&info, eo + 4) as usize;
        if no + nl <= info.len() && &info[no..no+nl] == rem {
            let c = p_rd32(&info, eo + 8);
            if c != 0xffff_ffff { ctx_idx = c; }
            break;
        }
    }
    if ctx_idx == 0xffff_ffff { return Some(b"u:object_r:default_prop:s0".to_vec()); }
    cstr(ctx_idx as usize).map(|s| s.to_vec())
}

// ---- prop_area binary tree manipulation ----
fn pa_cmp_name(data: &[u8], name: &[u8], node_off: usize) -> i32 {
    if node_off + 4 > data.len() { return 0; }
    let clen = p_rd32(data, node_off) as usize;
    if node_off + TRIE_HDR + clen > data.len() { return 0; }
    let cur = &data[node_off + TRIE_HDR..node_off + TRIE_HDR + clen];
    if name.len() != clen { return if name.len() < clen { -1 } else { 1 }; }
    match name.cmp(cur) { core::cmp::Ordering::Less => -1, core::cmp::Ordering::Equal => 0, core::cmp::Ordering::Greater => 1 }
}

/// Grow the area's data region by `n` bytes (aligned); returns the offset
/// relative to data start (i.e. the value stored in `bytes_used_`).
fn pa_alloc(data: &mut Vec<u8>, n: usize) -> Option<u32> {
    let used = p_rd32(data, 0) as usize;
    let aligned = (n + 3) & !3;
    if PA_HDR + used + aligned > data.len() { return None; }
    let off = used;
    data[PA_HDR + used..PA_HDR + used + aligned].fill(0);
    p_wr32(data, 0, (used + aligned) as u32);
    Some(off as u32)
}

fn pa_new_node(data: &mut Vec<u8>, name: &[u8]) -> Option<u32> {
    let off = pa_alloc(data, TRIE_HDR + name.len() + 1)?;
    let p = PA_HDR + off as usize;
    p_wr32(data, p, name.len() as u32);
    data[p + TRIE_HDR..p + TRIE_HDR + name.len()].copy_from_slice(name);
    Some(off)
}

fn pa_find_or_add_node(data: &mut Vec<u8>, root: u32, name: &[u8], alloc: bool) -> Option<u32> {
    let mut cur = root;
    loop {
        let c = pa_cmp_name(data, name, PA_HDR + cur as usize);
        if c == 0 { return Some(cur); }
        let fld = if c < 0 { 8 } else { 12 }; // left, right
        let p = PA_HDR + cur as usize;
        let nxt = p_rd32(data, p + fld);
        if nxt != 0 { cur = nxt; continue; }
        if !alloc { return None; }
        let nn = pa_new_node(data, name)?;
        p_wr32(data, p + fld, nn);
        return Some(nn);
    }
}

fn pa_set(data: &mut Vec<u8>, full: &[u8], value: &[u8]) -> bool {
    if data.len() < PA_HDR + 32 { return false; }
    let mut cur = 0u32;
    let mut rem: &[u8] = full;
    loop {
        let sep = rem.iter().position(|&c| c == b'.');
        let piece = match sep { Some(i) => &rem[..i], None => rem };
        let p = PA_HDR + cur as usize;
        let mut children = p_rd32(data, p + 16);
        if children == 0 {
            match pa_new_node(data, piece) { Some(n) => { children = n; p_wr32(data, p + 16, n); }, None => return false }
        }
        cur = match pa_find_or_add_node(data, children, piece, true) { Some(n) => n, None => return false };
        match sep { Some(i) => rem = &rem[i+1..], None => break }
    }
    let p = PA_HDR + cur as usize;
    let prop = p_rd32(data, p + 4);
    let vb: Vec<u8> = value.iter().copied().take(PROP_VALUE_MAX - 1).collect();
    if prop != 0 {
        let pp = PA_HDR + prop as usize;
        if pp + PROP_INFO_SZ > data.len() { return false; }
        let old_serial = p_rd32(data, pp);
        // preserve the low serial counter, set new value length
        let new_serial = ((vb.len() as u32) << 24) | ((old_serial.wrapping_add(1)) & 0xff_ffff);
        p_wr32(data, pp, new_serial);
        data[pp + 4..pp + 4 + PROP_VALUE_MAX].fill(0);
        data[pp + 4..pp + 4 + vb.len()].copy_from_slice(&vb);
    } else {
        let off = match pa_alloc(data, PROP_INFO_SZ + full.len() + 1) { Some(o) => o, None => return false };
        let pp = PA_HDR + off as usize;
        p_wr32(data, pp, (vb.len() as u32) << 24);
        data[pp + 4..pp + 4 + vb.len()].copy_from_slice(&vb);
        data[pp + PROP_INFO_SZ..pp + PROP_INFO_SZ + full.len()].copy_from_slice(full);
        p_wr32(data, p + 4, off);
    }
    true
}

/// Invalidate every materialised page backed by `/dev/__properties__` file
/// `node_idx` in every process, so the next read faults in the updated bytes.
fn prop_invalidate_pages(procs: &mut Vec<Proc>, node_idx: usize) {
    for p in procs.iter_mut() {
        if p.exited { continue; }
        let ranges: Vec<(u64, u64)> = p.vmas.iter()
            .filter_map(|v| match v.backing {
                Backing::Rootfs { idx: Some(i), vaddr, filesz, .. } if i == node_idx => {
                    Some((vaddr & !0xfff, (vaddr + filesz + 0xfff) & !0xfff))
                }
                _ => None,
            })
            .collect();
        for (s, e) in ranges {
            let victims: Vec<u64> = p.pages.keys().copied().filter(|&va| va >= s && va < e).collect();
            for va in victims { remove_page(p, va); }
        }
    }
}

/// Set one property in the synthesized property store. Returns 0 on success.
fn prop_service_set(procs: &mut Vec<Proc>, key: &[u8], value: &[u8]) -> i32 {
    if key.is_empty() || key.len() > 64 { return 1; }
    let ctx = match prop_context_for(key) { Some(c) => c, None => return 1 };
    let mut path = b"/dev/__properties__/".to_vec();
    path.extend_from_slice(&ctx);
    let node = {
        let v = vfs();
        match v.resolve(&path, true) {
            Ok((rp, kind, sz, _)) => match v.node_for_lower(&rp, kind, 0) {
                Ok(i) => Some((i, sz as usize)),
                Err(_) => None,
            },
            Err(_) => None,
        }
    };
    let (node, size) = match node { Some(n) => n, None => return 1 };
    {
        // Read the full area into memory (the lazy lower file's data is not
        // loaded until materialise(), which for a rootfs fs-session node needs
        // read_at), apply the update and store it back as an upper file.
        let full = {
            let v = vfs();
            let mut out = alloc::vec![0u8; size];
            let mut off = 0usize;
            while off < out.len() {
                let n = core::cmp::min(out.len() - off, 65536);
                match v.read_at(node, off, n) {
                    Ok(c) if !c.is_empty() => { let k = c.len().min(n); out[off..off+k].copy_from_slice(&c[..k]); off += k; }
                    _ => break,
                }
            }
            out
        };
        let mut full = full;
        if size == 0 || !pa_set(&mut full, key, value) { return 1; }
        vfs().set_upper_data(node, full);
    }
    // bump global serial in properties_serial
    let serial_node = {
        let v = vfs();
        match v.resolve(b"/dev/__properties__/properties_serial", true) {
            Ok((rp, kind, sz, _)) => v.node_for_lower(&rp, kind, 0).ok().map(|i| (i, sz as usize)),
            Err(_) => None,
        }
    };
    if let Some((sn, ssz)) = serial_node {
        let mut d = {
            let v = vfs();
            let mut out = alloc::vec![0u8; ssz];
            let mut off = 0usize;
            while off < out.len() {
                let n = core::cmp::min(out.len() - off, 65536);
                match v.read_at(sn, off, n) {
                    Ok(c) if !c.is_empty() => { let k = c.len().min(n); out[off..off+k].copy_from_slice(&c[..k]); off += k; }
                    _ => break,
                }
            }
            out
        };
        if d.len() >= PA_HDR + 8 {
            let cur = p_rd32(&d, PA_HDR + 4);
            p_wr32(&mut d, PA_HDR + 4, cur.wrapping_add(1));
            vfs().set_upper_data(sn, d);
        }
    }
    prop_invalidate_pages(procs, node);
    if let Some((sn, _)) = serial_node { prop_invalidate_pages(procs, sn); }
    0
}
