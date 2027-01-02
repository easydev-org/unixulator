// the legacy compile-time embedded rootfs) + in-memory writable upper overlay.
//
// Part of easy-cube (easy-os-cube). Included from main.rs.
//
// Lower protocol ops (superset of easyrt::fs on the same FsSession wire):
//   SOP_SIZE/READ/STAT/SET_ROOT from easyrt, plus:
//   SOP_READDIR (0x59): path@buf[0..], entries at SESS_HDR:
//        repeated [u8 kind][u8 namelen][name bytes] ...  reply = byte count
//   SOP_READLINK (0x5A): path@buf[0..], target at SESS_HDR; reply = len
// STAT word: kind in bits 60..61 (0 file, 1 dir, 2 symlink), bit 62 = dir
// (easyrt compatibility), size in bits 0..55.

use crate::*;
use alloc::collections::BTreeSet;

pub const KIND_FILE: u8 = 0;
pub const KIND_DIR: u8 = 1;
pub const KIND_SYMLINK: u8 = 2;

pub const OP_READDIR: u32 = 0x59;
pub const OP_READLINK: u32 = 0x5A;

/// Thin adapter over the canonical `easy_svc::fs::FsClient` (phase A): the
/// session frame, wire layout and error envelope all live in easy-svc.
/// The VFS lower layer is called through `&self` from the (single-threaded)
/// server, so interior mutability is used to call `&mut self` client methods.
pub struct FsClient { c: core::cell::UnsafeCell<easy_svc::fs::FsClient> }

pub fn vfs_err(code: u32) -> i64 { -(code as i64) }

impl FsClient {
    pub fn open(open_ep: u64, root: &[u8]) -> Option<FsClient> {
        // 2 MiB FsClient frame (issue #8/#13): FsSession keeps the server-side
        // mapping persistent (issue #13), so a 64 KiB chunk travels in ONE
        // client->vfsd request instead of 17 x 3840-byte requests.
        let mut c = unsafe { easy_svc::fs::FsClient::open_large(open_ep)? };
        if !root.is_empty() && c.set_root(root).is_err() { return None; }
        Some(FsClient { c: core::cell::UnsafeCell::new(c) })
    }
    #[inline]
    pub fn c(&self) -> &mut easy_svc::fs::FsClient { unsafe { &mut *self.c.get() } }
    pub fn stat(&self, path: &[u8]) -> Result<(u8, u64), i64> {
        let (k, sz) = self.c().stat(path).map_err(vfs_err)?;
        let k = if k == 1 { KIND_DIR } else { k };
        Ok((k, sz))
    }
    pub fn read(&self, path: &[u8], size: u64) -> Result<Vec<u8>, i64> {
        // Read through the 4 KiB FsClient frame (FsClient::read_at loops over
        // frame capacity internally). `open_large` (2 MiB frame, issue #8)
        // regressed enlightenment startup several-fold because each request
        // remaps a 2 MiB frame server-side; 4 KiB + coalesced store reads is
        // faster for this metadata/ELF workload.
        let mut out = alloc::vec![0u8; size as usize];
        let n = self.c().read_at(path, 0, &mut out).map_err(vfs_err)?;
        out.truncate(n);
        Ok(out)
    }
    pub fn read_at(&self, path: &[u8], off: u64, len: usize) -> Result<Vec<u8>, i64> {
        let mut out = alloc::vec![0u8; len];
        let n = self.c().read_at(path, off, &mut out).map_err(vfs_err)?;
        out.truncate(n);
        Ok(out)
    }
    pub fn readdir(&self, path: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, i64> {
        let mut buf = alloc::vec![0u8; 8192];
        let n = self.c().readdir(path, &mut buf).map_err(vfs_err)?;
        let n = core::cmp::min(n, buf.len());
        let b = &buf[..n];
        let mut out = Vec::new();
        let mut p = 0usize;
        while p + 2 <= n {
            let kind = b[p];
            let nl = b[p + 1] as usize;
            p += 2;
            if p + nl > n { break; }
            out.push((kind, b[p..p + nl].to_vec()));
            p += nl;
        }
        Ok(out)
    }
    pub fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i64> {
        let mut buf = alloc::vec![0u8; 1024];
        let n = self.c().readlink(path, &mut buf).map_err(vfs_err)?;
        let n = core::cmp::min(n, buf.len());
        Ok(buf[..n].to_vec())
    }
}

pub struct NodeEnt {
    pub path: Vec<u8>,
    pub kind: u8,
    pub mode: u32,
    pub data: Vec<u8>,
    pub upper: bool,
    /// Lower-layer file not yet loaded into `data` (static Linux binaries and
    /// shared libraries are 1-50 MB each; loading them into the 64 MB heap on
    /// first open exhausts it). `lazy_size` is the lower file size; reads go
    /// straight to the fs server session, and the first write materialises.
    pub lazy_size: u64,
    /// extended attributes (name -> value), stored on the upper node.
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

pub enum Lower {
    None,
    Embedded(BTreeMap<Vec<u8>, (u8, Vec<u8>)>), // path -> (kind, data)
    Session(FsClient),
}

pub struct Vfs {
    pub lower: Lower,
    pub nodes: Vec<NodeEnt>,
    pub idx: BTreeMap<Vec<u8>, usize>,
    pub whiteout: BTreeSet<Vec<u8>>,
}

pub static mut VFS: Option<Vfs> = None;

pub fn vfs() -> &'static mut Vfs {
    unsafe { VFS.as_mut().unwrap() }
}

// ---- lower-layer caches ----
// The lower layer (imagefs session) is immutable for the lifetime of the
// server, so every metadata lookup / readdir / readlink answer can be cached
// forever. GTK applications probe tens of thousands of paths during startup
// (icon themes, mime types, .desktop files, fontconfig, XDG dirs) and most of
// them do not exist; without a negative cache every probe becomes a
// synchronous fs-session round-trip and cold start takes minutes.
#[derive(Clone, Copy)]
pub struct CachedStat { k: u8, sz: u64, err: i64 }
pub static mut LOWER_STAT: Option<BTreeMap<Vec<u8>, CachedStat>> = None;
pub static mut LOWER_READDIR: Option<BTreeMap<Vec<u8>, (i64, Vec<(u8, Vec<u8>)>)>> = None;
pub static mut LOWER_READLINK: Option<BTreeMap<Vec<u8>, (i64, Vec<u8>)>> = None;

pub fn lower_stat_cache() -> &'static mut BTreeMap<Vec<u8>, CachedStat> {
    unsafe { if LOWER_STAT.is_none() { LOWER_STAT = Some(BTreeMap::new()); } LOWER_STAT.as_mut().unwrap() }
}
pub fn lower_readdir_cache() -> &'static mut BTreeMap<Vec<u8>, (i64, Vec<(u8, Vec<u8>)>)> {
    unsafe { if LOWER_READDIR.is_none() { LOWER_READDIR = Some(BTreeMap::new()); } LOWER_READDIR.as_mut().unwrap() }
}
pub fn lower_readlink_cache() -> &'static mut BTreeMap<Vec<u8>, (i64, Vec<u8>)> {
    unsafe { if LOWER_READLINK.is_none() { LOWER_READLINK = Some(BTreeMap::new()); } LOWER_READLINK.as_mut().unwrap() }
}

/// Small read cache for lazy lower files: dynamic libraries and ELF segments
/// are loaded page by page through `read_at`; caching 64 KiB-aligned chunks
/// turns 16 fs-session round-trips into one. FIFO eviction bounds it to
/// 96 chunks (6 MiB).
pub const READ_CACHE_CHUNK: usize = 64 * 1024;
pub const READ_CACHE_MAX: usize = 96;
pub struct ReadChunk { path: Vec<u8>, chunk: u64, data: Vec<u8> }
pub static mut READ_CACHE: Option<Vec<ReadChunk>> = None;
pub static mut READ_CACHE_HEAD: usize = 0;
pub fn read_cache() -> &'static mut Vec<ReadChunk> {
    unsafe { if READ_CACHE.is_none() { READ_CACHE = Some(Vec::new()); } READ_CACHE.as_mut().unwrap() }
}
/// Index of a cached chunk (None on miss). Avoids cloning the 64 KiB chunk
/// just to test for presence (the caller copies the wanted slice directly).
pub fn read_cache_find(path: &[u8], chunk: u64) -> Option<usize> {
    let c = read_cache();
    for (i, e) in c.iter().enumerate() {
        if e.chunk == chunk && e.path.as_slice() == path { return Some(i); }
    }
    None
}
pub fn read_cache_put(path: &[u8], chunk: u64, data: Vec<u8>) {
    let c = read_cache();
    if c.len() >= READ_CACHE_MAX {
        unsafe {
            let idx = if READ_CACHE_HEAD < c.len() { READ_CACHE_HEAD } else { 0 };
            READ_CACHE_HEAD = (idx + 1) % READ_CACHE_MAX;
            c[idx] = ReadChunk { path: path.to_vec(), chunk, data };
        }
    } else {
        c.push(ReadChunk { path: path.to_vec(), chunk, data });
    }
}

pub fn path_parent(path: &[u8]) -> Vec<u8> { ux_unix::path::parent(path) }

pub fn path_join(dir: &[u8], name: &[u8]) -> Vec<u8> { ux_unix::path::join(dir, name) }

/// Normalize an absolute path (no symlink resolution): collapse `//`, `.`, `..`.
/// Unix path normalization (shared in `ux_unix::path`).
pub fn norm_path(cwd: &[u8], p: &[u8]) -> Vec<u8> { ux_unix::path::norm_path(cwd, p) }

impl Vfs {
    pub fn new(lower: Lower, embedded_files: &[(&[u8], &[u8])], embedded_dirs: &[&[u8]]) -> Vfs {
        let mut v = Vfs { lower, nodes: Vec::new(), idx: BTreeMap::new(), whiteout: BTreeSet::new() };
        // Embedded fallback rootfs: populate lower map plus implicit parent dirs.
        if let Lower::Embedded(ref mut m) = v.lower {
            for &d in embedded_dirs {
                m.entry(d.to_vec()).or_insert((KIND_DIR, Vec::new()));
                let mut cur = d.to_vec();
                loop {
                    let p = path_parent(&cur);
                    if p == cur { break; }
                    m.entry(p.clone()).or_insert((KIND_DIR, Vec::new()));
                    cur = p;
                }
            }
            for &(p, d) in embedded_files {
                m.insert(p.to_vec(), (KIND_FILE, d.to_vec()));
                let mut cur = p.to_vec();
                loop {
                    let par = path_parent(&cur);
                    if par == cur { break; }
                    m.entry(par.clone()).or_insert((KIND_DIR, Vec::new()));
                    cur = par;
                }
            }
        }
        v
    }
    pub fn lower_stat(&self, path: &[u8]) -> Result<(u8, u64), i64> {
        if self.whiteout.contains(path) { return Err(-2); }
        match &self.lower {
            Lower::None => Err(-2),
            Lower::Embedded(m) => match m.get(path) {
                Some((k, d)) => Ok((*k, if *k == KIND_FILE { d.len() as u64 } else { 0 })),
                None => Err(-2),
            },
            Lower::Session(c) => {
                if let Some(&e) = lower_stat_cache().get(path) {
                    unsafe { ST_LOWER_CACHE_HIT += 1; }
                    if e.err != 0 { return Err(e.err); }
                    return Ok((e.k, e.sz));
                }
                unsafe { ST_LOWER_CACHE_MISS += 1; ST_FS_STAT += 1; }
                let tf0 = if stats_enabled() { crate::mono_ns() } else { 0 };
                let mut r = c.stat(path);
                if let Err(-2) = r {
                    // Workaround for imagefsd's stat() not resolving relative
                    // symlinks whose target contains `..` (e.g. Ubuntu's
                    // /etc/os-release -> ../usr/lib/os-release): a failed stat
                    // may still be a symlink; ask readlink.
                    if let Ok(t) = c.readlink(path) {
                        if !t.is_empty() { r = Ok((KIND_SYMLINK, t.len() as u64)); }
                    }
                }
                if tf0 != 0 { unsafe { ST_FS_NS += crate::mono_ns() - tf0; } }
                let e = match r {
                    Ok((k, sz)) => CachedStat { k, sz, err: 0 },
                    Err(err) => CachedStat { k: 0, sz: 0, err },
                };
                lower_stat_cache().insert(path.to_vec(), e);
                r
            }
        }
    }
    pub fn lower_read(&self, path: &[u8], size: u64) -> Result<Vec<u8>, i64> {
        match &self.lower {
            Lower::None => Err(-2),
            Lower::Embedded(m) => match m.get(path) {
                Some((KIND_FILE, d)) => Ok(d.clone()),
                Some((KIND_DIR, _)) => Err(-21),
                Some((KIND_SYMLINK, d)) => Ok(d.clone()),
                Some(_) => Err(-2),
                None => Err(-2),
            },
            Lower::Session(c) => c.read(path, size),
        }
    }
    pub fn lower_readdir(&self, path: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, i64> {
        match &self.lower {
            Lower::None => Err(-2),
            Lower::Embedded(m) => {
                // Ensure path is a directory.
                if !matches!(m.get(path), Some((KIND_DIR, _))) { return Err(-20); }
                let mut out = Vec::new();
                for (p, (k, _)) in m.iter() {
                    if p == path { continue; }
                    if path_parent(p) == path {
                        if let Some(name) = p.strip_prefix(if path == b"/" { b"/".as_slice() } else { path })
                            .and_then(|s| s.strip_prefix(b"/"))
                        {
                            if !name.contains(&b'/') { out.push((*k, name.to_vec())); }
                        }
                    }
                }
                Ok(out)
            }
            Lower::Session(c) => {
                if let Some((err, ents)) = lower_readdir_cache().get(path) {
                    if *err != 0 { return Err(*err); }
                    return Ok(ents.clone());
                }
                unsafe { ST_FS_READDIR += 1; }
                let r = c.readdir(path);
                match &r {
                    Ok(ents) => { lower_readdir_cache().insert(path.to_vec(), (0, ents.clone())); }
                    Err(e) => { lower_readdir_cache().insert(path.to_vec(), (*e, Vec::new())); }
                }
                r
            }
        }
    }
    pub fn lower_readlink(&self, path: &[u8]) -> Result<Vec<u8>, i64> {
        match &self.lower {
            Lower::None => Err(-22),
            Lower::Embedded(m) => match m.get(path) {
                Some((KIND_SYMLINK, d)) => Ok(d.clone()),
                Some(_) => Err(-22),
                None => Err(-2),
            },
            Lower::Session(c) => {
                if let Some((err, tgt)) = lower_readlink_cache().get(path) {
                    if *err != 0 { return Err(*err); }
                    return Ok(tgt.clone());
                }
                unsafe { ST_FS_READLINK += 1; }
                let r = c.readlink(path);
                match &r {
                    Ok(t) => { lower_readlink_cache().insert(path.to_vec(), (0, t.clone())); }
                    Err(e) => { lower_readlink_cache().insert(path.to_vec(), (*e, Vec::new())); }
                }
                r
            }
        }
    }

    /// Raw lstat: upper (idx) wins, then lower (unless whited out).
    pub fn lstat(&self, path: &[u8]) -> Result<(u8, u64, u32), i64> {
        if let Some(&i) = self.idx.get(path) {
            let n = &self.nodes[i];
            let sz = if n.kind == KIND_FILE { if n.lazy_size != 0 { n.lazy_size } else { n.data.len() as u64 } }
                     else if n.kind == KIND_SYMLINK { n.data.len() as u64 } else { 0 };
            return Ok((n.kind, sz, n.mode));
        }
        let (k, sz) = self.lower_stat(path)?;
        let mode = match k {
            KIND_DIR => 0o040755,
            KIND_SYMLINK => 0o120777,
            _ => 0o100755,
        };
        Ok((k, sz, mode))
    }
    pub fn readlink_raw(&mut self, path: &[u8]) -> Result<Vec<u8>, i64> {
        if let Some(&i) = self.idx.get(path) {
            let n = &self.nodes[i];
            if n.kind != KIND_SYMLINK { return Err(-22); }
            return Ok(n.data.clone());
        }
        self.lower_readlink(path)
    }

    /// Follow symlinks including the final component. Returns the resolved path
    /// and its lstat info.
    pub fn resolve(&mut self, path: &[u8], follow_final: bool) -> Result<(Vec<u8>, u8, u64, u32), i64> {
        // A trailing slash requires the final component to be a directory
        // (POSIX): Xorg's module loader probes each candidate with `path/` and
        // relies on ENOTDIR to skip regular files.
        let trailing_slash = path.len() > 1 && path[path.len() - 1] == b'/';
        let mut cur = norm_path(b"/", path);
        for _ in 0..40 {
            // Walk component by component checking symlinks.
            let mut prefix = Vec::new();
            let comps: Vec<Vec<u8>> = cur.split(|&c| c == b'/').filter(|c| !c.is_empty()).map(|c| c.to_vec()).collect();
            if comps.is_empty() {
                let (k, sz, mode) = self.lstat(b"/")?;
                return Ok((b"/".to_vec(), k, sz, mode));
            }
            let mut redirected = false;
            for (ci, comp) in comps.iter().enumerate() {
                if prefix.is_empty() { prefix.push(b'/'); }
                else if prefix.last() != Some(&b'/') { prefix.push(b'/'); }
                prefix.extend_from_slice(comp);
                let is_last = ci + 1 == comps.len();
                if is_last && !follow_final { break; }
                let st = match self.lstat(&prefix) {
                    Ok(s) => s,
                    Err(e) => return Err(e),
                };
                if st.0 == KIND_SYMLINK {
                    let target = self.readlink_raw(&prefix)?;
                    let mut rest = Vec::new();
                    for c in comps.iter().skip(ci + 1) { rest.push(b'/'); rest.extend_from_slice(c); }
                    let mut newp: Vec<u8> = if !target.is_empty() && target[0] == b'/' {
                        target
                    } else {
                        let mut t = path_parent(&prefix);
                        if t == b"/" { t.clear(); }
                        t.push(b'/');
                        t.extend_from_slice(&target);
                        t
                    };
                    newp.extend_from_slice(&rest);
                    cur = norm_path(b"/", &newp);
                    redirected = true;
                    break;
                }
            }
            if !redirected {
                let (k, sz, mode) = self.lstat(&cur)?;
                if trailing_slash && k != KIND_DIR { return Err(-20); } // ENOTDIR
                return Ok((cur, k, sz, mode));
            }
        }
        Err(-40) // ELOOP
    }

    pub fn node_for_lower(&mut self, path: &[u8], kind: u8, size: u64) -> Result<usize, i64> {
        if let Some(&i) = self.idx.get(path) { return Ok(i); }
        let (data, lazy_size) = if kind == KIND_FILE {
            if self.lower_is_session() {
                // Defer the read: keep the lower session as backing. `data`
                // stays empty and `lazy_size` records the lower file length.
                (Vec::new(), size)
            } else {
                // Embedded (compile-time) lower: load eagerly as before.
                (self.lower_read(path, size)?, 0)
            }
        } else if kind == KIND_SYMLINK {
            (self.lower_readlink(path).unwrap_or_default(), 0)
        } else { (Vec::new(), 0) };
        let mode = match kind { KIND_DIR => 0o040755, KIND_SYMLINK => 0o120777, _ => 0o100755 };
        let i = self.nodes.len();
        self.nodes.push(NodeEnt { path: path.to_vec(), kind, mode, data, upper: false, lazy_size, xattrs: BTreeMap::new() });
        self.idx.insert(path.to_vec(), i);
        Ok(i)
    }
    pub fn lower_is_session(&self) -> bool { matches!(self.lower, Lower::Session(_)) }
    /// Read up to `len` bytes at `off` from node `i` (upper data or lazy lower).
    pub fn read_at(&self, i: usize, off: usize, len: usize) -> Result<Vec<u8>, i64> {
        let n = &self.nodes[i];
        if n.kind != KIND_FILE { return Err(-21); }
        if n.lazy_size == 0 && !n.data.is_empty() || n.upper {
            let d = &n.data;
            if off >= d.len() { return Ok(Vec::new()); }
            let end = core::cmp::min(d.len(), off.saturating_add(len));
            return Ok(d[off..end].to_vec());
        }
        // lazy lower file: read through the 64 KiB chunk cache
        let size = n.lazy_size as usize;
        if off >= size { return Ok(Vec::new()); }
        let want = core::cmp::min(len, size - off);
        match &self.lower {
            Lower::Session(c) => {
                let mut out = Vec::with_capacity(want);
                let mut cur = off;
                let end = off + want;
                while cur < end {
                    let ci = (cur / READ_CACHE_CHUNK) as u64;
                    let coff = ci as usize * READ_CACHE_CHUNK;
                    let clen = core::cmp::min(READ_CACHE_CHUNK, size.saturating_sub(coff));
                    if read_cache_find(&n.path, ci).is_none() {
                        unsafe { ST_FS_READ += 1; ST_FS_READ_BYTES += clen as u64; }
                        let tf0 = if stats_enabled() { crate::mono_ns() } else { 0 };
                        let x = c.read_at(&n.path, coff as u64, clen)?;
                        if tf0 != 0 { unsafe { ST_FS_NS += crate::mono_ns() - tf0; } }
                        read_cache_put(&n.path, ci, x);
                    }
                    // Copy straight out of the cache (no per-call 64 KiB clone).
                    let cache = read_cache();
                    let inside = cur - coff;
                    let mut got = 0usize;
                    if let Some(ei) = read_cache_find(&n.path, ci) {
                        let e = &cache[ei];
                        if inside < e.data.len() {
                            let take = core::cmp::min(end - cur, e.data.len() - inside);
                            out.extend_from_slice(&e.data[inside..inside + take]);
                            got = take;
                        }
                    }
                    if got == 0 { break; }
                    cur += got;
                }
                Ok(out)
            }
            _ => {
                // Embedded lower was already loaded eagerly; fall back to data.
                let d = &n.data;
                if off >= d.len() { return Ok(Vec::new()); }
                let end = core::cmp::min(d.len(), off.saturating_add(len));
                Ok(d[off..end].to_vec())
            }
        }
    }
    /// Materialise a lazy lower file into `data` (e.g. before a write or when
    /// the caller needs the whole content, such as loading an ELF image).
    pub fn materialise(&mut self, i: usize) -> Result<(), i64> {
        if self.nodes[i].lazy_size == 0 { return Ok(()); }
        let size = self.nodes[i].lazy_size as usize;
        let path = self.nodes[i].path.clone();
        let data = match &self.lower {
            Lower::Session(c) => c.read(&path, size as u64)?,
            _ => Vec::new(),
        };
        self.nodes[i].data = data;
        self.nodes[i].lazy_size = 0;
        Ok(())
    }
    /// Materialise a loaded lower file node so that afterwards the server no
    /// longer needs its fs-server session for reads: the content lives in the
    /// upper layer and the lower session is released.
    pub fn release_lower(&mut self) {
        self.lower = Lower::None;
    }
    pub fn ensure_upper(&mut self, i: usize) -> usize {
        if !self.nodes[i].upper {
            self.nodes[i].upper = true;
        }
        i
    }
    /// Promote a node to the upper layer AND materialise its lower content so
    /// callers can modify `nodes[i].data` in place.
    pub fn upper_materialised(&mut self, i: usize) -> Result<usize, i64> {
        self.ensure_upper(i);
        if self.nodes[i].lazy_size != 0 { self.materialise(i)?; }
        Ok(i)
    }
    /// Replace the node's content with `data` (promoting to upper).
    pub fn set_upper_data(&mut self, i: usize, data: Vec<u8>) {
        self.nodes[i].upper = true;
        self.nodes[i].lazy_size = 0;
        self.nodes[i].data = data;
    }
    pub fn create_upper(&mut self, path: &[u8], kind: u8, data: Vec<u8>, mode: u32) -> usize {
        self.whiteout.remove(path);
        if let Some(&i) = self.idx.get(path) {
            self.nodes[i].kind = kind; self.nodes[i].data = data; self.nodes[i].mode = mode; self.nodes[i].upper = true;
            return i;
        }
        let i = self.nodes.len();
        self.nodes.push(NodeEnt { path: path.to_vec(), kind, mode, data, upper: true, lazy_size: 0, xattrs: BTreeMap::new() });
        self.idx.insert(path.to_vec(), i);
        i
    }
    pub fn remove_tree(&mut self, path: &[u8]) {
        let pfx = if path == b"/" { b"/".to_vec() } else { let mut p = path.to_vec(); p.push(b'/'); p };
        let victims: Vec<Vec<u8>> = self.idx.keys().filter(|k| k.as_slice() == path || (k.len() > pfx.len() - 1 && k.starts_with(&pfx))).cloned().collect();
        for v in victims { self.idx.remove(&v); }
        self.whiteout.insert(path.to_vec());
        // whiteout descendants encountered in lower listing
        // (readdir filtering checks ancestors, so inserting path is enough)
    }
    pub fn is_whiteouted(&self, path: &[u8]) -> bool {
        if self.whiteout.contains(path) { return true; }
        let mut cur = path.to_vec();
        loop {
            let p = path_parent(&cur);
            if p == cur { return false; }
            if self.whiteout.contains(&p) { return true; }
            cur = p;
        }
    }
    pub fn is_lower_dir(&self, path: &[u8]) -> bool {
        if self.is_whiteouted(path) { return false; }
        matches!(self.lower_stat(path), Ok((KIND_DIR, _)))
    }
    pub fn readdir(&mut self, path: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, i64> {
        // Synthetic procfs directories that are not in the VFS.
        if path.starts_with(b"/proc/") {
            let np = norm_path(b"/", path);
            if let Some((k, _, _, _)) = proc_stat(&np) {
                if k != KIND_DIR { return Err(-20); }
                let rest = &np[6..];
                if rest.ends_with(b"/task") || rest == b"thread-self" {
                    let tids = unsafe { PROC_TIDS.clone().unwrap_or_else(|| alloc::vec![PROC_TID]) };
                    return Ok(tids.into_iter().map(|t| (KIND_DIR, alloc::format!("{}", t).into_bytes())).collect());
                }
                return Ok(Vec::new());
            }
        }
        // Must be a directory in the merged view.
        let (_, k, _, _) = self.resolve(path, true)?;
        if k != KIND_DIR { return Err(-20); }
        let path = norm_path(b"/", path);
        let mut out: BTreeMap<Vec<u8>, u8> = BTreeMap::new();
        if self.is_lower_dir(&path) {
            if let Ok(ents) = self.lower_readdir(&path) {
                for (k, name) in ents {
                    if name == b"." || name == b".." { continue; }
                    let full = path_join(&path, &name);
                    if self.is_whiteouted(&full) { continue; }
                    out.insert(name, k);
                }
            }
        }
        // Upper entries (including loaded lower ones): only direct children.
        for (p, &i) in self.idx.iter() {
            if p == &path { continue; }
            if path_parent(p) == path {
                if let Some(name) = p.strip_prefix(if path == b"/" { b"/".as_slice() } else { path.as_slice() })
                    .and_then(|s| s.strip_prefix(b"/"))
                {
                    if !name.contains(&b'/') { out.insert(name.to_vec(), self.nodes[i].kind); }
                }
            }
        }
        // Any newly created upper directory whose parents weren't explicit.
        Ok(out.into_iter().map(|(n, k)| (k, n)).collect())
    }
    /// Serialize the upper-layer nodes into `out` as `CUBELAYER1`:
    /// [u8 magic[10]="CUBELAYER1"][u32 count] then per node
    /// [u16 path_len][path][u8 kind][u32 mode][u32 data_len][data].
    /// Used by easy-cube builder RUN to commit container filesystem changes.
    pub fn dump_upper(&self, out: &mut [u8]) -> usize {
        let mut need = 10 + 4;
        let ups: Vec<usize> = (0..self.nodes.len()).filter(|&i| self.nodes[i].upper && self.nodes[i].path != b"/").collect();
        for &i in ups.iter() {
            let n = &self.nodes[i];
            need += 2 + n.path.len() + 1 + 4 + 4 + n.data.len();
        }
        if need > out.len() { return 0; }
        out[0..10].copy_from_slice(b"CUBELAYER1");
        out[10..14].copy_from_slice(&(ups.len() as u32).to_le_bytes());
        let mut o = 14usize;
        for &i in ups.iter() {
            let n = &self.nodes[i];
            let pl = n.path.len() as u16;
            out[o..o+2].copy_from_slice(&pl.to_le_bytes()); o += 2;
            out[o..o+n.path.len()].copy_from_slice(&n.path); o += n.path.len();
            out[o] = n.kind; o += 1;
            out[o..o+4].copy_from_slice(&n.mode.to_le_bytes()); o += 4;
            out[o..o+4].copy_from_slice(&(n.data.len() as u32).to_le_bytes()); o += 4;
            out[o..o+n.data.len()].copy_from_slice(&n.data); o += n.data.len();
        }
        o
    }
    pub fn data_of(&self, idx: usize) -> &[u8] { &self.nodes[idx].data }
    pub fn size_of(&self, idx: usize) -> u64 {
        let n = &self.nodes[idx];
        if n.lazy_size != 0 { n.lazy_size } else { n.data.len() as u64 }
    }
    pub fn path_of(&self, idx: usize) -> &[u8] { &self.nodes[idx].path }
    pub fn kind_of(&self, idx: usize) -> u8 { self.nodes[idx].kind }
    pub fn is_lazy(&self, idx: usize) -> bool { self.nodes[idx].lazy_size != 0 }
}

pub fn node_data(idx: usize) -> &'static [u8] {
    let v = vfs();
    let d: &[u8] = v.data_of(idx);
    unsafe { core::slice::from_raw_parts(d.as_ptr(), d.len()) }
}

/// Resolve the cwd-relative guest path.
pub fn guest_abs(p: &Proc, path: &[u8]) -> Vec<u8> {
    norm_path(&p.cwd, path)
}

/// VFS open: returns inode id.
pub fn fs_open(path: &[u8], flags: i32) -> Result<usize, i64> {
    let creat = flags & 0x40 != 0;
    let trunc = flags & 0x200 != 0;
    let excl = flags & 0x80 != 0;
    let v = vfs();
    if path == b"/dev/null" || path == b"/dev/zero" || path == b"/dev/urandom" || path == b"/dev/fb0"
        || path == b"/dev/input/event0" || path == b"/dev/input/event1"
        || path == b"/dev/dri/card0" || path == b"/dev/dri/renderD128" || path == b"/dev/kmsg" {
        // Virtual device nodes: synthesize a node entry.
        return Ok(v.create_upper(path, KIND_FILE, Vec::new(), 0o100666));
    }
    // Devices we do not provide: ENODEV (Linux returns ENODEV for an absent
    // device node driver; ENXIO is also acceptable).
    if path == b"/dev/rtc" || path == b"/dev/rtc0" || path == b"/dev/loop-control"
        || path == b"/dev/fuse" || path == b"/dev/net/tun" || path == b"/dev/uinput"
        || path == b"/dev/snd/controlC0" || path == b"/dev/snd/pcmC0D0p" || path == b"/dev/snd/timer" {
        return Err(-19); // ENODEV
    }
    if path.starts_with(b"/dev/shm/") {
        // POSIX shared memory (shm_open / wlroots shm allocator).
        let rp = norm_path(b"/", path);
        if shm_find_path(&rp).is_some() {
            return Ok(v.create_upper(&rp, KIND_FILE, Vec::new(), 0o100600));
        }
        if creat || (flags & 3) != 0 {
            let id = match shm_create(0, Some(rp.clone())) { Some(i) => i, None => return Err(-12) };
            unsafe { SHM_OPEN_LAST = id; }
            return Ok(v.create_upper(&rp, KIND_FILE, Vec::new(), 0o100600));
        }
        return Err(-2);
    }
    if path.starts_with(b"/proc/") {
        // Synthetic procfs directories (task, fd, ns, ...) and files.
        let np = norm_path(b"/", path);
        if let Some((k, _, mode, _)) = proc_stat(&np) {
            if k == KIND_DIR { return Ok(v.create_upper(path, KIND_DIR, Vec::new(), mode)); }
            if k == KIND_SYMLINK { return Ok(v.create_upper(path, KIND_SYMLINK, Vec::new(), mode)); }
        }
        if let Some(i) = procfs_open(path) { return Ok(i); }
        return Ok(v.create_upper(path, KIND_DIR, Vec::new(), 0o040555));
    }
    if is_cgroup_path(path) {
        // cgroup2 control file: synthesize its current value on open; writes
        // are routed to cg_write() in the syscall layer.
        if let Some(data) = cg_read(path) {
            return Ok(v.create_upper(path, KIND_FILE, data, 0o100644));
        }
    }
    let follow = flags & 0x20000 == 0; // O_NOFOLLOW
    let res = v.resolve(path, follow);
    match res {
        Ok((rp, kind, sz, mode)) => {
            if kind == KIND_DIR && (flags & 0x4000 != 0 || false) { /* O_TRUNC on dir ignored */ }
            if creat && excl { return Err(-17); }
            let i = v.node_for_lower(&rp, kind, sz)?;
            if trunc && kind == KIND_FILE {
                v.ensure_upper(i);
                v.nodes[i].data.clear();
                v.nodes[i].lazy_size = 0;
            } else if kind == KIND_FILE && (flags & 3) != 0 {
                // Opening for write promotes a lower file into the upper layer.
                v.ensure_upper(i);
            }
            Ok(i)
        }
        Err(-2) if creat => {
            let rp = norm_path(b"/", path);
            // Parent must exist and be a directory (or be creatable implicit? require).
            if let Ok((_, pk, _, _)) = v.resolve(&path_parent(&rp), true) {
                if pk != KIND_DIR { return Err(-20); }
            } else {
                return Err(-2);
            }
            let mode = if flags & 3 != 0 { 0o100644 } else { 0o100644 };
            Ok(v.create_upper(&rp, KIND_FILE, Vec::new(), mode))
        }
        Err(e) => Err(e),
    }
}

// ---- per-process context for /proc synthesis (set before fs_open by the syscall layer) ----
pub static mut PROC_NS_IDS: Option<[(Vec<u8>, Vec<u8>); 7]> = None;
/// ns names -> "[inode]" strings for /proc/self/ns/* symlinks (P1.9).
pub fn set_proc_ns_ids(mnt: u32, pid: u32, net: u32, uts: u32, ipc: u32, user: u32, cgroup: u32) {
    unsafe {
        PROC_NS_IDS = Some([
            (b"mnt".to_vec(), alloc::format!("mnt:[{}]", 4026531840u32 + mnt).into_bytes()),
            (b"pid".to_vec(), alloc::format!("pid:[{}]", 4026531836u32 + pid).into_bytes()),
            (b"net".to_vec(), alloc::format!("net:[{}]", 4026531992u32 + net).into_bytes()),
            (b"uts".to_vec(), alloc::format!("uts:[{}]", 4026531838u32 + uts).into_bytes()),
            (b"ipc".to_vec(), alloc::format!("ipc:[{}]", 4026531839u32 + ipc).into_bytes()),
            (b"user".to_vec(), alloc::format!("user:[{}]", 4026531837u32 + user).into_bytes()),
            (b"cgroup".to_vec(), alloc::format!("cgroup:[{}]", 4026531835u32 + cgroup).into_bytes()),
        ]);
    }
}
pub static mut PROC_NS_PID: u64 = 0;
/// When set, /proc/<self>/status etc. report this visible pid (pid-namespace view).
pub fn set_proc_pid_visible(v: u64) { unsafe { if v != 0 { PROC_PID = v; } } }
pub fn set_proc_nspid(p: u64) { unsafe { PROC_NS_PID = p; } }
pub static mut PROC_CAP_PERMITTED: u64 = 0x0000_01ff_ffff_ffff;
pub static mut PROC_CAP_EFFECTIVE: u64 = 0x0000_01ff_ffff_ffff;
pub static mut PROC_SECCOMP_MODE: u32 = 0;
pub static mut PROC_SECCOMP_FILTERS: u32 = 0;
pub fn set_proc_caps(perm: u64, eff: u64, scm: u32, scf: u32) {
    unsafe { PROC_CAP_PERMITTED = perm; PROC_CAP_EFFECTIVE = eff; PROC_SECCOMP_MODE = scm; PROC_SECCOMP_FILTERS = scf; }
}
pub static mut PROC_MOUNTINFO: Option<Vec<u8>> = None;
pub fn set_proc_mountinfo(v: Vec<u8>) { unsafe { PROC_MOUNTINFO = Some(v); } }
pub static mut PROC_PID: u64 = 1;
pub static mut PROC_PPID: u64 = 0;
pub static mut PROC_TID: u64 = 1;
pub static mut PROC_CWD: Option<Vec<u8>> = None;
pub static mut PROC_ARGV0: Option<Vec<u8>> = None;
/// Live thread tids of the reading process's thread group (for /proc/self/task).
pub static mut PROC_TIDS: Option<Vec<u64>> = None;
pub fn set_proc_ctx(pid: u64, ppid: u64, tid: u64, cwd: &[u8], argv0: &[u8]) {
    unsafe {
        PROC_PID = pid; PROC_PPID = ppid; PROC_TID = tid;
        PROC_CWD = Some(cwd.to_vec()); PROC_ARGV0 = Some(argv0.to_vec());
    }
}
pub fn set_proc_tids(v: Vec<u64>) { unsafe { PROC_TIDS = Some(v); } }

/// Parse the /proc/<who>/task or /proc/thread-self prefix:
/// returns (who_is_self, tid_opt, tail_after_task). Also handles the
/// /proc/thread-self alias (tid = PROC_TID).
fn proc_task_split<'a>(rest: &'a [u8]) -> Option<(bool, u64, &'a [u8])> {
    // rest = "<who>/<tail>"
    let slash = rest.iter().position(|&c| c == b'/')?;
    let who = &rest[..slash];
    let tail = &rest[slash + 1..];
    if who == b"thread-self" {
        let tid = unsafe { PROC_TID };
        return Some((true, tid, tail));
    }
    let is_self = who == b"self";
    let is_pid = is_self || (!who.is_empty() && who.iter().all(|c| c.is_ascii_digit()));
    if !is_pid { return None; }
    let rest2 = tail.strip_prefix(b"task/")?;
    let (tid_b, after) = match rest2.iter().position(|&c| c == b'/') {
        Some(i) => (&rest2[..i], &rest2[i+1..]),
        None => (rest2, b"".as_slice()),
    };
    if tid_b.is_empty() { return Some((is_self, 0, b"")); }
    let mut tid: u64 = 0;
    for &c in tid_b { if !c.is_ascii_digit() { return None; } tid = tid * 10 + (c - b'0') as u64; }
    Some((is_self, tid, after))
}

/// Synthetic procfs stat for paths that are not real files: directories such
/// as /proc/self/task, /proc/<pid>/task/<tid>, /proc/thread-self, /proc/self/fd,
/// /proc/self/ns. Returns (kind, size, mode, nlink).
pub fn proc_stat(path: &[u8]) -> Option<(u8, u64, u32, u64)> {
    let mut path = path;
    while path.len() > 1 && path[path.len() - 1] == b'/' { path = &path[..path.len() - 1]; }
    let rest = path.strip_prefix(b"/proc/")?;
    if rest.is_empty() { return None; }
    // /proc/thread-self is a symlink to <pid>/task/<tid>
    if rest == b"thread-self" {
        return Some((KIND_SYMLINK, 0, 0o120777, 1));
    }
    let slash = rest.iter().position(|&c| c == b'/')?;
    let who = &rest[..slash];
    let tail = &rest[slash + 1..];
    let is_self = who == b"self";
    let is_pid = is_self || (!who.is_empty() && who.iter().all(|c| c.is_ascii_digit()));
    if !is_pid { return None; }
    if tail == b"task" {
        // directory with "." + ".." + one entry per live thread
        let n = unsafe { PROC_TIDS.as_ref().map(|v| v.len() as u64).unwrap_or(1) };
        return Some((KIND_DIR, 0, 0o040555, 2 + n));
    }
    if let Some(after) = tail.strip_prefix(b"task/") {
        if after.is_empty() { return Some((KIND_DIR, 0, 0o040555, 2)); }
        let (tid_b, sub) = match after.iter().position(|&c| c == b'/') {
            Some(i) => (&after[..i], &after[i+1..]),
            None => (after, b"".as_slice()),
        };
        if tid_b.is_empty() || !tid_b.iter().all(|c| c.is_ascii_digit()) { return None; }
        let mut tid: u64 = 0;
        for &c in tid_b { tid = tid * 10 + (c - b'0') as u64; }
        // thread dir exists only while that tid is alive
        let alive = unsafe { PROC_TIDS.as_ref().map(|v| v.contains(&tid)).unwrap_or(tid == PROC_TID) };
        if !alive { return None; }
        if sub.is_empty() { return Some((KIND_DIR, 0, 0o040555, 3)); }
        if sub == b"comm" || sub == b"stat" || sub == b"status" || sub == b"cmdline" || sub == b"syscall" {
            return Some((KIND_FILE, 0, 0o100444, 1));
        }
        if sub == b"fd" || sub == b"ns" || sub == b"fdinfo" { return Some((KIND_DIR, 0, 0o040555, 3)); }
        return None;
    }
    if tail == b"fd" || tail == b"fdinfo" || tail == b"ns" || tail == b"map_files" || tail == b"net" {
        return Some((KIND_DIR, 0, 0o040555, 3));
    }
    None
}
pub fn num_bytes(mut v: u64, out: &mut Vec<u8>) {
    let mut b = [0u8; 20]; let mut n = 0usize;
    if v == 0 { b[0] = b'0'; n = 1; }
    while v > 0 { b[n] = b'0' + (v % 10) as u8; n += 1; v /= 10; }
    for i in (0..n).rev() { out.push(b[i]); }
}

// ---- /proc synthesis (Phase 4) ----
// Minimal procfs: /proc/self/{status,stat,cmdline,cwd,exe}, /proc/{pid}/... and
// /proc/self/maps, /proc/self/fd, /proc/mounts, /proc/cpuinfo, /proc/meminfo.
// Content is generated on open (static snapshot in the upper layer).
/// readlink() target for /proc/<pid>/ns/<name> (P1.9).
pub fn proc_readlink(path: &[u8]) -> Option<Vec<u8>> {
    let rest = path.strip_prefix(b"/proc/")?;
    let slash = rest.iter().position(|&c| c == b'/')?;
    let who = &rest[..slash];
    let is_pid = who == b"self" || (who.iter().all(|c| c.is_ascii_digit()) && !who.is_empty());
    if !is_pid { return None; }
    let tail = &rest[slash + 1..];
    let name = tail.strip_prefix(b"ns/")?;
    let ids = unsafe { PROC_NS_IDS.clone() }?;
    ids.iter().find(|(n, _)| n.as_slice() == name).map(|(_, t)| t.clone())
}
pub fn proc_read_file(path: &[u8]) -> Option<Vec<u8>> {
    let (pid, ppid, tid, cwd, argv0) = unsafe {
        (PROC_PID, PROC_PPID, PROC_TID,
         PROC_CWD.clone().unwrap_or_else(|| b"/".to_vec()),
         PROC_ARGV0.clone().unwrap_or_else(|| b"proc".to_vec()))
    };
    let rest = path.strip_prefix(b"/proc/")?;
    // /proc/thread-self -> /proc/<pid>/task/<tid>
    if rest == b"thread-self" || rest.starts_with(b"thread-self/") {
        let sub = if rest.len() > 12 { &rest[12..] } else { b"".as_slice() };
        let mut p = b"/proc/self/task/".to_vec();
        num_bytes(tid, &mut p);
        if !sub.is_empty() { p.push(b'/'); p.extend_from_slice(sub); }
        return proc_read_file(&p);
    }
    let (who, tail) = match rest.iter().position(|&c| c == b'/') {
        Some(i) => (&rest[..i], &rest[i+1..]),
        None => (rest, b"".as_slice()),
    };
    let is_self = who == b"self";
    let is_pid = is_self || (who.iter().all(|c| c.is_ascii_digit()) && who.len() > 0);
    // /proc/<who>/task/<tid>/{comm,stat,status,cmdline,syscall}
    if is_pid {
        if let Some(after) = tail.strip_prefix(b"task/") {
            if let Some(sl) = after.iter().position(|&c| c == b'/') {
                let tid_b = &after[..sl];
                let sub = &after[sl+1..];
                if !tid_b.is_empty() && tid_b.iter().all(|c| c.is_ascii_digit()) {
                    let mut ttid: u64 = 0;
                    for &c in tid_b { ttid = ttid * 10 + (c - b'0') as u64; }
                    let tname = if ttid == tid { argv0.clone() } else { {
                        // live thread name is not tracked separately; report the process name
                        let mut n = argv0.clone(); n.truncate(15); n
                    } };
                    let mut out: Vec<u8> = Vec::new();
                    match sub {
                        b"comm" => { out.extend_from_slice(&tname); out.push(b'\n'); return Some(out); }
                        b"stat" => {
                            out.extend_from_slice(&tname); out.extend_from_slice(b" (proc) S ");
                            num_bytes(pid, &mut out); out.push(b' '); num_bytes(pid, &mut out);
                            out.extend_from_slice(b" 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0 0\n");
                            return Some(out);
                        }
                        b"status" => {
                            out.extend_from_slice(b"Name:\t"); out.extend_from_slice(&tname); out.push(b'\n');
                            out.extend_from_slice(b"State:\tS (sleeping)\nTgid:\t"); num_bytes(pid, &mut out);
                            out.extend_from_slice(b"\nPid:\t"); num_bytes(pid, &mut out);
                            out.extend_from_slice(b"\nPPid:\t"); num_bytes(ppid, &mut out);
                            out.extend_from_slice(b"\nThreads:\t"); num_bytes(unsafe { PROC_TIDS.as_ref().map(|v| v.len() as u64).unwrap_or(1) }, &mut out);
                            out.extend_from_slice(b"\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n");
                            return Some(out);
                        }
                        b"cmdline" => { out.extend_from_slice(&argv0); out.push(0); return Some(out); }
                        b"syscall" => { out.extend_from_slice(b"0 0 0 0 0 0 0 0 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n"); return Some(out); }
                        _ => return None,
                    }
                }
            }
        }
    }
    if !is_pid {
        return match rest {
            b"mounts" => Some(b"proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n".to_vec()),
        b"ns/mnt" | b"ns/pid" | b"ns/net" | b"ns/uts" | b"ns/ipc" | b"ns/user" | b"ns/cgroup" => {
            let name = &tail[3..];
            if let Some(ids) = unsafe { PROC_NS_IDS.clone() } {
                if let Some((_, tgt)) = ids.iter().find(|(n, _)| n.as_slice() == name) {
                    let mut p = b"/proc/".to_vec(); p.extend_from_slice(who); p.extend_from_slice(b"/ns/"); p.extend_from_slice(name);
                    let v = vfs();
                    v.create_upper(&p, KIND_SYMLINK, tgt.clone(), 0o120777);
                    return Some(tgt.clone());
                }
            }
            None
        }
        b"mountinfo" => {
            if let Some(mi) = unsafe { PROC_MOUNTINFO.clone() } { Some(mi) } else {
                let mut s = Vec::new();
                s.extend_from_slice(b"36 35 98:0 / / rw,relatime - rootfs rootfs rw\n");
                s.extend_from_slice(b"37 36 0:1 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n");
                s.extend_from_slice(b"38 36 0:2 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n");
                s.extend_from_slice(b"39 36 0:3 / /dev rw,nosuid,relatime - devtmpfs devtmpfs rw\n");
                s.extend_from_slice(b"40 36 0:4 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n");
                s.extend_from_slice(b"41 36 0:5 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n");
                Some(s)
            }
        }
            b"cmdline" => Some(b"BOOT_IMAGE=/vmlinuz root=/dev/vda rw quiet\n".to_vec()),
            b"cpuinfo" => Some(b"processor\t: 0\nmodel name\t: easyos virtual cpu\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss syscall nx lm\n\n".to_vec()),
            b"meminfo" => Some(b"MemTotal:        3145728 kB\nMemFree:         2097152 kB\nMemAvailable:    2621440 kB\nBuffers:            4096 kB\nCached:           524288 kB\nSwapCached:            0 kB\nActive:           262144 kB\nInactive:         131072 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\nDirty:                 0 kB\nWriteback:             0 kB\nAnonPages:        131072 kB\nMapped:            65536 kB\nShmem:             16384 kB\nSlab:              32768 kB\nSReclaimable:      16384 kB\nSUnreclaim:        16384 kB\n".to_vec()),
            b"version" => Some(b"Linux version 6.1.0 (easyos) #1 SMP\n".to_vec()),
            b"stat" => Some(b"cpu  100 0 100 10000 0 0 0 0 0 0\ncpu0 100 0 100 10000 0 0 0 0 0 0\nintr 0\nctxt 0\nbtime 1704067200\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n".to_vec()),
            b"uptime" => Some(b"100.00 100.00\n".to_vec()),
            b"loadavg" => Some(b"0.00 0.00 0.00 1/1 1\n".to_vec()),
            b"sys/fs/binfmt_misc/status" => Some(b"enabled\n".to_vec()),
            b"sys/fs/binfmt_misc/register" => Some(Vec::new()),
            b"sys/fs/inotify/max_user_watches" => Some(b"65536\n".to_vec()),
            b"sys/fs/inotify/max_user_instances" => Some(b"128\n".to_vec()),
            b"sys/fs/inotify/max_queued_events" => Some(b"16384\n".to_vec()),
            b"sys/kernel/osrelease" => Some(b"6.1.0\n".to_vec()),
            b"sys/kernel/ostype" => Some(b"Linux\n".to_vec()),
            _ => None,
        };
    }
    // Only the reading process's own pid is known in detail; other numeric pids
    // are synthesized with the current values as a placeholder.
    let mut s: Vec<u8> = Vec::new();
    match tail {
        b"status" => {
            s.extend_from_slice(b"Name:\t"); s.extend_from_slice(&argv0); s.push(b'\n');
            s.extend_from_slice(b"State:\tR (running)\nPid:\t"); num_bytes(pid, &mut s);
            s.extend_from_slice(b"\nPPid:\t"); num_bytes(ppid, &mut s);
            s.extend_from_slice(b"\nTgid:\t"); num_bytes(pid, &mut s);
            s.extend_from_slice(b"\nThreads:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n");
            { let nsp = unsafe { PROC_NS_PID }; if nsp != 0 { s.extend_from_slice(b"NSpid:\t"); num_bytes(nsp, &mut s); s.push(b'\n'); } }
            // rlimit + capabilities + seccomp fields that runc/glibc read.
            s.extend_from_slice(b"VmPeak:\t  16384 kB\nVmSize:\t  4096 kB\nVmRSS:\t  1024 kB\nVmData:\t   512 kB\nVmStk:\t   256 kB\n");
            // capabilities + seccomp from the live Proc (set by set_proc_ctx2)
            {
                let (prm, eff, scm, scf) = unsafe { (PROC_CAP_PERMITTED, PROC_CAP_EFFECTIVE, PROC_SECCOMP_MODE, PROC_SECCOMP_FILTERS) };
                let hex16 = |v: u64| -> [u8; 16] {
                    let mut o = [b'0'; 16];
                    for i in 0..16 { let d = ((v >> (60 - i * 4)) & 0xf) as u8; o[i] = if d < 10 { b'0' + d } else { b'a' + d - 10 }; }
                    o
                };
                s.extend_from_slice(b"CapInh:\t0000000000000000\nCapPrm:\t"); s.extend_from_slice(&hex16(prm));
                s.extend_from_slice(b"\nCapEff:\t"); s.extend_from_slice(&hex16(eff));
                s.extend_from_slice(b"\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n");
                s.extend_from_slice(b"NoNewPrivs:\t0\nSeccomp:\t"); num_bytes(scm as u64, &mut s);
                s.extend_from_slice(b"\nSeccomp_filters:\t"); num_bytes(scf as u64, &mut s); s.push(b'\n');
            }
            Some(s)
        }
        b"stat" => {
            s.extend_from_slice(&argv0); s.extend_from_slice(b" (proc) R 0 ");
            num_bytes(pid, &mut s); s.push(b' ');
            num_bytes(pid, &mut s);
            s.extend_from_slice(b" 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0 0\n");
            Some(s)
        }
        b"cmdline" => {
            // argv0 NUL-terminated (only argv[0] is tracked).
            s.extend_from_slice(&argv0); s.push(0);
            Some(s)
        }
        b"comm" => { s.extend_from_slice(&argv0); s.push(b'\n'); Some(s) }
        b"cgroup" => {
            // Place every guest process in a synthetic systemd user session
            // scope so sd_pid_get_session()/logind callers (muffin, kwin,
            // gnome) see a valid session instead of EISDIR on a missing file.
            s.extend_from_slice(b"0::/user.slice/user-0.slice/session-1.scope\n");
            Some(s)
        }
        b"mountinfo" => {
            if let Some(mi) = unsafe { PROC_MOUNTINFO.clone() } { Some(mi) } else {
                let mut s = Vec::new();
                s.extend_from_slice(b"36 35 98:0 / / rw,relatime - rootfs rootfs rw\n");
                s.extend_from_slice(b"37 36 0:1 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n");
                s.extend_from_slice(b"38 36 0:2 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n");
                s.extend_from_slice(b"39 36 0:3 / /dev rw,nosuid,relatime - devtmpfs devtmpfs rw\n");
                s.extend_from_slice(b"40 36 0:4 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n");
                s.extend_from_slice(b"41 36 0:5 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n");
                Some(s)
            }
        }
        b"mounts" => Some(b"proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n".to_vec()),
        b"cwd" => { let mut v = cwd; v.push(0); Some(v) }
        b"exe" | b"root" => { let mut v = argv0; v.push(0); Some(v) }
        b"maps" => {
            let mut s = Vec::new();
            s.extend_from_slice(b"00400000-00401000 r-xp 00000000 00:00 0\n");
            s.extend_from_slice(b"00600000-00601000 rw-p 00000000 00:00 0\n");
            s.extend_from_slice(b"0000600000000000-0000600000001000 r-xp 00000000 00:00 0\n");
            s.extend_from_slice(b"00007ffc00000000-00007ffc00010000 rw-p 00000000 00:00 0 [stack]\n");
            Some(s)
        }
        b"fd" => None,
        _ => {
            if tail == b"fd" || tail.starts_with(b"task") { None } else { None }
        }
    }
}

/// Create a transient VFS node holding a procfs file's contents.
pub fn procfs_open(path: &[u8]) -> Option<usize> {
    let data = proc_read_file(path)?;
    let v = vfs();
    let i = v.create_upper(path, KIND_FILE, data, 0o100444);
    Some(i)
}

/// cgroup2 virtual filesystem (P1.5): a synthesized tree under /sys/fs/cgroup.
/// Each directory is a cgroup; its control files are synthesized on open/read
/// and writes update the stored values. The files are created in the upper
/// layer as empty nodes so the generic VFS open/read path works; content is
/// generated in proc_read_file-style hooks (cg_read) and writes are parsed in
/// the write path via cg_write.
#[derive(Clone, Default)]
pub struct Cgroup {
    pub path: Vec<u8>,              // "/sys/fs/cgroup/<...>"
    pub procs: Vec<u64>,            // pids written to cgroup.procs
    pub controllers: Vec<u8>,       // cgroup.controllers
    pub subtree_control: Vec<u8>,   // cgroup.subtree_control
    pub memory_max: Vec<u8>,
    pub memory_current: Vec<u8>,
    pub cpu_max: Vec<u8>,
    pub pids_max: Vec<u8>,
    pub pids_current: Vec<u8>,
}
static mut CGROUPS: Option<Vec<Cgroup>> = None;
pub fn cgroups() -> &'static mut Vec<Cgroup> {
    unsafe { if CGROUPS.is_none() { CGROUPS = Some(Vec::new()); } CGROUPS.as_mut().unwrap() }
}
/// Initialise the root cgroup and its default control files.
pub fn vfs_cgroup_init() {
    let v = vfs();
    let mkdir = |v: &mut Vfs, p: &[u8]| { v.create_upper(p, KIND_DIR, Vec::new(), 0o040755); };
    let mkfile = |v: &mut Vfs, p: &[u8]| { v.create_upper(p, KIND_FILE, Vec::new(), 0o100644); };
    for d in [b"/sys/fs".as_slice(), b"/sys/fs/cgroup"] { mkdir(v, d); }
    for f in [b"cgroup.controllers".as_slice(), b"cgroup.subtree_control", b"cgroup.procs", b"cgroup.type", b"cgroup.events",
              b"memory.max", b"memory.current", b"memory.stat", b"cpu.max", b"cpu.stat",
              b"pids.max", b"pids.current", b"cgroup.kill"] {
        let mut p = b"/sys/fs/cgroup/".to_vec(); p.extend_from_slice(f); mkfile(v, &p);
    }
    let cgs = cgroups();
    if cgs.is_empty() {
        cgs.push(Cgroup {
            path: b"/sys/fs/cgroup".to_vec(),
            controllers: b"cpu memory pids\n".to_vec(),
            subtree_control: b"cpu memory pids\n".to_vec(),
            memory_max: b"max\n".to_vec(), memory_current: b"0\n".to_vec(),
            cpu_max: b"max 100000\n".to_vec(), pids_max: b"max\n".to_vec(), pids_current: b"1\n".to_vec(),
            ..Default::default()
        });
    }
}
/// True when `path` is under /sys/fs/cgroup (a cgroup file or dir).
pub fn is_cgroup_path(path: &[u8]) -> bool {
    path.starts_with(b"/sys/fs/cgroup")
}
/// Find (or create) the cgroup object for directory `path`.
pub fn cgroup_for(path: &[u8]) -> usize {
    let cgs = cgroups();
    if let Some(i) = cgs.iter().position(|c| c.path == path) { return i; }
    let i = cgs.len();
    cgs.push(Cgroup { path: path.to_vec(), controllers: b"cpu memory pids\n".to_vec(), memory_max: b"max\n".to_vec(), memory_current: b"0\n".to_vec(), cpu_max: b"max 100000\n".to_vec(), pids_max: b"max\n".to_vec(), pids_current: b"1\n".to_vec(), ..Default::default() });
    i
}
/// Read the content of a cgroup control file (`path` = /sys/fs/cgroup/.../<name>).
pub fn cg_read(path: &[u8]) -> Option<Vec<u8>> {
    if !is_cgroup_path(path) { return None; }
    let slash = path.iter().rposition(|&c| c == b'/')?;
    let dir = &path[..slash]; let name = &path[slash + 1..];
    let idx = cgroup_for(dir);
    let c = &cgroups()[idx];
    let val: Vec<u8> = match name {
        b"cgroup.controllers" => c.controllers.clone(),
        b"cgroup.subtree_control" => c.subtree_control.clone(),
        b"cgroup.procs" => { let mut b = Vec::new(); for p in c.procs.iter() { let mut n = *p; let mut d = alloc::vec::Vec::new(); if n == 0 { d.push(b'0'); } while n > 0 { d.push(b'0' + (n % 10) as u8); n /= 10; } for &ch in d.iter().rev() { b.push(ch); } b.push(b'\n'); } b }
        b"cgroup.type" => b"domain\n".to_vec(),
        b"cgroup.events" => b"populated 0\nfrozen 0\n".to_vec(),
        b"memory.max" => c.memory_max.clone(),
        b"memory.current" => c.memory_current.clone(),
        b"memory.stat" => b"anon 0\nfile 0\nkernel 0\n".to_vec(),
        b"cpu.max" => c.cpu_max.clone(),
        b"cpu.stat" => b"usage_usec 0\nuser_usec 0\nsystem_usec 0\n".to_vec(),
        b"pids.max" => c.pids_max.clone(),
        b"pids.current" => c.pids_current.clone(),
        b"cgroup.kill" => Vec::new(),
        _ => return None,
    };
    Some(val)
}
/// Write to a cgroup control file. Returns Some(true) if handled.
pub fn cg_write(path: &[u8], data: &[u8]) -> Option<bool> {
    if !is_cgroup_path(path) { return None; }
    let slash = path.iter().rposition(|&c| c == b'/')?;
    let dir = &path[..slash]; let name = &path[slash + 1..];
    let idx = cgroup_for(dir);
    let c = &mut cgroups()[idx];
    match name {
        b"cgroup.procs" => {
            for tok in data.split(|&c| c == b'\n' || c == b' ') {
                if tok.is_empty() { continue; }
                if let Ok(pid) = core::str::from_utf8(tok).unwrap_or("").parse::<u64>() { c.procs.push(pid); }
            }
            c.pids_current = alloc::format!("{}\n", c.procs.len().max(1)).into_bytes();
        }
        b"cgroup.subtree_control" => { c.subtree_control = data.to_vec(); }
        b"memory.max" => { c.memory_max = data.to_vec(); }
        b"cpu.max" => { c.cpu_max = data.to_vec(); }
        b"pids.max" => { c.pids_max = data.to_vec(); }
        _ => { return Some(true); } // accept other cgroup writes as no-op
    }
    Some(true)
}
/// Create a cgroup directory: /sys/fs/cgroup/<name> (mkdir hook).
pub fn cgroup_mkdir(path: &[u8]) -> bool {
    if !is_cgroup_path(path) { return false; }
    let v = vfs();
    if v.lstat(path).is_ok() { return false; }
    v.create_upper(path, KIND_DIR, Vec::new(), 0o040755);
    for f in [b"cgroup.controllers".as_slice(), b"cgroup.subtree_control", b"cgroup.procs", b"cgroup.type", b"cgroup.events",
              b"memory.max", b"memory.current", b"memory.stat", b"cpu.max", b"cpu.stat",
              b"pids.max", b"pids.current", b"cgroup.kill"] {
        let mut p = path.to_vec(); p.push(b'/'); p.extend_from_slice(f);
        v.create_upper(&p, KIND_FILE, Vec::new(), 0o100644);
    }
    let _ = cgroup_for(path);
    true
}
/// Remove a cgroup directory (rmdir hook): removes the subtree + object.
pub fn cgroup_rmdir(path: &[u8]) -> bool {
    if !is_cgroup_path(path) { return false; }
    cgroups().retain(|c| !(c.path == path || c.path.starts_with(path)));
    vfs().remove_tree(path);
    true
}

/// Synthesise the minimal sysfs tree Xorg's fbdev driver probes for a
/// framebuffer device: a single PCI function 0000:00:02.0 owning fb0.
/// Pure VFS upper-layer entries (no kernel changes).
pub fn vfs_sysfs_init(w: u32, h: u32) {
    let v = vfs();
    let mkdir = |v: &mut Vfs, p: &[u8]| { v.create_upper(p, KIND_DIR, Vec::new(), 0o040755); };
    let mkfile = |v: &mut Vfs, p: &[u8], d: &[u8]| { v.create_upper(p, KIND_FILE, d.to_vec(), 0o100444); };
    let mklink = |v: &mut Vfs, p: &[u8], t: &[u8]| { v.create_upper(p, KIND_SYMLINK, t.to_vec(), 0o120777); };
    for d in [b"/sys".as_slice(), b"/sys/bus", b"/sys/bus/pci", b"/sys/bus/pci/devices",
              b"/sys/bus/pci/devices/0000:00:02.0", b"/sys/bus/pci/devices/0000:00:02.0/graphics",
              b"/sys/class", b"/sys/class/graphics", b"/sys/class/graphics/fb0"] {
        mkdir(v, d);
    }
    let dev = b"/sys/bus/pci/devices/0000:00:02.0";
    let devfile = |v: &mut Vfs, name: &[u8], val: &[u8]| {
        let mut p = dev.to_vec(); p.push(b'/'); p.extend_from_slice(name); mkfile(v, &p, val);
    };
    devfile(v, b"vendor", b"0x1a03\n");
    devfile(v, b"device", b"0x2000\n");
    devfile(v, b"class", b"0x030000\n");
    devfile(v, b"revision", b"0x00\n");
    devfile(v, b"subsystem_vendor", b"0x1a03\n");
    devfile(v, b"subsystem_device", b"0x2000\n");
    mklink(v, b"/sys/bus/pci/devices/0000:00:02.0/subsystem", b"../../../../bus/pci");
    mkfile(v, b"/sys/bus/pci/devices/0000:00:02.0/graphics/fb0", b"");
    let fb = b"/sys/class/graphics/fb0";
    let fbnum = |v: &mut Vfs, name: &[u8], val: &[u8]| {
        let mut p = fb.to_vec(); p.push(b'/'); p.extend_from_slice(name); mkfile(v, &p, val);
    };
    let num = |x: u32, out: &mut Vec<u8>| { let mut b = [0u8; 12]; let mut n = 0; let mut x = x; if x == 0 { b[0] = b'0'; n = 1; } while x > 0 { b[n] = b'0' + (x % 10) as u8; n += 1; x /= 10; } for i in (0..n).rev() { out.push(b[i]); } };
    let mut vs = Vec::new(); num(w, &mut vs); vs.push(b','); num(h, &mut vs); vs.push(b'\n');
    let mut st = Vec::new(); num(w * 4, &mut st); st.push(b'\n');
    let mut md = b"U:".to_vec(); num(w, &mut md); md.push(b'x'); num(h, &mut md); md.extend_from_slice(b"p-0\n");
    fbnum(v, b"name", b"easyos-fb0\n");
    fbnum(v, b"bits_per_pixel", b"32\n");
    fbnum(v, b"virtual_size", &vs);
    fbnum(v, b"stride", &st);
    fbnum(v, b"dev", b"0:0\n");
    fbnum(v, b"modes", &md);
    fbnum(v, b"mode", &md);
    fbnum(v, b"blank", b"0\n");
    fbnum(v, b"console", b"0\n");
    fbnum(v, b"cursor", b"0\n");
    fbnum(v, b"pan", b"0\n");
    fbnum(v, b"rotate", b"0\n");
    fbnum(v, b"uevent", b"");
    mklink(v, b"/sys/class/graphics/fb0/device", b"../../../bus/pci/devices/0000:00:02.0");
    // Virtual DRM/KMS device tree for Wayland compositors that require a DRM
    // fd (Hyprland/Aquamarine, mangowm/scenefx). libudev enumerates
    // /sys/class/drm + /sys/bus/pci/devices/*/drm; libdrm resolves
    // /sys/dev/char/226:* and reads PCI attrs from /sys/devices/.../drm.
    for d in [b"/sys/dev".as_slice(), b"/sys/dev/char", b"/sys/class/drm",
              b"/sys/devices", b"/sys/devices/pci0000:00",
              b"/sys/devices/pci0000:00/0000:00:02.0",
              b"/sys/devices/pci0000:00/0000:00:02.0/drm",
              b"/sys/devices/pci0000:00/0000:00:02.0/drm/card0",
              b"/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128"] {
        v.create_upper(d, KIND_DIR, Vec::new(), 0o040755);
    }
    let drm_dev = b"/sys/devices/pci0000:00/0000:00:02.0";
    let dfile = |v: &mut Vfs, p: &[u8], d: &[u8]| { v.create_upper(p, KIND_FILE, d.to_vec(), 0o100444); };
    v.create_upper(b"/sys/devices/pci0000:00/0000:00:02.0/subsystem", KIND_SYMLINK, b"../../../bus/pci".to_vec(), 0o120777);
    let mut p;
    // PCI attributes (Mesa loader + libdrm bus info + udev boot_vga)
    for (name, val) in [
        (b"vendor".as_slice(), b"0x1a03\n".as_slice()),
        (b"device".as_slice(), b"0x2000\n".as_slice()),
        (b"class".as_slice(), b"0x030000\n".as_slice()),
        (b"revision".as_slice(), b"0x00\n".as_slice()),
        (b"subsystem_vendor".as_slice(), b"0x1a03\n".as_slice()),
        (b"subsystem_device".as_slice(), b"0x2000\n".as_slice()),
        (b"boot_vga".as_slice(), b"1\n".as_slice()),
        (b"uevent".as_slice(), b"DRIVER=virtio-pci\nPCI_CLASS=30000\nPCI_ID=1A03:2000\nPCI_SLOT_NAME=0000:00:02.0\n".as_slice()),
    ] {
        p = drm_dev.to_vec(); p.push(b'/'); p.extend_from_slice(name); dfile(v, &p, val);
    }
    // DRM card0 + renderD128 dirs: uevent, dev, subsystem link
    for (node, minor, uname) in [
        (b"/sys/devices/pci0000:00/0000:00:02.0/drm/card0".as_slice(), 0u32, b"card0".as_slice()),
        (b"/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128".as_slice(), 128u32, b"renderD128".as_slice()),
    ] {
        p = node.to_vec(); p.extend_from_slice(b"/uevent");
        dfile(v, &p, &crate::drm_virt::node_uevent(core::str::from_utf8(uname).unwrap_or("card0"), minor));
        p = node.to_vec(); p.extend_from_slice(b"/dev");
        let mut db = Vec::new(); let mm = if minor == 0 { b"226:0\n".as_slice() } else { b"226:128\n".as_slice() };
        db.extend_from_slice(mm); dfile(v, &p, &db);
        p = node.to_vec(); p.extend_from_slice(b"/subsystem");
        v.create_upper(&p, KIND_SYMLINK, b"../../../../../class/drm".to_vec(), 0o120777);
        p = node.to_vec(); p.extend_from_slice(b"/device");
        v.create_upper(&p, KIND_SYMLINK, b"../../".to_vec(), 0o120777);
    }
    // /sys/class/drm/card0 and renderD128 + /sys/bus/pci/devices/*/drm
    // as symlinks to the canonical device paths (libudev chases them).
    for (lnk, tgt) in [
        (b"/sys/class/drm/card0".as_slice(), b"../../devices/pci0000:00/0000:00:02.0/drm/card0".as_slice()),
        (b"/sys/class/drm/renderD128".as_slice(), b"../../devices/pci0000:00/0000:00:02.0/drm/renderD128".as_slice()),
        (b"/sys/dev/char/226:0".as_slice(), b"../../devices/pci0000:00/0000:00:02.0/drm/card0".as_slice()),
        (b"/sys/dev/char/226:128".as_slice(), b"../../devices/pci0000:00/0000:00:02.0/drm/renderD128".as_slice()),
    ] {
        v.create_upper(lnk, KIND_SYMLINK, tgt.to_vec(), 0o120777);
    }
    // /sys/bus/pci/devices/drm
    dfile(v, b"/sys/bus/pci/devices/0000:00:02.0/uevent", b"DRIVER=virtio-pci\nPCI_CLASS=30000\nPCI_ID=1A03:2000\nPCI_SLOT_NAME=0000:00:02.0\n");
    for d in [b"/sys/bus/pci/devices/0000:00:02.0/drm".as_slice(),
              b"/sys/bus/pci/devices/0000:00:02.0/drm/card0".as_slice(),
              b"/sys/bus/pci/devices/0000:00:02.0/drm/renderD128".as_slice()] {
        v.create_upper(d, KIND_DIR, Vec::new(), 0o040755);
    }
    // udev database entries marking the DRM nodes as initialized (sd-device
    // MATCH_INITIALIZED_COMPAT rejects char devices without a db entry).
    for d in [b"/run".as_slice(), b"/run/udev", b"/run/udev/data"] { mkdir(v, d); }
    // Tags/properties needed by GUdevEnumerator (muffin's native backend
    // matches name=card*, subsystem=drm, tag=seat, then reads DEVTYPE=drm_minor
    // and ID_SEAT from the udev db).
    dfile(v, b"/run/udev/data/c226:0",
          b"I:1\nE:ID_PATH=platform-vdrm\nE:ID_SEAT=seat0\nE:DEVTYPE=drm_minor\nG:seat\nQ:seat\n");
    dfile(v, b"/run/udev/data/c226:128",
          b"I:1\nE:ID_PATH=platform-vdrm\nE:ID_SEAT=seat0\nE:DEVTYPE=drm_minor\nG:seat\nQ:seat\n");
    // libudev enumeration with a tag filter scans /run/udev/tags/<tag>/ for
    // device IDs (muffin's GUdevEnumerator matches tag "seat").
    for d in [b"/run/udev/tags".as_slice(), b"/run/udev/tags/seat"] { mkdir(v, d); }
    dfile(v, b"/run/udev/tags/seat/c226:0", b"");
    dfile(v, b"/run/udev/tags/seat/c226:128", b"");
    // /dev/dri nodes + the standard virtual devices (fs_open synthesises them
    // by path; the nodes must exist for stat/open/ls: musl's sh redirects
    // 2>/dev/null on background jobs and Xorg/i3 probe /dev/null).
    for d in [b"/dev".as_slice(), b"/dev/dri", b"/dev/shm", b"/dev/pts", b"/dev/input"] { mkdir(v, d); }
    for f in [b"/dev/null".as_slice(), b"/dev/zero", b"/dev/urandom", b"/dev/fb0", b"/dev/kmsg"] {
        v.create_upper(f, KIND_FILE, Vec::new(), 0o100666);
    }
    mkfile(v, b"/dev/dri/card0", b"");
    mkfile(v, b"/dev/dri/renderD128", b"");
    // Virtual evdev input devices consumed by the guest's Xorg evdev driver.
    for d in [b"/dev".as_slice(), b"/dev/input"] { mkdir(v, d); }
    mkfile(v, b"/dev/input/event0", b"");
    mkfile(v, b"/dev/input/event1", b"");
}

pub fn fs_is_dir(path: &[u8]) -> bool {
    let v = vfs();
    matches!(v.resolve(path, true), Ok((_, KIND_DIR, _, _)))
}

pub fn fill_stat_from(out: &mut [u8; 144], kind: u8, size: u64, ino: u64, mode_override: Option<u32>) {
    for b in out.iter_mut() { *b = 0; }
    let mode = mode_override.unwrap_or(match kind {
        KIND_DIR => 0o040755,
        KIND_SYMLINK => 0o120777,
        _ => 0o100755,
    });
    out[0..8].copy_from_slice(&1u64.to_le_bytes());
    out[8..16].copy_from_slice(&ino.to_le_bytes());
    out[16..24].copy_from_slice(&1u64.to_le_bytes());
    out[24..28].copy_from_slice(&mode.to_le_bytes());
    out[48..56].copy_from_slice(&size.to_le_bytes());
    out[56..64].copy_from_slice(&4096u64.to_le_bytes());
    let t = 1704067200u64;
    out[72..80].copy_from_slice(&t.to_le_bytes());
    out[88..96].copy_from_slice(&t.to_le_bytes());
    out[104..112].copy_from_slice(&t.to_le_bytes());
    out[32..40].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
}

pub fn fs_stat(path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
    fs_stat_mode(path, out, true)
}
pub fn fs_lstat(path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
    fs_stat_mode(path, out, false)
}
/// Stable per-path inode number (FNV-1a 32-bit). Distinct paths get distinct
/// inodes even for lower-layer files that are not materialised in `nodes`
/// (Xorg's mkdir sanity check compares the inodes of a directory and its
/// freshly created child).
pub fn path_ino(path: &[u8]) -> u64 {
    let mut h: u64 = 0x811c9dc5;
    for &c in path { h = ((h ^ c as u64) & 0xffff_ffff).wrapping_mul(0x01000193) & 0xffff_ffff; }
    if h == 0 { 1 } else { h }
}
pub fn fs_stat_mode(path: &[u8], out: &mut [u8; 144], follow: bool) -> Result<(), i64> {
    // Synthetic procfs dirs/files that are not materialised in the VFS until
    // opened (e.g. /proc/self/task, /proc/self/task/<tid>, /proc/thread-self).
    if path.starts_with(b"/proc/") {
        if let Some((k, sz, mode, nlink)) = proc_stat(&norm_path(b"/", path)) {
            fill_stat_from(out, k, sz, path_ino(path), Some(mode));
            // x86_64 struct stat: st_nlink is at offset 16 (8 bytes).
            out[16..24].copy_from_slice(&nlink.to_le_bytes());
            return Ok(());
        }
        // /proc/self/exe, /proc/self/cwd, /proc/self/root: symlinks
        let rest = &path[6..];
        if rest.ends_with(b"/exe") || rest.ends_with(b"/cwd") || rest.ends_with(b"/root") {
            fill_stat_from(out, KIND_SYMLINK, 0, path_ino(path), Some(0o120777));
            return Ok(());
        }
    }
    let v = vfs();
    let (rp, kind, sz, mut mode) = v.resolve(path, follow)?;
    // Virtual DRM char devices: S_IFCHR + st_rdev so libdrm finds them.
    if rp == b"/dev/dri/card0" || rp == b"/dev/dri/renderD128" {
        fill_stat_from(out, KIND_FILE, 0, path_ino(&rp), Some(0o020666));
        let rdev: u64 = if rp == b"/dev/dri/card0" { 226u64 << 8 } else { (226u64 << 8) | 128 };
        out[40..48].copy_from_slice(&rdev.to_le_bytes());
        return Ok(());
    }
    // Preserve the file-type bits (an upper node created by mkdir stores the
    // caller's permission bits with S_IFDIR already set; normalise if not).
    // A pathname socket created by bind()/listen() carries S_IFSOCK
    // (0o140000) in its mode; glibc/ecore_con checks S_ISSOCK(st_mode) before
    // connecting to a local IPC server (efreetd), so keep the socket type.
    let mut ifmt = match kind { KIND_DIR => 0o040000, KIND_SYMLINK => 0o120000, _ => 0o100000 };
    // Preserve special file types stored in the upper node's mode: socket
    // (bind), fifo, and char/block device (mknod).
    let stored = mode & 0o170000;
    if stored == 0o140000 || stored == 0o010000 || stored == 0o020000 || stored == 0o060000 { ifmt = stored; }
    mode = ifmt | (mode & 0o7777);
    let ino = path_ino(&rp);
    fill_stat_from(out, kind, sz, ino, Some(mode));
    Ok(())
}
pub fn fs_fstat(idx: usize, out: &mut [u8; 144]) -> Result<(), i64> {
    let v = vfs();
    if idx >= v.nodes.len() { return Err(-9); }
    let n = &v.nodes[idx];
    let ino = path_ino(&n.path);
    let sz = if n.kind == KIND_FILE { if n.lazy_size != 0 { n.lazy_size } else { n.data.len() as u64 } } else { n.data.len() as u64 };
    let mut mode = n.mode;
    let stored = mode & 0o170000;
    if n.kind == KIND_FILE && (stored == 0o140000 || stored == 0o010000 || stored == 0o020000 || stored == 0o060000) { /* keep */ }
    else if n.kind == KIND_FILE { mode = 0o100000 | (mode & 0o7777); }
    fill_stat_from(out, n.kind, sz, ino, Some(mode));
    Ok(())
}
