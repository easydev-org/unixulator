// vfs.rs — pluggable VFS for linuxserver: read-only lower (imagefs FsSession or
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

use alloc::collections::BTreeSet;

const KIND_FILE: u8 = 0;
const KIND_DIR: u8 = 1;
const KIND_SYMLINK: u8 = 2;

const OP_READDIR: u32 = 0x59;
const OP_READLINK: u32 = 0x5A;

fn vfs_err(word: u64) -> Result<u64, i64> {
    if word & (1u64 << 63) != 0 { Err(-((word & 0xffff_ffff) as i64)) } else { Ok(word) }
}

const OP_READ_AT: u32 = 0x5B;
const FS_CHUNK: usize = 256 * 1024;

/// One reusable shared buffer for all fs-server RPCs. Creating a fresh
/// SharedRegion per call costs a region object + one page-table entry per
/// page (a 31 MB library = 7500 pages allocated, mapped and freed for every
/// first open); reusing a fixed 256 KiB buffer makes reads/stat/readdir
/// essentially free of setup cost.
static mut FS_BUF: Option<e::SharedBuffer> = None;

fn fs_buf(min_bytes: usize) -> Option<&'static mut e::SharedBuffer> {
    unsafe {
        let need = if min_bytes > FS_CHUNK { min_bytes } else { FS_CHUNK };
        let ok = match FS_BUF.as_ref() { Some(b) => b.len() >= need, None => false };
        if !ok {
            FS_BUF = Some(e::SharedBuffer::create(need)?);
        }
        FS_BUF.as_mut()
    }
}

struct FsClient { sess: e::ClientSession }

impl FsClient {
    fn open(open_ep: u64, root: &[u8]) -> Option<FsClient> {
        let rep_slot = e::create_endpoint(e::CAP_RECV | e::CAP_SEND | e::CAP_GRANT)?;
        let rep_ep = e::cap_objid(rep_slot)?;
        let sess = e::ClientSession::open(open_ep, rep_ep)?;
        let c = FsClient { sess };
        if !root.is_empty() {
            let q = fs_buf(e::fs::SESS_HDR)?;
            e::wr_cstr(q.as_mut_slice(), 0, root);
            let w = c.sess.call_buffer(e::fs::SOP_SET_ROOT, &[], q);
            if vfs_err(w).is_err() { return None; }
        }
        Some(c)
    }
    fn stat_raw(&self, path: &[u8]) -> Result<(u8, u64), i64> {
        if path.len() + 1 > e::fs::SESS_HDR { return Err(-22); }
        let q = fs_buf(e::fs::SESS_HDR).ok_or(-28i64)?;
        e::wr_cstr(q.as_mut_slice(), 0, path);
        let w = vfs_err(self.sess.call_buffer(e::fs::SOP_STAT, &[], q))?;
        let kind = ((w >> 60) & 3) as u8;
        let isdir = (w >> 62) & 1 != 0;
        let k = if isdir && kind == 0 { KIND_DIR } else { kind };
        Ok((k, w & 0x00ff_ffff_ffff_ffff))
    }
    fn stat(&self, path: &[u8]) -> Result<(u8, u64), i64> { self.stat_raw(path) }
    fn read(&self, path: &[u8], size: u64) -> Result<Vec<u8>, i64> {
        self.read_at(path, 0, size as usize)
    }
    fn read_at(&self, path: &[u8], off: u64, len: usize) -> Result<Vec<u8>, i64> {
        let buf = fs_buf(e::fs::SESS_HDR + FS_CHUNK).ok_or(-28i64)?;
        let chunk = FS_CHUNK;
        let mut out = alloc::vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            let want = core::cmp::min(chunk, len - done);
            e::wr_cstr(buf.as_mut_slice(), 0, path);
            // The session transport delivers inw[2..n-1] as Request::words, so
            // the leading 0 shifts the byte offset into words[0] where imagefs
            // OP_READ_AT expects it.
            let r = vfs_err(self.sess.call_buffer(OP_READ_AT, &[0, off + done as u64], buf));
            let n = r? as usize;
            if n == 0 { break; }
            let n = core::cmp::min(n, want);
            out[done..done + n].copy_from_slice(&buf.as_slice()[e::fs::SESS_HDR..e::fs::SESS_HDR + n]);
            done += n;
        }
        out.truncate(done);
        Ok(out)
    }
    fn readdir(&self, path: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, i64> {
        let buf = fs_buf(e::fs::SESS_HDR + 8192).ok_or(-28i64)?;
        e::wr_cstr(buf.as_mut_slice(), 0, path);
        let n = vfs_err(self.sess.call_buffer(OP_READDIR, &[8192], buf))? as usize;
        let n = core::cmp::min(n, 8192);
        let b = &buf.as_slice()[e::fs::SESS_HDR..e::fs::SESS_HDR + n];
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
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i64> {
        let buf = fs_buf(e::fs::SESS_HDR + 1024).ok_or(-28i64)?;
        e::wr_cstr(buf.as_mut_slice(), 0, path);
        let n = vfs_err(self.sess.call_buffer(OP_READLINK, &[1024], buf))? as usize;
        let n = core::cmp::min(n, 1024);
        Ok(buf.as_slice()[e::fs::SESS_HDR..e::fs::SESS_HDR + n].to_vec())
    }
}

struct NodeEnt {
    path: Vec<u8>,
    kind: u8,
    mode: u32,
    data: Vec<u8>,
    upper: bool,
    /// Lower-layer file not yet loaded into `data` (static Linux binaries and
    /// shared libraries are 1-50 MB each; loading them into the 64 MB heap on
    /// first open exhausts it). `lazy_size` is the lower file size; reads go
    /// straight to the fs server session, and the first write materialises.
    lazy_size: u64,
}

enum Lower {
    None,
    Embedded(BTreeMap<Vec<u8>, (u8, Vec<u8>)>), // path -> (kind, data)
    Session(FsClient),
}

struct Vfs {
    lower: Lower,
    nodes: Vec<NodeEnt>,
    idx: BTreeMap<Vec<u8>, usize>,
    whiteout: BTreeSet<Vec<u8>>,
}

static mut VFS: Option<Vfs> = None;

fn vfs() -> &'static mut Vfs {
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
struct CachedStat { k: u8, sz: u64, err: i64 }
static mut LOWER_STAT: Option<BTreeMap<Vec<u8>, CachedStat>> = None;
static mut LOWER_READDIR: Option<BTreeMap<Vec<u8>, (i64, Vec<(u8, Vec<u8>)>)>> = None;
static mut LOWER_READLINK: Option<BTreeMap<Vec<u8>, (i64, Vec<u8>)>> = None;

fn lower_stat_cache() -> &'static mut BTreeMap<Vec<u8>, CachedStat> {
    unsafe { if LOWER_STAT.is_none() { LOWER_STAT = Some(BTreeMap::new()); } LOWER_STAT.as_mut().unwrap() }
}
fn lower_readdir_cache() -> &'static mut BTreeMap<Vec<u8>, (i64, Vec<(u8, Vec<u8>)>)> {
    unsafe { if LOWER_READDIR.is_none() { LOWER_READDIR = Some(BTreeMap::new()); } LOWER_READDIR.as_mut().unwrap() }
}
fn lower_readlink_cache() -> &'static mut BTreeMap<Vec<u8>, (i64, Vec<u8>)> {
    unsafe { if LOWER_READLINK.is_none() { LOWER_READLINK = Some(BTreeMap::new()); } LOWER_READLINK.as_mut().unwrap() }
}

/// Small read cache for lazy lower files: dynamic libraries and ELF segments
/// are loaded page by page through `read_at`; caching 64 KiB-aligned chunks
/// turns 16 fs-session round-trips into one. FIFO eviction bounds it to
/// 96 chunks (6 MiB).
const READ_CACHE_CHUNK: usize = 64 * 1024;
const READ_CACHE_MAX: usize = 96;
struct ReadChunk { path: Vec<u8>, chunk: u64, data: Vec<u8> }
static mut READ_CACHE: Option<Vec<ReadChunk>> = None;
static mut READ_CACHE_HEAD: usize = 0;
fn read_cache() -> &'static mut Vec<ReadChunk> {
    unsafe { if READ_CACHE.is_none() { READ_CACHE = Some(Vec::new()); } READ_CACHE.as_mut().unwrap() }
}
/// Index of a cached chunk (None on miss). Avoids cloning the 64 KiB chunk
/// just to test for presence (the caller copies the wanted slice directly).
fn read_cache_find(path: &[u8], chunk: u64) -> Option<usize> {
    let c = read_cache();
    for (i, e) in c.iter().enumerate() {
        if e.chunk == chunk && e.path.as_slice() == path { return Some(i); }
    }
    None
}
fn read_cache_put(path: &[u8], chunk: u64, data: Vec<u8>) {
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

fn path_parent(path: &[u8]) -> Vec<u8> {
    if path.len() <= 1 { return b"/".to_vec(); }
    match path.iter().rposition(|&c| c == b'/') {
        Some(0) | None => b"/".to_vec(),
        Some(i) => path[..i].to_vec(),
    }
}

fn path_join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(dir.len() + 1 + name.len());
    if dir == b"/" {
        v.push(b'/');
    } else {
        v.extend_from_slice(dir);
        v.push(b'/');
    }
    v.extend_from_slice(name);
    v
}

/// Normalize an absolute path (no symlink resolution): collapse `//`, `.`, `..`.
fn norm_path(cwd: &[u8], p: &[u8]) -> Vec<u8> {
    let mut comps: Vec<&[u8]> = Vec::new();
    let start: &[u8] = if !p.is_empty() && p[0] == b'/' { p } else {
        // join cwd + p in a temp buffer is avoided by iterating twice
        p
    };
    if p.is_empty() || p[0] != b'/' {
        for c in cwd.split(|&c| c == b'/') {
            if !c.is_empty() && c != b"." { comps.push(c); }
        }
    }
    for c in start.split(|&c| c == b'/') {
        if c.is_empty() || c == b"." { continue; }
        if c == b".." { comps.pop(); continue; }
        comps.push(c);
    }
    let mut out = Vec::new();
    if comps.is_empty() { out.push(b'/'); return out; }
    for c in comps { out.push(b'/'); out.extend_from_slice(c); }
    out
}

impl Vfs {
    fn new(lower: Lower, embedded_files: &[(&[u8], &[u8])], embedded_dirs: &[&[u8]]) -> Vfs {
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
    fn lower_stat(&self, path: &[u8]) -> Result<(u8, u64), i64> {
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
                let r = c.stat(path);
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
    fn lower_read(&self, path: &[u8], size: u64) -> Result<Vec<u8>, i64> {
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
    fn lower_readdir(&self, path: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, i64> {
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
    fn lower_readlink(&self, path: &[u8]) -> Result<Vec<u8>, i64> {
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
    fn lstat(&self, path: &[u8]) -> Result<(u8, u64, u32), i64> {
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
    fn readlink_raw(&mut self, path: &[u8]) -> Result<Vec<u8>, i64> {
        if let Some(&i) = self.idx.get(path) {
            let n = &self.nodes[i];
            if n.kind != KIND_SYMLINK { return Err(-22); }
            return Ok(n.data.clone());
        }
        self.lower_readlink(path)
    }

    /// Follow symlinks including the final component. Returns the resolved path
    /// and its lstat info.
    fn resolve(&mut self, path: &[u8], follow_final: bool) -> Result<(Vec<u8>, u8, u64, u32), i64> {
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

    fn node_for_lower(&mut self, path: &[u8], kind: u8, size: u64) -> Result<usize, i64> {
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
        self.nodes.push(NodeEnt { path: path.to_vec(), kind, mode, data, upper: false, lazy_size });
        self.idx.insert(path.to_vec(), i);
        Ok(i)
    }
    fn lower_is_session(&self) -> bool { matches!(self.lower, Lower::Session(_)) }
    /// Read up to `len` bytes at `off` from node `i` (upper data or lazy lower).
    fn read_at(&self, i: usize, off: usize, len: usize) -> Result<Vec<u8>, i64> {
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
    fn materialise(&mut self, i: usize) -> Result<(), i64> {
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
    fn release_lower(&mut self) {
        self.lower = Lower::None;
    }
    fn ensure_upper(&mut self, i: usize) -> usize {
        if !self.nodes[i].upper {
            self.nodes[i].upper = true;
        }
        i
    }
    /// Promote a node to the upper layer AND materialise its lower content so
    /// callers can modify `nodes[i].data` in place.
    fn upper_materialised(&mut self, i: usize) -> Result<usize, i64> {
        self.ensure_upper(i);
        if self.nodes[i].lazy_size != 0 { self.materialise(i)?; }
        Ok(i)
    }
    /// Replace the node's content with `data` (promoting to upper).
    fn set_upper_data(&mut self, i: usize, data: Vec<u8>) {
        self.nodes[i].upper = true;
        self.nodes[i].lazy_size = 0;
        self.nodes[i].data = data;
    }
    fn create_upper(&mut self, path: &[u8], kind: u8, data: Vec<u8>, mode: u32) -> usize {
        self.whiteout.remove(path);
        if let Some(&i) = self.idx.get(path) {
            self.nodes[i].kind = kind; self.nodes[i].data = data; self.nodes[i].mode = mode; self.nodes[i].upper = true;
            return i;
        }
        let i = self.nodes.len();
        self.nodes.push(NodeEnt { path: path.to_vec(), kind, mode, data, upper: true, lazy_size: 0 });
        self.idx.insert(path.to_vec(), i);
        i
    }
    fn remove_tree(&mut self, path: &[u8]) {
        let pfx = if path == b"/" { b"/".to_vec() } else { let mut p = path.to_vec(); p.push(b'/'); p };
        let victims: Vec<Vec<u8>> = self.idx.keys().filter(|k| k.as_slice() == path || (k.len() > pfx.len() - 1 && k.starts_with(&pfx))).cloned().collect();
        for v in victims { self.idx.remove(&v); }
        self.whiteout.insert(path.to_vec());
        // whiteout descendants encountered in lower listing
        // (readdir filtering checks ancestors, so inserting path is enough)
    }
    fn is_whiteouted(&self, path: &[u8]) -> bool {
        if self.whiteout.contains(path) { return true; }
        let mut cur = path.to_vec();
        loop {
            let p = path_parent(&cur);
            if p == cur { return false; }
            if self.whiteout.contains(&p) { return true; }
            cur = p;
        }
    }
    fn is_lower_dir(&self, path: &[u8]) -> bool {
        if self.is_whiteouted(path) { return false; }
        matches!(self.lower_stat(path), Ok((KIND_DIR, _)))
    }
    fn readdir(&mut self, path: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, i64> {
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
    fn dump_upper(&self, out: &mut [u8]) -> usize {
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
    fn data_of(&self, idx: usize) -> &[u8] { &self.nodes[idx].data }
    fn size_of(&self, idx: usize) -> u64 {
        let n = &self.nodes[idx];
        if n.lazy_size != 0 { n.lazy_size } else { n.data.len() as u64 }
    }
    fn path_of(&self, idx: usize) -> &[u8] { &self.nodes[idx].path }
    fn kind_of(&self, idx: usize) -> u8 { self.nodes[idx].kind }
    fn is_lazy(&self, idx: usize) -> bool { self.nodes[idx].lazy_size != 0 }
}

fn node_data(idx: usize) -> &'static [u8] {
    let v = vfs();
    let d: &[u8] = v.data_of(idx);
    unsafe { core::slice::from_raw_parts(d.as_ptr(), d.len()) }
}

/// Resolve the cwd-relative guest path.
fn guest_abs(p: &Proc, path: &[u8]) -> Vec<u8> {
    norm_path(&p.cwd, path)
}

/// VFS open: returns inode id.
fn fs_open(path: &[u8], flags: i32) -> Result<usize, i64> {
    let creat = flags & 0x40 != 0;
    let trunc = flags & 0x200 != 0;
    let excl = flags & 0x80 != 0;
    let v = vfs();
    if path == b"/dev/null" || path == b"/dev/zero" || path == b"/dev/urandom" || path == b"/dev/fb0"
        || path == b"/dev/input/event0" || path == b"/dev/input/event1" || path == b"/dev/binder"
        || path == b"/dev/kmsg" || path == b"/dev/ashmem" {
        // Virtual device nodes: synthesize a node entry.
        return Ok(v.create_upper(path, KIND_FILE, Vec::new(), 0o100666));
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
        // /proc/<x>/fd, /proc/<x>/task etc. are directories; files are synthesized.
        if let Some(i) = procfs_open(path) { return Ok(i); }
        // attr/current and friends are read by libselinux through these paths.
        if path.ends_with(b"/attr/current") || path.ends_with(b"/attr/exec") || path.ends_with(b"/attr/prev") {
            return Ok(v.create_upper(path, KIND_FILE, b"u:object_r:init:s0\0".to_vec(), 0o100444));
        }
        return Ok(v.create_upper(path, KIND_DIR, Vec::new(), 0o040555));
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
static mut PROC_PID: u64 = 1;
static mut PROC_PPID: u64 = 0;
static mut PROC_TID: u64 = 1;
static mut PROC_CWD: Option<Vec<u8>> = None;
static mut PROC_ARGV0: Option<Vec<u8>> = None;
static mut PROC_CMDLINE: Option<Vec<u8>> = None;
pub fn set_proc_ctx(pid: u64, ppid: u64, tid: u64, cwd: &[u8], argv0: &[u8]) {
    unsafe {
        PROC_PID = pid; PROC_PPID = ppid; PROC_TID = tid;
        PROC_CWD = Some(cwd.to_vec()); PROC_ARGV0 = Some(argv0.to_vec());
        PROC_CMDLINE = None;
    }
}
/// Full /proc/self/cmdline contents (argv[0] NUL argv[1] NUL ...). ART reads
/// it to find runtime options such as -Xgc:CMC on the command line.
pub fn set_proc_cmdline(argv: &[Vec<u8>]) {
    let mut out: Vec<u8> = Vec::new();
    for a in argv { out.extend_from_slice(a); out.push(0); }
    // The prebuilt x86_64 boot image in the Android 15 system image was
    // generated with the userfaultfd mark-compact GC (boot.oat
    // concurrent-copying=false).  easyos has no userfaultfd, so ART would
    // otherwise pick the CC read-barrier GC, reject the boot image
    // ("ValidateOatFile found read barrier state mismatch") and fall back to
    // imageless running.  mark_compact.cc::FetchCmdlineGcType() scans
    // /proc/self/cmdline for -Xgc:CMC, so append it here (adding it to the
    // real argv would be eaten by Android's linker64 option parser).
    let is_art = argv.iter().any(|a| a.windows(14).any(|w| w == b"app_process64") || a == b"--zygote");
    if is_art && !out.windows(8).any(|w| w == b"-Xgc:CMC") {
        out.extend_from_slice(b"-Xgc:CMC\0");
    }
    unsafe { PROC_CMDLINE = Some(out); }
}
fn num_bytes(mut v: u64, out: &mut Vec<u8>) {
    let mut b = [0u8; 20]; let mut n = 0usize;
    if v == 0 { b[0] = b'0'; n = 1; }
    while v > 0 { b[n] = b'0' + (v % 10) as u8; n += 1; v /= 10; }
    for i in (0..n).rev() { out.push(b[i]); }
}

// ---- /proc synthesis (Phase 4) ----
// Minimal procfs: /proc/self/{status,stat,cmdline,cwd,exe}, /proc/{pid}/... and
// /proc/self/maps, /proc/self/fd, /proc/mounts, /proc/cpuinfo, /proc/meminfo.
// Content is generated on open (static snapshot in the upper layer).
fn proc_read_file(path: &[u8]) -> Option<Vec<u8>> {
    let (pid, ppid, tid, cwd, argv0) = unsafe {
        (PROC_PID, PROC_PPID, PROC_TID,
         PROC_CWD.clone().unwrap_or_else(|| b"/".to_vec()),
         PROC_ARGV0.clone().unwrap_or_else(|| b"proc".to_vec()))
    };
    let rest = path.strip_prefix(b"/proc/")?;
    let (who, tail) = match rest.iter().position(|&c| c == b'/') {
        Some(i) => (&rest[..i], &rest[i+1..]),
        None => (rest, b"".as_slice()),
    };
    let is_self = who == b"self";
    let is_pid = is_self || (who.iter().all(|c| c.is_ascii_digit()) && who.len() > 0);
    if !is_pid {
        return match rest {
            b"mounts" => Some(b"proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\nselinuxfs /sys/fs/selinux selinuxfs rw,relatime 0 0\n".to_vec()),
            b"filesystems" => Some(b"nodev\tselinuxfs\nnodev\tproc\nnodev\tsysfs\nnodev\ttmpfs\n".to_vec()),
            b"cpuinfo" => Some(b"processor\t: 0\nmodel name\t: easyos virtual cpu\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss syscall nx lm\n\n".to_vec()),
            b"meminfo" => Some(b"MemTotal:        524288 kB\nMemFree:         262144 kB\nMemAvailable:    262144 kB\n".to_vec()),
            b"version" => Some(b"Linux version 6.1.0 (easyos) #1 SMP\n".to_vec()),
            b"sys/kernel/random/boot_id" => Some(b"12345678-1234-1234-1234-123456789abc\n".to_vec()),
            _ => None,
        };
    }
    // Only the reading process's own pid is known in detail; other numeric pids
    // are synthesized with the current values as a placeholder.
    let mut s: Vec<u8> = Vec::new();
    match tail {
        b"attr/current" => Some(b"u:object_r:init:s0\0".to_vec()),
        b"attr/exec" => Some(b"u:object_r:init:s0\0".to_vec()),
        b"attr/fscreate" => Some(Vec::new()),
        b"attr/prev" => Some(b"u:object_r:init:s0\0".to_vec()),
        b"status" => {
            s.extend_from_slice(b"Name:\t"); s.extend_from_slice(&argv0); s.push(b'\n');
            s.extend_from_slice(b"State:\tR (running)\nPid:\t"); num_bytes(pid, &mut s);
            s.extend_from_slice(b"\nPPid:\t"); num_bytes(ppid, &mut s);
            s.extend_from_slice(b"\nTgid:\t"); num_bytes(pid, &mut s);
            s.extend_from_slice(b"\nThreads:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nVmSize:\t  4096 kB\nVmRSS:\t  1024 kB\n");
            Some(s)
        }
        b"stat" => {
            // /proc/<pid>/stat (proc(5), fields 1..52). Bionic's
            // __find_main_stack_limits sscanf()s " %*c" (state) + 5 %*d + 7 %*u
            // + 6 %*d + 2 %*u + %*d + 3 %*u, then the 28th field (startstack),
            // and requires a /proc/self/maps range containing startstack.
            s.extend_from_slice(&argv0); s.extend_from_slice(b" (proc) R ");
            num_bytes(ppid, &mut s); s.push(b' ');   // 4 ppid
            num_bytes(pid, &mut s); s.push(b' ');    // 5 pgrp
            num_bytes(pid, &mut s); s.push(b' ');    // 6 session
            // 7 tty_nr, 8 tpgid, 9 flags, 10..13 faults (4), 14..16 utime/stime/cutime
            s.extend_from_slice(b"0 0 0 0 0 0 0 0 0 0 ");
            // 17 cstime, 18 priority, 19 nice, 20 num_threads, 21 itrealvalue, 22 starttime
            s.extend_from_slice(b"0 20 0 1 0 0 ");
            // 23 vsize, 24 rss, 25 rsslim, 26 startcode, 27 endcode
            s.extend_from_slice(b"0 0 0 0 0 ");
            // 28 startstack: an address inside the stack VMA [0x80_1ffc_0000, 0x80_2000_0000)
            num_bytes(0x80_1ffc_0000u64, &mut s); s.push(b' ');
            // 29..52: kstkesp kstkeip signal blocked sigignore sigcatch wchan
            // nswap cnswap exit_signal processor rt_priority policy delayacct
            // guest_time cguest_time start_data end_data start_brk arg_start
            // arg_end env_start env_end exit_code
            s.extend_from_slice(b"0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
            Some(s)
        }
        b"cmdline" => {
            // NUL-separated argv (ART's FetchCmdlineGcType scans it for -Xgc:).
            if let Some(c) = unsafe { PROC_CMDLINE.clone() } { Some(c) }
            else { s.extend_from_slice(&argv0); s.push(0); Some(s) }
        }
        b"comm" => { s.extend_from_slice(&argv0); s.push(b'\n'); Some(s) }
        b"cwd" => { let mut v = cwd; v.push(0); Some(v) }
        b"exe" | b"root" => { let mut v = argv0; v.push(0); Some(v) }
        b"maps" => Some(Vec::new()),
        b"fd" => None,
        _ => {
            if tail == b"fd" || tail.starts_with(b"task") { None } else { None }
        }
    }
}

/// Create a transient VFS node holding a procfs file's contents.
fn procfs_open(path: &[u8]) -> Option<usize> {
    let data = proc_read_file(path)?;
    let v = vfs();
    let i = v.create_upper(path, KIND_FILE, data, 0o100444);
    Some(i)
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
    // Virtual evdev input devices consumed by the guest's Xorg evdev driver.
    for d in [b"/dev".as_slice(), b"/dev/input"] { mkdir(v, d); }
    mkfile(v, b"/dev/input/event0", b"");
    mkfile(v, b"/dev/input/event1", b"");
    mkfile(v, b"/dev/binder", b"");
    mkfile(v, b"/dev/kmsg", b"");
    mkfile(v, b"/dev/ashmem", b"");
    // kmsgd control node (liblog's KernelLogger writes here via a local socket).
    mkdir(v, b"/dev/socket");
    mkfile(v, b"/dev/socket/kmsgd", b"");
    // Permissive SELinux fs: libselinux mmaps /sys/fs/selinux/status (one page
    // of struct selinux_status_page) and reads /sys/fs/selinux/enforce.
    for d in [b"/sys/fs".as_slice(), b"/sys/fs/selinux"] { mkdir(v, d); }
    let mut st = alloc::vec![0u8; 4096];
    // struct selinux_status_page { version, seqno, enforcing, policyload, deny_unknown }
    st[0..4].copy_from_slice(&1u32.to_le_bytes());  // version
    st[4..8].copy_from_slice(&0u32.to_le_bytes());  // seqno
    st[8..12].copy_from_slice(&0u32.to_le_bytes()); // enforcing = permissive
    st[12..16].copy_from_slice(&0u32.to_le_bytes());
    st[16..20].copy_from_slice(&0u32.to_le_bytes());
    mkfile(v, b"/sys/fs/selinux/status", &st);
    mkfile(v, b"/sys/fs/selinux/enforce", b"0\n");
    mkfile(v, b"/sys/fs/selinux/policyvers", b"33\n");
    mkfile(v, b"/sys/fs/selinux/mls", b"1\n");
    mkfile(v, b"/sys/fs/selinux/checkreqprot", b"0\n");
    mkfile(v, b"/sys/fs/selinux/policy", b"");
    mkfile(v, b"/sys/fs/selinux/deny_unknown", b"0\n");
    mkdir(v, b"/sys/fs/selinux/class");
    // class/<name>/index is probed by libselinux before writing the request
    // to /sys/fs/selinux/access; any value works while permissive.
    let mut class_no: u32 = 1;
    for cls in [b"service_manager".as_slice(), b"hwservice_manager", b"process", b"fd",
                b"file", b"dir", b"binder", b"property_service", b"appops", b"activity",
                b"system_server", b"socket", b"unix_stream_socket", b"netlink_route_socket"] {
        let mut cd = b"/sys/fs/selinux/class/".to_vec(); cd.extend_from_slice(cls);
        mkdir(v, &cd);
        let mut ip = cd.clone(); ip.extend_from_slice(b"/index");
        let mut idx = Vec::new(); { let mut x = class_no; let mut b = [0u8; 12]; let mut n = 0usize; if x == 0 { b[0] = b'0'; n = 1; } while x > 0 { b[n] = b'0' + (x % 10) as u8; n += 1; x /= 10; } for i in (0..n).rev() { idx.push(b[i]); } }
        idx.push(b'\n');
        mkfile(v, &ip, &idx);
        class_no += 1;
        let mut pp = cd.clone(); pp.extend_from_slice(b"/perms");
        mkdir(v, &pp);
        let mut perm_no: u32 = 1;
        // libselinux's discover_class rejects permission indices > MAXVECTORS
        // (32 on 64-bit); keep the list within the first 30 entries.
        for perm in [b"add".as_slice(), b"list", b"find", b"get", b"set", b"watch", b"read",
                     b"write", b"open", b"ioctl", b"use", b"call", b"transfer", b"getattr",
                     b"setattr", b"create", b"unlink", b"bind", b"connect", b"accept", b"sendto",
                     b"recvfrom", b"enqueue", b"search", b"impersonate", b"receive", b"send",
                     b"name_bind", b"entrypoint", b"execute"] {
            let mut fp = pp.clone(); fp.push(b'/'); fp.extend_from_slice(perm);
            let mut val = Vec::new(); { let mut x = perm_no; let mut b = [0u8; 12]; let mut n = 0usize; if x == 0 { b[0] = b'0'; n = 1; } while x > 0 { b[n] = b'0' + (x % 10) as u8; n += 1; x /= 10; } for i in (0..n).rev() { val.push(b[i]); } }
            val.push(b'\n');
            mkfile(v, &fp, &val);
            perm_no += 1;
        }
    }
    mkfile(v, b"/sys/fs/selinux/access", b"");
}

fn fs_is_dir(path: &[u8]) -> bool {
    let v = vfs();
    matches!(v.resolve(path, true), Ok((_, KIND_DIR, _, _)))
}

fn fill_stat_from(out: &mut [u8; 144], kind: u8, size: u64, ino: u64, mode_override: Option<u32>) {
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
    // x86_64 struct stat: st_uid at 28, st_gid at 32. Bionic's property-store
    // loader (and several other security checks) require uid == 0 and gid == 0;
    // nonzero gid here made every synthesized/property file look owned by gid 1.
    out[28..32].copy_from_slice(&0u32.to_le_bytes()); // st_uid
    out[32..36].copy_from_slice(&0u32.to_le_bytes()); // st_gid
}

fn fs_stat(path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
    fs_stat_mode(path, out, true)
}
fn fs_lstat(path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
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
fn fs_stat_mode(path: &[u8], out: &mut [u8; 144], follow: bool) -> Result<(), i64> {
    let v = vfs();
    let (rp, kind, sz, mut mode) = v.resolve(path, follow)?;
    // Preserve the file-type bits (an upper node created by mkdir stores the
    // caller's permission bits with S_IFDIR already set; normalise if not).
    let ifmt = match kind { KIND_DIR => 0o040000, KIND_SYMLINK => 0o120000, _ => 0o100000 };
    mode = ifmt | (mode & 0o7777);
    let ino = path_ino(&rp);
    fill_stat_from(out, kind, sz, ino, Some(mode));
    Ok(())
}
fn fs_fstat(idx: usize, out: &mut [u8; 144]) -> Result<(), i64> {
    let v = vfs();
    if idx >= v.nodes.len() { return Err(-9); }
    let n = &v.nodes[idx];
    let ino = path_ino(&n.path);
    let sz = if n.kind == KIND_FILE { if n.lazy_size != 0 { n.lazy_size } else { n.data.len() as u64 } } else { n.data.len() as u64 };
    fill_stat_from(out, n.kind, sz, ino, Some(n.mode));
    Ok(())
}
