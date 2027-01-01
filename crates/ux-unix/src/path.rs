//! Unix path helpers shared by Unix-family lators: normalize, parent, join.

use alloc::vec::Vec;

/// Normalize `p` relative to `cwd` (absolute result): collapse `//`, drop
/// `.`, resolve `..` (clamped at `/`).
pub fn norm_path(cwd: &[u8], p: &[u8]) -> Vec<u8> {
    let mut comps: Vec<&[u8]> = Vec::new();
    let start: &[u8] = p;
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

/// Parent directory of a normalized absolute path (`/a/b` -> `/a`, `/a` -> `/`).
pub fn parent(path: &[u8]) -> Vec<u8> {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' { end -= 1; }
    match path[..end].iter().rposition(|&c| c == b'/') {
        Some(0) | None => alloc::vec![b'/'],
        Some(i) => path[..i].to_vec(),
    }
}

/// Join a directory and a name (`dir` = `/`, `name` = `a` -> `/a`).
pub fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + name.len() + 1);
    out.extend_from_slice(dir);
    if out.last() != Some(&b'/') { out.push(b'/'); }
    out.extend_from_slice(name);
    out
}

/// True when `p` is an absolute path.
#[inline]
pub fn is_abs(p: &[u8]) -> bool { !p.is_empty() && p[0] == b'/' }

/// Last component of a normalized path (None for `/`).
pub fn file_name(path: &[u8]) -> Option<&[u8]> {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' { end -= 1; }
    if end <= 1 { return None; }
    let start = path[..end].iter().rposition(|&c| c == b'/').map(|i| i + 1).unwrap_or(0);
    Some(&path[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_split() {
        assert_eq!(norm_path(b"/", b"/a//b/./c/../d"), b"/a/b/d");
        assert_eq!(norm_path(b"/x/y", b"z"), b"/x/y/z");
        assert_eq!(norm_path(b"/x/y", b"../../.."), b"/");
        assert_eq!(norm_path(b"/", b""), b"/");
        assert_eq!(parent(b"/a/b"), b"/a");
        assert_eq!(parent(b"/a"), b"/");
        assert_eq!(join(b"/", b"a"), b"/a");
        assert_eq!(join(b"/x", b"a"), b"/x/a");
        assert_eq!(file_name(b"/a/b"), Some(&b"b"[..]));
        assert_eq!(file_name(b"/"), None);
        assert!(is_abs(b"/a") && !is_abs(b"a"));
    }
}
