#!/usr/bin/env python3
"""oci_import.py — easy-cube OCI image importer (Phase 1).

Pulls an image (or applies local layer tarballs), flattens the layers with
OCI whiteout semantics (.wh.<name>, .wh..wh..opq), preserves symlinks, hardlinks
and mode bits, and packs the result into a CUBEIMG1 image for imagefs_rs.
The image config (Entrypoint/Cmd/Env/WorkingDir/User) is turned into
/etc/cube/{cmd,env,workdir} inside the rootfs and also stored next to the
image as config.json.

Usage:
  oci_import.py pull <name:tag> --out DIR          # registry (Docker Hub) pull
  oci_import.py apply --rootfs DIR TAR [TAR...]    # local layer tarballs
  oci_import.py pack --rootfs DIR --out IMG        # flatten a directory
  oci_import.py build-cmd --config CONFIG.json --rootfs DIR [-- argv...]

Environment: https_proxy / http_proxy are honoured (urllib).
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import sys
import tarfile
import time
import urllib.request


# ---------------------------------------------------------------- registry ---
def _get(url, headers=None, timeout=120):
    # The zone proxy occasionally drops a TLS connection mid-handshake; retry.
    last = None
    for attempt in range(20):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            # fresh opener per attempt: a reused pooled connection through the
            # zone proxy may be dead and fail the TLS handshake.
            op = urllib.request.build_opener()
            return op.open(req, timeout=timeout)
        except Exception as e:
            last = e
            time.sleep(0.5 + (attempt % 4))
    raise last


def _blob_to_file(url, headers, path, expected_sha=None):
    # Blobs are large and the proxy sometimes drops the connection mid-stream:
    # resume with an HTTP Range request until the expected size/digest matches.
    h = hashlib.sha256()
    part = path + ".part"
    pos = 0
    if os.path.exists(part):
        pos = os.path.getsize(part)
        with open(part, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h.update(b)
    for attempt in range(60):
        hdr = dict(headers or {})
        if pos > 0:
            hdr["Range"] = f"bytes={pos}-"
        try:
            with _get(url, hdr) as r, open(part, "ab" if pos > 0 else "wb") as f:
                while True:
                    b = r.read(1 << 20)
                    if not b:
                        break
                    h.update(b)
                    f.write(b)
                    pos += len(b)
            break
        except Exception as e:
            # connection dropped: retry from the current offset
            if attempt == 59:
                raise
            time.sleep(1)
    os.replace(part, path)
    got = "sha256:" + h.hexdigest()
    if expected_sha and got != expected_sha:
        raise SystemExit(f"digest mismatch for {path}: got {got}, want {expected_sha}")
    return got


def parse_ref(ref):
    if "@" in ref:
        name, digest = ref.split("@", 1)
        tag = None
    else:
        name = ref
        tag = None
    # registry/repo:tag | repo:tag | repo
    if "/" in name.split(":", 1)[0]:
        reg, repo = name.split("/", 1)
    else:
        reg, repo = "registry-1.docker.io", name
    if ":" in repo:
        repo, tag2 = repo.rsplit(":", 1)
        tag = tag or tag2
    if "/" not in repo:
        repo = "library/" + repo
    return reg, repo, tag or "latest", digest if "@" in ref else None


def auth_token(reg, repo):
    if reg == "registry-1.docker.io":
        u = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
        return json.load(_get(u))["token"]
    # generic anonymous / basic flow: try without token
    return None


def pull(ref, out_dir):
    reg, repo, tag, digest = parse_ref(ref)
    tok = auth_token(reg, repo)
    base = f"https://{reg}/v2/{repo}"
    hdr = {"Accept": ", ".join([
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ])}
    if tok:
        hdr["Authorization"] = "Bearer " + tok
    refpart = digest or tag
    with _get(f"{base}/manifests/{refpart}", hdr) as r:
        mt = r.headers.get("Content-Type", "")
        m = json.loads(r.read())
    if "manifests" in m:
        pick = None
        for x in m["manifests"]:
            p = x.get("platform", {})
            if p.get("os") == "linux" and p.get("architecture") == "amd64" and not p.get("variant"):
                pick = x
                break
        if not pick:
            raise SystemExit("no linux/amd64 manifest in index")
        with _get(f"{base}/manifests/{pick['digest']}", hdr) as r:
            m = json.loads(r.read())
    os.makedirs(out_dir, exist_ok=True)
    cfg_dig = m["config"]["digest"]
    _blob_to_file(f"{base}/blobs/{cfg_dig}", {"Authorization": "Bearer " + tok} if tok else {}, os.path.join(out_dir, "config.json"), cfg_dig)
    layer_paths = []
    for i, l in enumerate(m.get("layers", [])):
        p = os.path.join(out_dir, f"layer{i}.tar")
        _blob_to_file(f"{base}/blobs/{l['digest']}", {"Authorization": "Bearer " + tok} if tok else {}, p, l["digest"])
        layer_paths.append(p)
    return layer_paths


# ---------------------------------------------------------------- layers -----
def apply_layer(rootfs, tar_path):
    """Apply one OCI layer tarball onto rootfs with whiteout semantics."""
    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        # Whiteouts first (they affect the lower layers).
        for m in members:
            base = os.path.basename(m.name.rstrip("/"))
            d = os.path.dirname(m.name.rstrip("/"))
            if base == ".wh..wh..opq":
                target = os.path.join(rootfs, d) if d else rootfs
                if os.path.isdir(target):
                    for e in os.listdir(target):
                        ep = os.path.join(target, e)
                        if os.path.isdir(ep) and not os.path.islink(ep):
                            shutil.rmtree(ep)
                        else:
                            os.unlink(ep)
            elif base.startswith(".wh."):
                target = os.path.join(rootfs, d, base[4:]) if d else os.path.join(rootfs, base[4:])
                if os.path.isdir(target) and not os.path.islink(target):
                    shutil.rmtree(target)
                elif os.path.lexists(target):
                    os.unlink(target)
        for m in members:
            base = os.path.basename(m.name.rstrip("/"))
            if base.startswith(".wh."):
                continue
            rel = m.name.lstrip("./").rstrip("/")
            if not rel or rel == ".":
                continue
            dst = os.path.join(rootfs, rel)
            if m.isdir():
                os.makedirs(dst, exist_ok=True)
                try:
                    os.chmod(dst, (m.mode & 0o7777) | 0o700)
                except OSError:
                    pass
            elif m.issym():
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.lexists(dst):
                    os.unlink(dst)
                os.symlink(m.linkname, dst)
            elif m.islnk():
                src = os.path.join(rootfs, m.linkname.lstrip("./"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.lexists(dst):
                    os.unlink(dst)
                try:
                    os.link(src, dst)
                except OSError:
                    if os.path.exists(src):
                        shutil.copy2(src, dst)
            elif m.isfile():
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.lexists(dst) and os.path.isdir(dst) and not os.path.islink(dst):
                    shutil.rmtree(dst)
                # A later layer can replace an earlier symlink/hardlink at the
                # same path with a regular file; open("wb") follows the old
                # symlink (e.g. busybox -> /bin/busybox, which has mode 0700 or
                # is a dangling target) and fails with EACCES. Unlink first.
                if os.path.islink(dst):
                    os.unlink(dst)
                src = tf.extractfile(m)
                with open(dst, "wb") as f:
                    shutil.copyfileobj(src, f)
                try:
                    os.chmod(dst, m.mode & 0o7777)
                except OSError:
                    pass
            # devices/fifos are skipped


# ---------------------------------------------------------------- CUBEIMG1 ---
def pack_dir(root, out):
    entries = []  # (path, kind, mode, inline_bytes_or_None, src_path_or_None, size)
    inode_loc = {}

    def walk(dirpath, vpath):
        try:
            names = sorted(os.listdir(dirpath))
        except OSError:
            names = []
        for name in names:
            hp = os.path.join(dirpath, name)
            vp = (vpath.rstrip("/") + "/" + name) if vpath != "/" else "/" + name
            st = os.lstat(hp)
            m = st.st_mode
            if stat.S_ISLNK(m):
                entries.append((vp, 2, stat.S_IMODE(m) | 0o120000, os.readlink(hp).encode(), None, 0))
            elif stat.S_ISDIR(m):
                entries.append((vp, 1, stat.S_IMODE(m) | 0o040000, b"", None, 0))
                walk(hp, vp)
            elif stat.S_ISREG(m):
                entries.append((vp, 0, stat.S_IMODE(m) | 0o100000, None, hp, st.st_size))

    entries.append(("/", 1, 0o040755, b"", None, 0))
    walk(root, "/")
    n = len(entries)
    table_off = 32
    path_off = (table_off + n * 24 + 7) & ~7
    paths = bytearray()
    poffs = []
    for (p, _k, _m, _d, _s, _z) in entries:
        pb = p.encode()
        poffs.append((path_off + len(paths), len(pb)))
        paths += pb
    data_off = (path_off + len(paths) + 7) & ~7
    doffs = []
    sizes = []
    write_blob = []
    off = data_off
    for (p, k, m, d, src, size) in entries:
        if d is not None:
            doffs.append(off)
            sizes.append(len(d))
            write_blob.append(len(d) > 0)
            off += len(d)
            continue
        st = os.stat(src)
        key = (st.st_dev, st.st_ino)
        if key in inode_loc:
            d_off, d_sz = inode_loc[key]
            doffs.append(d_off)
            sizes.append(d_sz)
            write_blob.append(False)
        else:
            inode_loc[key] = (off, size)
            doffs.append(off)
            sizes.append(size)
            write_blob.append(True)
            off += size
    img = bytearray()
    img += struct.pack("<8sIIIIQ", b"CUBEIMG1", n, table_off, data_off, 0, 0)
    for i, (p, k, m, d, src, size) in enumerate(entries):
        img += struct.pack("<IIBBBBIII", poffs[i][0], poffs[i][1], k, 0, 0, 0, m, sizes[i], doffs[i])
    img += b"\0" * (path_off - len(img))
    img += paths
    img += b"\0" * (data_off - len(img))
    with open(out, "wb") as f:
        f.write(img)
        for i, (p, k, m, d, src, size) in enumerate(entries):
            if not write_blob[i]:
                continue
            if d is not None:
                f.write(d)
            else:
                with open(src, "rb") as sf:
                    while True:
                        b = sf.read(1 << 20)
                        if not b:
                            break
                        f.write(b)
    return n, off


def config_to_run(config_path, rootfs):
    """Turn an OCI image config into /etc/cube/{cmd,env,workdir}."""
    cfg = json.load(open(config_path))
    c = cfg.get("config", cfg)  # some saved configs are already the inner object
    entry = list(c.get("Entrypoint") or [])
    cmd = list(c.get("Cmd") or [])
    argv = entry + cmd
    if not argv:
        argv = ["/bin/sh"]
    env = list(c.get("Env") or [])
    wd = c.get("WorkingDir") or "/"
    cube = os.path.join(rootfs, "etc/cube")
    os.makedirs(cube, exist_ok=True)
    with open(os.path.join(cube, "cmd"), "wb") as f:
        f.write(b"".join(a.encode() + b"\0" for a in argv))
    with open(os.path.join(cube, "env"), "wb") as f:
        f.write(b"".join(e.encode() + b"\0" for e in env))
    with open(os.path.join(cube, "workdir"), "w") as f:
        f.write(wd)
    return {"argv": argv, "env": env, "workdir": wd}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pull")
    p.add_argument("ref")
    p.add_argument("--out", required=True)
    p.add_argument("--rootfs", default=None)
    p = sub.add_parser("apply")
    p.add_argument("--rootfs", required=True)
    p.add_argument("layers", nargs="+")
    p = sub.add_parser("pack")
    p.add_argument("--rootfs", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("run-config")
    p.add_argument("--config", required=True)
    p.add_argument("--rootfs", required=True)
    a = ap.parse_args()
    if a.cmd == "pull":
        layers = pull(a.ref, a.out)
        rootfs = a.rootfs or os.path.join(a.out, "rootfs")
        if os.path.exists(rootfs):
            shutil.rmtree(rootfs)
        os.makedirs(rootfs)
        for l in layers:
            apply_layer(rootfs, l)
        for d in ("etc", "tmp", "proc", "dev", "root"):
            os.makedirs(os.path.join(rootfs, d), exist_ok=True)
        os.chmod(os.path.join(rootfs, "tmp"), 0o1777)
        rc = config_to_run(os.path.join(a.out, "config.json"), rootfs)
        n, sz = pack_dir(rootfs, os.path.join(a.out, "rootfs.img"))
        json.dump(rc, open(os.path.join(a.out, "run.json"), "w"))
        print(f"imported {a.ref}: {n} entries, {sz} bytes -> {a.out}/rootfs.img ({rc['argv']})")
    elif a.cmd == "apply":
        os.makedirs(a.rootfs, exist_ok=True)
        for l in a.layers:
            apply_layer(a.rootfs, l)
        print(f"applied {len(a.layers)} layers -> {a.rootfs}")
    elif a.cmd == "pack":
        n, sz = pack_dir(a.rootfs, a.out)
        print(f"wrote {a.out}: {n} entries, {sz} bytes")
    elif a.cmd == "run-config":
        rc = config_to_run(a.config, a.rootfs)
        print(json.dumps(rc))


if __name__ == "__main__":
    main()
