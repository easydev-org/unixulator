#!/usr/bin/env python3
"""Pull a Debian rootfs from Docker Hub (library/debian:<tag>) into a directory.

Usage: pull-debian-rootfs.py <outdir> [tag]   (default tag: trixie-slim)

No docker/podman needed: resolves the amd64 manifest from registry-1.docker.io,
downloads the single layer blob, and extracts it. Retries the blob download
(CloudFront redirects sometimes reset TLS connections in restricted networks).
"""
import json, os, sys, tarfile, time, urllib.request

outdir = sys.argv[1] if len(sys.argv) > 1 else "/tmp/debian-rootfs"
tag = sys.argv[2] if len(sys.argv) > 2 else "trixie-slim"

def fetch(url, tok=None, accept=None, timeout=60):
    req = urllib.request.Request(url)
    if tok: req.add_header("Authorization", "Bearer " + tok)
    if accept: req.add_header("Accept", accept)
    return urllib.request.urlopen(req, timeout=timeout).read()

def token():
    t = json.loads(fetch("https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/debian:pull"))
    return t["token"]

def resolve(tok):
    idx = json.loads(fetch(f"https://registry-1.docker.io/v2/library/debian/manifests/{tag}", tok,
        "application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json"))
    dig = None
    for m in idx.get("manifests", []):
        p = m.get("platform", {})
        if p.get("architecture") == "amd64" and p.get("os") == "linux":
            dig = m["digest"]; break
    if dig is None:
        # single-arch manifest already
        return idx
    return json.loads(fetch(f"https://registry-1.docker.io/v2/library/debian/manifests/{dig}", tok,
        "application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"))

os.makedirs(outdir, exist_ok=True)
if os.path.exists(os.path.join(outdir, "etc/os-release")):
    print("rootfs already present:", outdir); sys.exit(0)

man = None
for attempt in range(5):
    try:
        tok = token()
        man = resolve(tok)
        break
    except Exception as e:
        print("resolve retry", attempt, type(e).__name__, str(e)[:70]); time.sleep(2)
if man is None:
    print("FAIL: cannot resolve manifest"); sys.exit(1)

layers = man.get("layers", [])
data = None
for attempt in range(10):
    try:
        tok = token()
        buf = bytearray()
        for l in layers:
            req = urllib.request.Request(
                f"https://registry-1.docker.io/v2/library/debian/blobs/{l['digest']}",
                headers={"Authorization": "Bearer " + tok})
            r = urllib.request.urlopen(req, timeout=180)
            while True:
                chunk = r.read(1 << 20)
                if not chunk: break
                buf.extend(chunk)
        if len(buf) > 5_000_000:
            data = bytes(buf); break
        print("short read", len(buf))
    except Exception as e:
        print("blob retry", attempt, type(e).__name__, str(e)[:70]); time.sleep(2)
if data is None:
    print("FAIL: cannot download layer"); sys.exit(1)

tgz = os.path.join(outdir, ".layer.tgz")
open(tgz, "wb").write(data)
with tarfile.open(tgz, "r:*") as tf:
    tf.extractall(outdir, filter="fully_trusted")
os.remove(tgz)
print("extracted Debian rootfs into", outdir, f"({len(data)} bytes)")
