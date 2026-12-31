#!/usr/bin/env python3
"""Fetch an Arch desktop rootfs image from ghcr.io and extract it to a dir.

Usage: arch_fetch.py <desktop> <outdir>
  desktop: xfce, i3, sway, labwc, mate, cinnamon, lxqt, ... (tag rootfs-arch-<desktop>-disk)
The image blob (arch.raw.zst) is downloaded through the HTTP(S) proxy, decompressed
with zstd --sparse into a sparse raw ext4 file, and read with debugfs rdump.
"""
import json, os, subprocess, sys, urllib.request

PROXY = os.environ.get("https_proxy") or "http://mihomo.infra.svc.cluster.local:7890"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))

def get(url, headers=None, timeout=120):
    req = urllib.request.Request(url, headers=headers or {})
    return OPENER.open(req, timeout=timeout)

def main():
    desktop, outdir = sys.argv[1], sys.argv[2]
    tag = "rootfs-arch-%s-disk" % desktop
    work = os.path.dirname(os.path.abspath(outdir)) + "/archimg-" + desktop
    os.makedirs(work, exist_ok=True)
    zst = os.path.join(work, "arch.raw.zst")
    raw = os.path.join(work, "arch.raw")
    tok = None
    if not os.path.exists(zst) or os.path.getsize(zst) < 1000000 or True:
        tok = json.load(get("https://ghcr.io/token?scope=repository:easydev-org/easyvm-microvm:pull&service=ghcr.io"))["token"]
        hdr = {"Authorization": "Bearer " + tok,
               "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"}
        man = json.load(get("https://ghcr.io/v2/easydev-org/easyvm-microvm/manifests/" + tag, hdr))
        if "manifests" in man:
            man = json.load(get("https://ghcr.io/v2/easydev-org/easyvm-microvm/manifests/" + man["manifests"][0]["digest"], hdr))
        layer = man["layers"][0]
        size = layer["size"]
        # Resume a truncated download: if the partial blob is smaller than the
        # manifest size, request the remaining bytes with an HTTP Range header.
        for _try in range(120):
            have = os.path.getsize(zst) if os.path.exists(zst) else 0
            if have >= size:
                break
            hdr2 = {"Authorization": "Bearer " + tok}
            if have > 0:
                hdr2["Range"] = "bytes=%d-" % have
                print("resuming", tag, "at", have, "/", size, flush=True)
            else:
                print("downloading", tag, layer["digest"], size, flush=True)
            got = 0
            try:
                with get("https://ghcr.io/v2/easydev-org/easyvm-microvm/blobs/" + layer["digest"], hdr2, timeout=1800) as r, open(zst, "ab" if have > 0 else "wb") as f:
                    while True:
                        b = r.read(1 << 20)
                        if not b:
                            break
                        f.write(b); got += len(b)
                        n = have + got
                        if n // (64 << 20) != (n - len(b)) // (64 << 20):
                            print("  %d/%d MiB" % (n >> 20, size >> 20), flush=True)
            except Exception as e:
                print("download interrupted:", e, flush=True)
            if os.path.getsize(zst) >= size:
                break
        print("downloaded", os.path.getsize(zst) if os.path.exists(zst) else 0, flush=True)
    if not os.path.exists(raw) or os.path.getsize(raw) < (1 << 30):
        print("decompressing", flush=True)
        subprocess.check_call(["/tmp/zstd/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                               "--library-path", "/tmp/zstd/usr/lib/x86_64-linux-gnu",
                               "/tmp/zstd/usr/bin/zstd", "-d", "--sparse", "--long=27", "-f", zst, "-o", raw])
    if os.path.exists(outdir):
        subprocess.check_call(["rm", "-rf", outdir])
    os.makedirs(outdir)
    print("rdump", flush=True)
    subprocess.check_call(["debugfs", "-R", "rdump / " + outdir, raw], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # fix symlinks whose targets are absolute so chroot works
    print("extracted", outdir, flush=True)

if __name__ == "__main__":
    main()
