#!/usr/bin/env python3
"""mkcpio_boot.py OUT.cpio SYS:TARGET [SYS:TARGET ...]

Build a cpio 'newc' initramfs layout for the benchmark VM. QEMU's -kernel/-initrd
path puts the initramfs at /dev/initrd; the boot shim (PID 1) extracts it into a
tmpfs, then execs /bench with argv from /argv.
"""
import os, sys, struct

def entry(name, data, ino, mode):
    namez = name.encode() + b"\0"
    # newc header fields: ino, mode, uid, gid, nlink, mtime, filesize,
    # devmajor, devminor, rdevmajor, rdevminor, namesize, check.
    # mtime must be a valid timestamp: gzip warns (and exits 2) on mtime 0.
    hdr = b"070701" + b"".join(b"%08X" % f for f in
        [ino, mode, 0, 0, 1, 1704067200, len(data), 0, 0, 0, 0, len(namez), 0])
    out = hdr + namez
    out += b"\0" * ((4 - len(out) % 4) % 4)
    out += data + b"\0" * ((4 - len(data) % 4) % 4)
    return out

def main():
    out = sys.argv[1]
    blob = b""
    ino = 1
    dirs = set()
    for spec in sys.argv[2:]:
        host, name = spec.split(":", 1)
        name = name.lstrip("/")
        # The Linux initramfs unpacker opens files with O_CREAT: parent
        # directories must exist as explicit cpio entries first.
        parts = name.split("/")[:-1]
        for k in range(1, len(parts) + 1):
            d = "/".join(parts[:k])
            if d not in dirs:
                dirs.add(d)
                blob += entry(d, b"", ino, 0o040755)
                ino += 1
        mode = 0o100755 if os.access(host, os.X_OK) else 0o100644
        blob += entry(name, open(host, "rb").read(), ino, mode)
        ino += 1
    namez = b"TRAILER!!!\0"
    blob += b"070701" + b"".join(b"%08X" % f for f in
        [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(namez), 0]) + namez
    blob += b"\0" * ((4 - len(blob) % 4) % 4)
    open(out, "wb").write(blob)
    print("wrote", out, len(blob))

main()
