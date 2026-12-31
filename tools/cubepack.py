#!/usr/bin/env python3
"""cubepack.py — pack a rootfs directory into a CUBEIMG1 image for imagefs_rs.

Format (little-endian):
  header (32 bytes):  magic[8]="CUBEIMG1", u32 n_entries, u32 table_off,
                      u32 blob_off, u32 reserved, u64 reserved
  entry table: n * 24 bytes:
      u32 path_off (into image), u32 path_len,
      u8 kind (0 file, 1 dir, 2 symlink), u8 pad[3],
      u32 mode, u32 size, u32 data_off (into image)
  path blob and data blob regions follow (offsets are absolute image offsets).

Paths are absolute, normalized, no trailing slash (root is "/").
Symlinks are stored with their target as data and kind=2.
Usage: cubepack.py ROOTDIR OUT.img
"""
import os
import stat
import struct
import sys


def main(argv):
    root = os.path.abspath(argv[1])
    out = argv[2]
    entries = []  # (path, kind, mode, data)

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
                entries.append((vp, 2, stat.S_IMODE(m) | 0o120000, os.readlink(hp).encode()))
            elif stat.S_ISDIR(m):
                entries.append((vp, 1, stat.S_IMODE(m) | 0o040000, b""))
                walk(hp, vp)
            elif stat.S_ISREG(m):
                with open(hp, "rb") as f:
                    data = f.read()
                entries.append((vp, 0, stat.S_IMODE(m) | 0o100000, data))
            # skip sockets/fifos/devices

    entries.append(("/", 1, 0o040755, b""))
    walk(root, "/")

    # Layout: header | table | path blob | data blob (all 8-byte aligned)
    n = len(entries)
    table_off = 32
    path_off = table_off + n * 24
    path_off = (path_off + 7) & ~7
    paths = bytearray()
    poffs = []
    for (p, _k, _m, _d) in entries:
        pb = p.encode()
        poffs.append((path_off + len(paths), len(pb)))
        paths += pb
    data_off = path_off + len(paths)
    data_off = (data_off + 7) & ~7
    blob = bytearray()
    doffs = []
    for (p, k, m, d) in entries:
        doffs.append(data_off + len(blob))
        blob += d

    img = bytearray()
    img += struct.pack("<8sIIIIQ", b"CUBEIMG1", n, table_off, data_off, 0, 0)
    for i, (p, k, m, d) in enumerate(entries):
        img += struct.pack("<IIBBBBIII", poffs[i][0], poffs[i][1], k, 0, 0, 0, m, len(d), doffs[i])
    # pad table region to path_off
    img += b"\0" * (path_off - len(img))
    img += paths
    img += b"\0" * (data_off - len(img))
    img += blob
    with open(out, "wb") as f:
        f.write(img)
    print(f"wrote {out}: {n} entries, {len(img)} bytes ({len(paths)} path, {len(blob)} data)")


if __name__ == "__main__":
    main(sys.argv)
