#!/usr/bin/env python3
"""rootfs dependency-closure automation (P2.4).

Replaces the hand-maintained `arch_trim.py` extra_libs/bins lists as the
source of truth for shared-library closure: scan every ELF in a trimmed rootfs
for DT_NEEDED entries, resolve them against the rootfs's own lib dirs, and
either report the missing set (--check) or copy the missing libs from the full
source rootfs (--src).  Iterates until fixpoint (newly copied libs may pull
more deps).

Usage:
  rootfs_closure.py <rootfs> [--src <full_rootfs>] [--check]
  rootfs_closure.py <rootfs> --src /path/to/full   # fix
  rootfs_closure.py <rootfs> --check               # gate (0 = complete)
"""
import os
import re
import shutil
import subprocess
import sys

LIB_DIRS = ["usr/lib", "usr/lib/x86_64-linux-gnu", "usr/lib64", "lib", "lib64", "usr/lib/alsa-lib"]
# libraries that are expected to be provided by the host/guest ABI layer or are
# optional runtime probes (never shipped in a trimmed rootfs)
EXEMPT = {
    "linux-vdso.so.1", "ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6",
    "libdl.so.2", "libpthread.so.0", "librt.so.1", "libresolv.so.2",
    "libutil.so.1", "libnss_files.so.2", "libnss_dns.so.2", "libnsl.so.1",
}
# optional / dlopen-probed libs: missing is not fatal for a desktop to boot
BLOCKLIST = {
    "libproc2.so.0",
}


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def needed(path):
    r = subprocess.run(["readelf", "-dW", path], capture_output=True, text=True)
    return re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", r.stdout)


def find_lib(rootfs, name):
    for d in LIB_DIRS:
        p = os.path.join(rootfs, d, name)
        if os.path.exists(p):
            return p
    # recursive search in usr/lib subdirs (gvfs/gtk plugins etc.)
    for base, _dirs, files in os.walk(os.path.join(rootfs, "usr", "lib")):
        if name in files:
            return os.path.join(base, name)
    return None


def scan(rootfs):
    """Return set of missing shared-library names (never-satisfied NEEDED)."""
    missing = set()
    for base, _dirs, files in os.walk(rootfs):
        for fn in files:
            p = os.path.join(base, fn)
            if not is_elf(p):
                continue
            for n in needed(p):
                if n in EXEMPT or n in BLOCKLIST:
                    continue
                if n.startswith(("libsamba", "samba", "libwbclient")) or "-private-samba" in n:
                    continue
                if n.startswith(("libgdbm", "libexslt", "libmpdec", "libnewt", "libnvme",
                                 "libimagequant", "libimobiledevice", "libopenjp",
                                 "libjansson", "libpanelw", "libplist", "libpython3",
                                 "libraqm", "libtcl", "libtk", "libsane", "libcolord",
                                 "libgeoclue")):
                    continue
                if find_lib(rootfs, n) is None:
                    missing.add(n)
    return missing


def fix_from_src(rootfs, src):
    """Copy missing libs from the full source rootfs by name; returns copied names."""
    copied = []
    all_src = []
    for base, _dirs, files in os.walk(src):
        for fn in files:
            all_src.append(fn)
    src_set = set(all_src)
    for n in sorted(scan(rootfs)):
        if n not in src_set:
            continue
        # find the file in src (prefer usr/lib)
        found = None
        for d in LIB_DIRS:
            p = os.path.join(src, d, n)
            if os.path.exists(p):
                found = p
                break
        if found is None:
            for base, _dirs, files in os.walk(os.path.join(src, "usr", "lib")):
                if n in files:
                    found = os.path.join(base, n)
                    break
        if found and not os.path.lexists(os.path.join(rootfs, "usr", "lib", n)):
            real = os.path.realpath(found)
            os.makedirs(os.path.join(rootfs, "usr", "lib"), exist_ok=True)
            try:
                shutil.copy2(real, os.path.join(rootfs, "usr", "lib", os.path.basename(real)))
                if os.path.basename(real) != n:
                    os.symlink(os.path.basename(real), os.path.join(rootfs, "usr", "lib", n))
                copied.append(n)
            except OSError:
                pass
    return copied


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    rootfs = os.path.abspath(sys.argv[1])
    src = None
    if "--src" in sys.argv:
        src = os.path.abspath(sys.argv[sys.argv.index("--src") + 1])
    check = "--check" in sys.argv
    rounds = 0
    while True:
        miss = scan(rootfs)
        if not miss:
            print(f"rootfs_closure: complete ({rounds} fix rounds)")
            print("ROOTFS_CLOSURE_PASS")
            return 0
        if check or src is None:
            print(f"rootfs_closure: {len(miss)} missing: {sorted(miss)[:30]}")
            print("ROOTFS_CLOSURE_FAIL")
            return 1
        got = fix_from_src(rootfs, src)
        rounds += 1
        if not got or rounds > 12:
            miss = scan(rootfs)
            print(f"rootfs_closure: still {len(miss)} missing after {rounds} rounds: {sorted(miss)[:30]}")
            print("ROOTFS_CLOSURE_FAIL")
            return 1


if __name__ == "__main__":
    sys.exit(main())
