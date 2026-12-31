#!/usr/bin/env python3
"""vDSO / fastlib export-surface gate (P3.2c) — runs on the Linux host.

The guest vDSO is mapped into every Linux process; glibc resolves
__vdso_clock_gettime/... by symbol+version.  After the no_std Rust rewrite
(P3.2) the exported surface must still match the contract:

  * vdso/vdso.bin exports exactly the 5 __vdso_* functions at LINUX_2.6
    (matching what real Linux x86_64 vDSOs export);
  * fastlib/fastlib.so exports the EASYFAST_1.0 set used by linuxserver;
  * both are ELF ET_DYN with SONAME linux-vdso.so.1 / libeasyfast.so;
  * no C compiler involved: guest/*/lib.rs are Rust (c_source_gate).

Usage: python3 tests/abi/vdso_exports_gate.py
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
VDSO = os.path.join(ROOT, "vdso", "vdso.bin")
FAST = os.path.join(ROOT, "fastlib", "fastlib.so")

VD_V6 = ["__vdso_clock_gettime", "__vdso_gettimeofday", "__vdso_time",
         "__vdso_clock_getres", "__vdso_getcpu"]
FAST_NAMES = ["getpid", "getppid", "gettid", "getuid", "getgid", "geteuid",
              "getegid", "getpgrp", "getpgid", "sched_getcpu", "getpagesize",
              "uname", "getrlimit", "sched_yield"]


def readelf(args, path):
    r = subprocess.run(["readelf"] + args + [path], capture_output=True, text=True)
    return r.stdout


def dynsyms(path):
    """Return {name: version} of global FUNC symbols with @@version."""
    out = readelf(["-sW", "--dyn-syms"], path)
    syms = {}
    for line in out.splitlines():
        m = re.match(r"\s*\d+:\s+\S+\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\S+)", line)
        if m:
            sym = m.group(1)
            name, _, ver = sym.partition("@@")
            syms.setdefault(name, set()).add(ver)
    return syms


def soname(path):
    out = readelf(["-d"], path)
    m = re.search(r"\(SONAME\)\s+Library soname: \[([^\]]+)\]", out)
    return m.group(1) if m else None


def elf_type(path):
    out = readelf(["-h"], path)
    m = re.search(r"Type:\s+(\S+)", out)
    return m.group(1) if m else None


def main():
    problems = []
    for path, label in ((VDSO, "vdso"), (FAST, "fastlib")):
        if not os.path.isfile(path):
            print(f"VDSO_GATE_FAIL: missing {label} ({path})")
            return 1
        if elf_type(path) != "DYN":
            problems.append(f"{label}: ELF type {elf_type(path)} != DYN")
    sv = dynsyms(VDSO)
    for n in VD_V6:
        if n not in sv:
            problems.append(f"vdso missing export {n}")
        elif "LINUX_2.6" not in sv[n]:
            problems.append(f"vdso {n} version {sv[n]} != LINUX_2.6")
    extra = sorted(set(sv) - set(VD_V6))
    if extra:
        problems.append(f"vdso unexpected exports: {extra}")
    if soname(VDSO) != "linux-vdso.so.1":
        problems.append(f"vdso soname {soname(VDSO)} != linux-vdso.so.1")

    sf = dynsyms(FAST)
    for n in FAST_NAMES:
        if n not in sf:
            problems.append(f"fastlib missing export {n}")
        elif "EASYFAST_1.0" not in sf[n]:
            problems.append(f"fastlib {n} version {sf[n]} != EASYFAST_1.0")
    if soname(FAST) != "libeasyfast.so":
        problems.append(f"fastlib soname {soname(FAST)} != libeasyfast.so")

    # c_source_gate: the payload sources must be Rust (P3.2), C sources removed.
    for base in ("vdso", "fastlib", "guest"):
        d = os.path.join(ROOT, base)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".c"):
                problems.append(f"C payload source still present: {base}/{fn} (Rust rewrite done, delete it)")
    for need in ("guest/vdso/lib.rs", "guest/fastlib/lib.rs"):
        if not os.path.isfile(os.path.join(ROOT, need)):
            problems.append(f"missing Rust payload source {need}")

    if problems:
        print("VDSO_GATE_FAIL:")
        for p in problems:
            print("  " + p)
        return 1
    print(f"vdso gate: vdso_exports={len(VD_V6)} fastlib_exports={len(FAST_NAMES)} "
          f"c_payload_sources=0")
    print("VDSO_GATE_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
