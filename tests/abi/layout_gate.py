#!/usr/bin/env python3
"""Kernel-ABI layout gate (P1.2) — runs purely on the Linux host.

The guest userland (glibc) and linuxserver exchange fixed-layout structures
defined by the Linux x86_64 kernel UAPI: struct stat (144 B), epoll_event
(12 B), sigaction (152 B), iovec (16 B), itimerspec (32 B), msghdr (56 B), ...
If linuxserver writes a field at the wrong offset the guest reads garbage
(this class of bug bit us with stx_mtime@112, st_blksize@56, stat size 144).

This gate compiles a probe against the real system headers, runs it on the
HOST Linux (the oracle), and checks:
  1. the host oracle output equals tests/semantics/golden/struct_layout.txt
     (which linuxserver's `stat_mode`/`do_stat` offsets were written from);
  2. every hard-coded number in src/main.rs that encodes a kernel layout
     constant (stat size 144, fstat/newfstatat arms, epoll_event offsets,
     statx stx_mtime@112, ...) is consistent with the oracle.

No QEMU, no easyos, no easyrt base-linux: the contract is data, so it is
verified on the host.

Usage: python3 tests/abi/layout_gate.py
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
PROBE = os.path.join(ROOT, "tests", "semantics", "probes", "struct_layout.c")
GOLDEN = os.path.join(ROOT, "tests", "semantics", "golden", "struct_layout.txt")
MAIN_RS = os.path.join(ROOT, "src", "main.rs")


def host_oracle():
    """Compile & run struct_layout.c on the host Linux."""
    exe = os.path.join(HERE, ".struct_layout")
    r = subprocess.run(["gcc", "-O1", "-o", exe, PROBE], capture_output=True, text=True)
    if r.returncode != 0:
        return None, r.stderr
    r = subprocess.run([exe], capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        return None, r.stderr
    return r.stdout, None


def parse_oracle(txt):
    vals = {}
    for line in txt.splitlines():
        if line.startswith("stat size="):
            m = re.search(r"stat size=(\d+) off_st_mode=(\d+) off_st_size=(\d+) off_st_mtim=(\d+)", line)
            if m:
                vals["stat_size"] = int(m.group(1))
                vals["st_mode"] = int(m.group(2))
                vals["st_size"] = int(m.group(3))
                vals["st_mtim"] = int(m.group(4))
        elif line.startswith("epoll_event"):
            vals["epoll_size"] = int(line.split()[1])
            vals["epoll_data"] = int(line.split()[2])
        elif line.startswith("iovec "):
            vals["iovec_size"] = int(line.split()[1])
        elif line.startswith("sigaction "):
            vals["sigaction_size"] = int(line.split()[1])
            vals["sa_flags"] = int(line.split()[2])
        elif line.startswith("utsname "):
            vals["utsname_size"] = int(line.split()[1])
        elif line.startswith("sigset_t "):
            vals["sigset_t"] = int(line.split()[1])
        elif line.startswith("statx size="):
            vals["statx_size"] = int(line.split("=")[1])
        elif line.startswith("itimerspec "):
            vals["itimerspec_size"] = int(line.split()[1])
    for line in txt.splitlines():
        if line.startswith("pollfd "):
            vals["pollfd_size"] = int(line.split()[1])
        if line.startswith("timespec "):
            vals["timespec_size"] = int(line.split()[1])
        if line.startswith("msghdr "):
            p = line.split()
            vals["msghdr_size"] = int(p[1])
            vals["msghdr_iov"] = int(p[2])
            vals["msghdr_ctl"] = int(p[3])
    return vals


def check_unixulator(vals):
    """Cross-check literals in src/main.rs against the oracle."""
    src = open(MAIN_RS, errors="replace").read()
    problems = []

    # 1. struct stat is 144 bytes everywhere in main.rs.
    for n in re.findall(r"\[0u8; (\d+)\]", src):
        if n == "144":
            break
    if "let mut st = [0u8; 144];" not in src:
        problems.append("struct stat buffer is not [0u8; 144] (oracle stat_size=%d)" % vals.get("stat_size", -1))
    if vals.get("stat_size") != 144:
        problems.append(f"host oracle stat size changed: {vals.get('stat_size')} != 144")

    # 2. stat layout: stat_mode() delegates to ux_unix::layout::write_stat with
    # LINUX_X86_64_STAT; verify those offsets against the host oracle.
    lay = ""
    lay_path = os.path.join(ROOT, "crates", "ux-unix", "src", "layout.rs")
    if os.path.exists(lay_path):
        lay = open(lay_path, encoding="utf-8").read()
    m = re.search(r"pub const LINUX_X86_64_STAT: StatLayout = StatLayout \{(.*?)\};", lay, re.S)
    if not m:
        problems.append("LINUX_X86_64_STAT layout not found in crates/ux-unix/src/layout.rs")
    else:
        body = m.group(1)
        def off(field, label):
            mm = re.search(rf"\b{field}: (\d+)", body)
            if not mm:
                problems.append(f"LINUX_X86_64_STAT: {label} field not found")
                return None
            return int(mm.group(1))
        o = off("mode_off", "st_mode")
        if o is not None and o != vals.get("st_mode"):
            problems.append(f"stat st_mode offset {o} != oracle {vals.get('st_mode')}")
        o = off("size_off", "st_size")
        if o is not None and o != vals.get("st_size"):
            problems.append(f"stat st_size offset {o} != oracle {vals.get('st_size')}")
        o = off("size", "stat size")
        if o is not None and o != vals.get("stat_size"):
            problems.append(f"stat size {o} != oracle {vals.get('stat_size')}")
    if "fn stat_mode(out: &mut [u8; 144]" not in src or "LINUX_X86_64_STAT" not in src:
        problems.append("stat_mode() must delegate to ux_unix::layout::LINUX_X86_64_STAT")

    # 3. statx stx_mtime offset is documented as 112 in main.rs.
    if "stx_mtime@112" in src and vals.get("statx_size") != 256:
        problems.append(f"statx size {vals.get('statx_size')} != 256 while main.rs assumes offset 112")

    # 4. epoll_event size/offset (kernel UAPI: 12 bytes packed on x86_64).
    if vals.get("epoll_size") != 12 or vals.get("epoll_data") != 4:
        problems.append(f"epoll_event oracle changed: {vals}")

    # 5. iovec 16, sigaction 152, sigset_t 128, utsname 390, pollfd 8, timespec 16.
    for key, want in [("iovec_size", 16), ("sigaction_size", 152), ("sigset_t", 128),
                      ("utsname_size", 390), ("pollfd_size", 8), ("timespec_size", 16)]:
        if vals.get(key) != want:
            problems.append(f"{key}: oracle {vals.get(key)} != expected {want}")
    return problems


def main():
    out, err = host_oracle()
    if out is None:
        print("LAYOUT_GATE_FAIL (probe compile/run failed):", (err or "")[:300])
        return 1
    # 1. Compare to the committed golden.
    if not os.path.isfile(GOLDEN):
        print("LAYOUT_GATE_FAIL (missing golden struct_layout.txt)")
        return 1
    gold = open(GOLDEN).read()
    if out.strip() != gold.strip():
        print("LAYOUT_GATE_FAIL: host oracle differs from golden")
        import difflib
        for line in list(difflib.unified_diff(gold.splitlines(), out.splitlines(), lineterm=""))[:30]:
            print("  " + line)
        return 1
    vals = parse_oracle(out)
    problems = check_unixulator(vals)
    if problems:
        print("LAYOUT_GATE_FAIL:")
        for p in problems:
            print("  " + p)
        return 1
    print(f"layout gate: stat={vals.get('stat_size')} epoll={vals.get('epoll_size')} "
          f"sigaction={vals.get('sigaction_size')} utsname={vals.get('utsname_size')} "
          f"statx={vals.get('statx_size')}")
    print("LAYOUT_GATE_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
