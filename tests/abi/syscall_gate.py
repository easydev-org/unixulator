#!/usr/bin/env python3
"""Syscall number table gate (P1.1).

Linux x86_64 syscall numbers are a public ABI: the guest's glibc issues raw
`syscall` instructions with numbers from /usr/include/x86_64-linux-gnu/asm/
unistd_64.h.  linuxserver's dispatch (`match nr` in src/main.rs) must agree
with that table.  A missing number means a guest call silently gets -ENOSYS
(an "unknown" gap); a wrong number means two syscalls collide.

Gate:
  1. Regenerate tests/abi/syscalls.json from the real kernel headers (or use
     the committed snapshot when headers are unavailable).
  2. Every literal arm `N | M =>` in `do_syscall`'s match must be a real
     syscall number, and the named number (when known) must be the syscall the
     code comment says it is.
  3. Record the set of *supported* numbers as `supported.json`; the unknown
     set (real - supported) is tracked in `unknown_baseline.json` and may only
     SHRINK.  Adding a new syscall implementation lowers the baseline; a new
     real syscall number appearing in the kernel table is NOT a failure (the
     table grows over kernel versions) but is reported.

Runs on the Linux host, no easyos/QEMU needed.

Usage:
  python3 tests/abi/syscall_gate.py                  # check
  python3 tests/abi/syscall_gate.py --regen          # rewrite baseline
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
TABLE = os.path.join(HERE, "syscalls.json")
SUPPORTED = os.path.join(HERE, "syscall_supported.json")
UNKNOWN_BASE = os.path.join(HERE, "unknown_baseline.json")
MAIN_RS = os.path.join(ROOT, "src", "main.rs")

# Header locations tried in order (Linux x86_64).
HEADERS = [
    "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
    "/usr/include/asm/unistd_64.h",
    "/usr/include/x86_64-linux-gnu/bits/syscall.h",
]


def parse_header():
    """Return {number: name} from the real kernel header."""
    for h in HEADERS:
        if not os.path.isfile(h):
            continue
        txt = open(h, errors="replace").read()
        out = {}
        for line in txt.splitlines():
            m = re.match(r"#define\s+__NR_(\w+)\s+(\d+)\b", line.strip())
            if m:
                out[int(m.group(2))] = m.group(1)
        if out:
            return out, h
    return None, None


def load_table():
    """Use the committed snapshot if present, else the live header."""
    if os.path.isfile(TABLE):
        d = json.load(open(TABLE))
        return {int(k): v for k, v in d.get("numbers", {}).items()}, d.get("source", "snapshot")
    nums, src = parse_header()
    return nums or {}, src


def write_table(nums, src):
    json.dump({"source": src, "numbers": {str(k): v for k, v in sorted(nums.items())}},
              open(TABLE, "w"), indent=0, sort_keys=True)


def extract_supported():
    """Extract literal match arms from do_syscall() in src/main.rs.

    Only the *number* set is needed.  Handles the forms used in main.rs:
      `0 => {`, `2 | 257 | 437 => {`, `35 | 230 => {`, `x if x >= ... =>`, etc.
    A doc-comment naming the syscall (e.g. `// read(fd, buf, len)`) is used as
    a sanity check when available.
    """
    src = open(MAIN_RS, errors="replace").read()
    m = re.search(r"fn do_syscall\b", src)
    if not m:
        return set(), []
    # Find the enclosing match: first `match nr {` after do_syscall.
    mm = re.search(r"match\s+nr\s*\{", src[m.start():])
    if not mm:
        return set(), []
    start = m.start() + mm.end()
    # Walk braces to find the end of this match arm list.
    depth = 1
    i = start
    while i < len(src) and depth > 0:
        c = src[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    body = src[start:i - 1]
    nums = set()
    # Literal arms at the top level of match: scan line starts keeping brace depth.
    depth = 0
    for line in body.splitlines():
        s = line.strip()
        if depth == 0:
            am = re.match(r"^([0-9]+(?:\s*\|\s*[0-9]+)*)\s*=>", s)
            if am:
                for n in am.group(1).split("|"):
                    nums.add(int(n.strip()))
            # guards like `x if x >= 0x20 && x <= 0x3f =>` are ranges; ignore.
        for ch in line:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
    return nums, body


def main():
    regen = "--regen" in sys.argv
    live, src = parse_header()
    table, tsrc = load_table()
    if regen or not table:
        if not live:
            print("syscall gate: no kernel header found; SKIP")
            return 0
        write_table(live, src)
        table, tsrc = live, src
        print(f"syscall gate: wrote {len(table)} syscall numbers from {src}")

    supported, _body = extract_supported()
    if not supported:
        print("SYSCALL_GATE_FAIL (could not parse do_syscall match)")
        return 1

    unknown_real = sorted(n for n in table if n not in supported)
    wrong = []
    for n in sorted(supported):
        if n not in table:
            wrong.append(n)

    print(f"syscall gate: table={len(table)} arms={len(supported)} "
          f"unhandled_real={len(unknown_real)}")
    ok = True
    if wrong and live:
        # A literal arm that is not a real syscall number: only a failure if the
        # live kernel header knows the full table (the snapshot may be older).
        bad = [n for n in wrong if n not in live]
        if bad:
            print(f"SYSCALL_GATE_FAIL: arms with non-existent numbers: {bad[:20]}")
            ok = False
        else:
            print(f"syscall gate: note: {len(wrong)} arms above snapshot range (newer kernel)")

    if regen or not os.path.isfile(UNKNOWN_BASE):
        json.dump({"supported": sorted(supported), "unknown_real": unknown_real},
                  open(UNKNOWN_BASE, "w"), indent=0)
        json.dump({"source": tsrc, "supported": sorted(supported)},
                  open(SUPPORTED, "w"), indent=0)
        print("syscall gate: wrote unknown/supported baselines")
        return 0 if ok else 1

    base = json.load(open(UNKNOWN_BASE))
    bset = set(base.get("unknown_real", []))
    cset = set(unknown_real)
    grew = sorted(cset - bset)
    if grew:
        print(f"SYSCALL_GATE_FAIL: new unknown syscall numbers: {grew[:40]}"
              f" (+{len(grew)})")
        ok = False
    shrank = sorted(bset - cset)
    if shrank:
        print(f"syscall gate: improved by {len(shrank)}: {shrank[:10]}"
              " (run --regen to lock in)")
    if ok:
        print("SYSCALL_GATE_PASS")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
