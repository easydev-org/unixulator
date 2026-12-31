#!/usr/bin/env python3
"""Host-OS boundary gate for unixulator (P0.3).

The idea is copied from windulator's tools/abi/host_gate.py and darwulator's
tools/host_gate.py: a single crate (`crates/hostsys`, or for now `src/abi.rs`)
is allowed to talk to the host kernel directly (raw syscalls, extern "C" libc
bindings, /proc/self, dlopen, std::fs/process/thread/net).  Everything else
must be portable logic.

Today unixulator is a single crate (`src/*.rs`) and is a ring-3 service that
does not use std::fs etc. (it runs on easyos with easyrt).  This gate records
the *current* counts as a baseline and fails when any category grows.  As the
P3 refactor splits crates, the exception list shrinks until only
`src/hostsys/*` (or `crates/hostsys/*`) remains.

Usage:
  python3 tests/abi/host_gate.py                  # check against baseline
  python3 tests/abi/host_gate.py --update-baseline
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BASELINE = os.path.join(HERE, "host_baseline.json")

# (label, regex) — direct host-OS access.
PATTERNS = [
    ("extern_c", r'extern\s+"C"\s*\{'),
    ("asm_syscall", r'asm!\(\s*"syscall"'),
    ("dlopen", r'\bdlopen\s*\('),
    ("proc_self", r'"/proc/self'),
    ("std_fs", r'std::fs::'),
    ("std_process", r'std::process::'),
    ("std_thread", r'std::thread::'),
    ("std_net", r'std::net::'),
]
LABELS = [p[0] for p in PATTERNS]

# Files exempt from the gate (the host-boundary layer).  Today unixulator has
# no hostsys crate yet; `build.rs` is a build-time script, not runtime code.
EXEMPT = {
    "build.rs",
}
EXEMPT_PREFIXES = ("src/hostsys", "crates/hostsys")


def strip_comments(src):
    src = re.sub(r"//[^\n]*", "", src)
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return src


def rel(path):
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def exempt(relpath):
    if relpath in EXEMPT:
        return True
    for p in EXEMPT_PREFIXES:
        if relpath.startswith(p):
            return True
    return False


def scan():
    per_file = {}
    # Rust sources under src/ (and any future crates/).
    for base_rel in ("src", "crates"):
        base = os.path.join(ROOT, base_rel)
        if not os.path.isdir(base):
            continue
        for dirpath, _dirs, files in os.walk(base):
            for fn in sorted(files):
                if not fn.endswith(".rs"):
                    continue
                path = os.path.join(dirpath, fn)
                r = rel(path)
                if exempt(r):
                    continue
                src = strip_comments(open(path, errors="replace").read())
                counts = {lab: len(re.findall(rx, src)) for lab, rx in PATTERNS}
                if any(counts.values()):
                    per_file[r] = counts
    # Guest-side C payload sources (vdso.c / fastlib.c): they are intentionally
    # freestanding C today and will be rewritten in P3.2; track them separately
    # so a new .c file cannot sneak in unnoticed.
    c_files = []
    for base_rel in ("vdso", "fastlib"):
        base = os.path.join(ROOT, base_rel)
        if not os.path.isdir(base):
            continue
        for fn in sorted(os.listdir(base)):
            if fn.endswith(".c"):
                c_files.append(f"{base_rel}/{fn}")
    return per_file, c_files


def totals(per_file):
    out = {lab: 0 for lab in LABELS}
    for c in per_file.values():
        for k, v in c.items():
            out[k] += v
    return out


def main():
    update = "--update-baseline" in sys.argv
    per_file, c_files = scan()
    cur = totals(per_file)
    base = json.load(open(BASELINE)) if os.path.isfile(BASELINE) else None
    if update or base is None:
        json.dump(
            {
                "totals": cur,
                "files": per_file,
                "c_payload_sources": sorted(c_files),
                "policy": {
                    "exempt": sorted(EXEMPT),
                    "note": "counts may only go down; C payload sources must be 0 after P3.2",
                },
            },
            open(BASELINE, "w"),
            indent=2,
            sort_keys=True,
        )
        print("host gate: baseline written")
        return 0
    bt = base.get("totals", {})
    grew = []
    for lab in LABELS:
        if cur[lab] > bt.get(lab, 0):
            grew.append(f"{lab}: {cur[lab]} > baseline {bt.get(lab, 0)}")
    bf = base.get("files", {})
    for r, c in sorted(per_file.items()):
        for lab, v in c.items():
            if v > bf.get(r, {}).get(lab, 0):
                grew.append(f"  {r}: {lab} {v} > {bf.get(r, {}).get(lab, 0)}")
    # New C payload sources not in baseline.
    bfiles = set(base.get("c_payload_sources", []))
    for f in c_files:
        if f not in bfiles:
            grew.append(f"  new C payload source: {f} (Rust rewrite required, see P3.2)")
    reduced = []
    for lab in LABELS:
        if cur[lab] < bt.get(lab, 0):
            reduced.append(f"{lab} {bt.get(lab, 0)}->{cur[lab]}")
    print("host gate: " + " ".join(f"{lab}={cur[lab]}" for lab in LABELS)
          + f" c_payload={len(c_files)}")
    if reduced:
        print("host gate: improved: " + ", ".join(reduced) + " (run --update-baseline to lock in)")
    if grew:
        print("HOST_GATE_FAIL:")
        for g in grew:
            print("  " + g)
        return 1
    print("HOST_GATE_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
