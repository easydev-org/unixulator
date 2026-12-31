#!/usr/bin/env python3
"""Auto-stub gate (P1.4) — 'how many guest syscalls silently fall through to
the default -ENOSYS'.  Mirrors windulator's tools/abi/autostub_gate.py: every
unimplemented syscall/ioctl is a silent stub; the count is baselined per
category and may only go DOWN.

Data sources (all on the host, no QEMU):
  * unknown syscall numbers: tests/abi/unknown_baseline.json (from syscall_gate)
  * unknown ioctl families in src/main.rs: the `=> { ... }` arms are not
    enumerable, so we track the *explicit* fallbacks (`_ =>`, or ret = -25
    / -ENOTTY defaults) and the known-missing markers.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN_RS = os.path.join(ROOT, "src", "main.rs")
BASE = os.path.join(HERE, "autostub_baseline.json")
UNKNOWN = os.path.join(HERE, "unknown_baseline.json")


def scan():
    src = open(MAIN_RS, errors="replace").read()
    unk = []
    if os.path.isfile(UNKNOWN):
        unk = json.load(open(UNKNOWN)).get("unknown_real", [])
    # Count explicit "not implemented" patterns.
    noop = len(re.findall(r"=>\s*\{\s*ret\s*=\s*0;\s*\}\s*//", src))
    enosys_explicit = len(re.findall(r"-38\b", src))
    enotty = len(re.findall(r"-25\b", src))
    return {
        "unknown_syscalls": len(unk),
        "explicit_noop_arms": noop,
        "enosys_literals": enosys_explicit,
        "enotty_literals": enotty,
    }


def main():
    cur = scan()
    update = "--update-baseline" in sys.argv
    if update or not os.path.isfile(BASE):
        json.dump(cur, open(BASE, "w"), indent=2, sort_keys=True)
        print("autostub gate: baseline written")
        return 0
    base = json.load(open(BASE))
    grew = [f"{k}: {cur[k]} > baseline {base.get(k, 0)}" for k in cur if cur[k] > base.get(k, 0)]
    shrank = [f"{k} {base.get(k,0)}->{cur[k]}" for k in cur if cur[k] < base.get(k, 0)]
    print("autostub gate: " + " ".join(f"{k}={v}" for k, v in sorted(cur.items())))
    if shrank:
        print("autostub gate: improved: " + ", ".join(shrank) + " (run --update-baseline)")
    if grew:
        print("AUTOSTUB_GATE_FAIL:")
        for g in grew:
            print("  " + g)
        return 1
    print("AUTOSTUB_GATE_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
