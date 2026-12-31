#!/usr/bin/env bash
# unixulator (linuxserver) ABI-consistency + Rust-only gates.
#
# Mirrors darwulator/darwulator-style run_all.sh:
#   every check prints a *_PASS / *_FAIL marker; the last line is a summary.
#   Requires no QEMU, runs in a few seconds.
#
# Usage: bash tests/run_all.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"
pass=0; fail=0; skip=0

run_gate() {
  name="$1"; shift
  out="$("$@" 2>&1 | tail -1)"
  printf '%-34s %s\n' "$name" "$out"
  case "$out" in
    *PASS*|*PASS\ *|"host gate: baseline written") pass=$((pass+1));;
    SKIP*|*SKIP*) skip=$((skip+1));;
    *) fail=$((fail+1));;
  esac
}

# P0.3 — host-OS boundary gate
python3 "$HERE/abi/host_gate.py" > "$HERE/abi/.host_gate.log" 2>&1
hg_rc=$?
printf '%-34s %s\n' "abi/host_gate" "$(tail -1 "$HERE/abi/.host_gate.log")"
if [ $hg_rc -eq 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); fi

# P1.1 — syscall number table gate
if [ -f "$HERE/abi/syscall_gate.py" ]; then
  python3 "$HERE/abi/syscall_gate.py" > "$HERE/abi/.syscall_gate.log" 2>&1
  sg_rc=$?
  printf '%-34s %s\n' "abi/syscall_gate" "$(tail -1 "$HERE/abi/.syscall_gate.log")"
  if [ $sg_rc -eq 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); fi
fi

# P1.2 — layout gate (kernel UAPI struct layout vs host oracle)
if [ -f "$HERE/abi/layout_gate.py" ]; then
  out="$(python3 "$HERE/abi/layout_gate.py" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "abi/layout_gate" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
fi

# P1.3 — dual-run semantic probes: host Linux is the oracle (no easyos needed)
if [ -f "$HERE/semantics/run.sh" ]; then
  out="$(bash "$HERE/semantics/run.sh" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "semantics/host_oracle" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
fi

# P1.5 — corpus of real binaries (needs rootfs)
if [ -f "$HERE/corpus/run.sh" ]; then
  out="$("$HERE/corpus/run.sh" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "corpus/run.sh" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
fi

# P1.4 — auto-stub gate (unimplemented syscall/ioctl silently falling through)
if [ -f "$HERE/abi/autostub_gate.py" ]; then
  out="$(python3 "$HERE/abi/autostub_gate.py" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "abi/autostub_gate" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
fi

# P3.2c — vDSO / fastlib export surface + C-source gate
if [ -f "$HERE/abi/vdso_exports_gate.py" ]; then
  out="$(python3 "$HERE/abi/vdso_exports_gate.py" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "abi/vdso_exports_gate" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
fi

# P1.6 — easyos QEMU final matrix (slow; only when EASYOS_TESTS=1)
if [ "${EASYOS_TESTS:-0}" = "1" ] && [ -f "$HERE/easyos_qemu/matrix.sh" ]; then
  out="$(bash "$HERE/easyos_qemu/matrix.sh" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "easyos_qemu/matrix" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
else
  printf '%-34s SKIP (set EASYOS_TESTS=1; needs QEMU/24-desktop runners)\n' "easyos_qemu/matrix"
  skip=$((skip+1))
fi

# P2.4 — rootfs dependency closure (optional: requires ~/tmp/desks rootfs images)
if [ -d "${DESKS_DIR:-$HOME/tmp/desks}" ] && [ -f "$ROOT/tools/rootfs_closure.py" ]; then
  rcd=0
  for d in gnome hyprland cinnamon-wayland sway wayfire; do
    r="$("$ROOT/tools/rootfs_closure.py" "${DESKS_DIR:-$HOME/tmp/desks}/$d/rootfs" --check 2>/dev/null | tail -1)"
    [ "$r" = ROOTFS_CLOSURE_PASS ] || { rcd=1; printf '%-34s FAIL (%s)\n' "rootfs_closure/$d" "$r"; }
  done
  if [ $rcd -eq 0 ]; then printf '%-34s %s\n' "rootfs_closure" "ROOTFS_CLOSURE_PASS"; pass=$((pass+1)); else fail=$((fail+1)); fi
else
  printf '%-34s SKIP (no rootfs images)\n' "rootfs_closure"
  skip=$((skip+1))
fi

# P3.4 — hostsys unit tests (runs on the host target; the no_std crate itself is the boundary)
if [ -f "$ROOT/crates/hostsys/Cargo.toml" ]; then
  if cargo test -p ux-hostsys --target x86_64-unknown-linux-gnu > "$HERE/abi/.hostsys_test.log" 2>&1; then
    printf '%-34s %s\n' "hostsys/unit" "HOSTSYS_UNIT_PASS"
    pass=$((pass+1))
  else
    printf '%-34s %s\n' "hostsys/unit" "HOSTSYS_UNIT_FAIL"
    fail=$((fail+1))
  fi
fi

# P2.5 — 24-desktop self-check checklist (static, host-only)
if [ -f "$HERE/easyos_qemu/check24.sh" ]; then
  out="$(bash "$HERE/easyos_qemu/check24.sh" 2>/dev/null | tail -1)"
  printf '%-34s %s\n' "easyos_qemu/check24" "$out"
  case "$out" in *PASS*) pass=$((pass+1));; SKIP*) skip=$((skip+1));; *) fail=$((fail+1));; esac
fi

echo "summary: $pass passed, $skip skipped, $fail failed"
[ "$fail" -eq 0 ]
