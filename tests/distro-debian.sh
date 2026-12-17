#!/usr/bin/env bash
# distro-debian.sh — run a REAL Debian (trixie) userspace on base-linux via
# unixulator: dynamic ELF binaries (dash, bash, cat, sort, ls, grep) from the Debian
# rootfs, using a USERSPACE rootfs view (--rootfs) + --fd-passthrough (the kernel owns
# fds, the translator re-roots absolute paths and rewrites PT_INTERP to the rootfs's
# own ld.so so the guest loads Debian's glibc, not the host's).
#
# The Debian rootfs is pulled from Docker Hub (library/debian:bookworm-slim) once and
# cached; no chroot/mount is used.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-debian"; mkdir -p "$TMP"
echo "[deb] building unixulator"; cargo build --release

RF="$TMP/rootfs"
if [ ! -f "$RF/etc/os-release" ]; then
    if [ -d /tmp/debtrixie/rootfs ] && [ -f /tmp/debtrixie/rootfs/etc/os-release ]; then
        RF=/tmp/debtrixie/rootfs
    else
        echo "[deb] pulling Debian trixie-slim rootfs from Docker Hub"
        python3 "$ROOT/tools/pull-debian-rootfs.py" "$RF" trixie-slim || { echo "SKIP: cannot pull Debian rootfs"; exit 0; }
    fi
fi
[ -f "$RF/etc/os-release" ] || { echo "SKIP: no Debian rootfs"; exit 0; }
chmod +x "$RF/bin/"* "$RF/usr/bin/"* 2>/dev/null || true

pass=0; fail=0; failed=""
chk() { # desc expect prog args...
    local desc="$1" expect="$2"; shift 2
    local out; out=$(timeout 15 "$LU" --translate --guest linux --fd-passthrough --rootfs "$RF" "$@" 2>/dev/null | tr -d '\000')
    if printf '%s' "$out" | grep -qF "$expect"; then
        pass=$((pass+1)); echo "[deb]   OK   $desc"
    else
        fail=$((fail+1)); failed="$failed\n  FAIL $desc: got [$(printf '%s' "$out"|head -1)]"
    fi
}
chk "os-release is Debian"      'Debian GNU/Linux 13'  "$RF/bin/cat" /etc/os-release
chk "dynamic dash echo"         'DEBIAN-DASH-OK'       "$RF/bin/dash" -c 'echo DEBIAN-DASH-OK'
chk "dash + rootfs cat"         'VERSION_ID="13"'      "$RF/bin/dash" -c 'cat /etc/os-release | grep VERSION_ID'
chk "dynamic bash"              'DEBIAN-BASH-OK'       "$RF/bin/bash" -c 'echo DEBIAN-BASH-OK'
chk "bash pipeline"             'HELLO'                "$RF/bin/bash" -c 'echo hello | tr a-z A-Z'
chk "sort -r via dynamic"       '321'                  "$RF/bin/bash" -c 'printf "1\n2\n3\n" | sort -r | tr -d "\n"'
chk "ls /etc"                   'os-release'           "$RF/bin/ls" /etc
chk "grep from rootfs"          'Debian'               "$RF/bin/grep" PRETTY_NAME /etc/os-release
chk "redirection write+read"    'DEB-PIPE'             "$RF/bin/dash" -c 'echo DEB-PIPE > /tmp/o; cat /tmp/o'

echo "[deb] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "DISTRO_DEBIAN_FAIL"; exit 1; fi
echo "DISTRO_DEBIAN_PASS (real Debian trixie dynamic userspace on base-linux)"
