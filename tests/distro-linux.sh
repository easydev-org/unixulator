#!/usr/bin/env bash
# distro-linux.sh — prove unixulator runs a real Linux DISTRIBUTION's userspace
# (Alpine) from its rootfs, using a USERSPACE rootfs view (--rootfs), with NO
# kernel chroot / namespaces / mount. unixulator re-roots absolute paths in the
# translator itself.
#
# The guest is a static busybox (no PT_INTERP, so the host kernel can execve it);
# every file op it makes (/etc/os-release, /etc/passwd, ls /etc, …) is served by
# unixulator from the Alpine rootfs tree.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-distro"; mkdir -p "$TMP"
echo "[dist] building unixulator"; cargo build --release

# Fetch Alpine minirootfs (cached) and a static busybox (cached).
RF="$TMP/alpine-rootfs"
if [ ! -d "$RF" ]; then
    url="https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz"
    ( mkdir -p "$RF" && cd "$TMP" && (curl -fsSL "$url" -o alpine.tgz || wget -qO alpine.tgz "$url") && tar xzf alpine.tgz -C "$RF" ) \
        || { echo "SKIP: cannot fetch Alpine rootfs (no network)"; exit 0; }
fi
BB="$TMP/busybox-static"
if [ ! -x "$BB" ]; then
    ( curl -fsSL "https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox" -o "$BB" \
      || wget -qO "$BB" "https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox" ) || true
    chmod +x "$BB" 2>/dev/null
fi
[ -x "$BB" ] || { echo "SKIP: no static busybox"; exit 0; }
[ -f "$RF/etc/os-release" ] || { echo "SKIP: no Alpine rootfs"; exit 0; }

pass=0; fail=0; failed=""
chk() { # desc  expect  args...
    local desc="$1" expect="$2"; shift 2
    local out; out=$(timeout 15 "$LU" --translate --guest linux --fd-passthrough --rootfs "$RF" "$BB" "$@" 2>/dev/null | tr -d '\000')
    if printf '%s' "$out" | grep -q "$expect"; then
        pass=$((pass+1)); echo "[dist]   OK   $desc"
    else
        fail=$((fail+1)); failed="$failed\n  FAIL $desc: got [$(printf '%s' "$out"|head -1)]"
    fi
}

# The rootfs view must come from Alpine, not the host /.
chk "os-release is Alpine"        'ID=alpine'        cat /etc/os-release
chk "alpine-release version"      '3.20'             cat /etc/alpine-release
chk "passwd from rootfs"          'root:x:0:0'       cat /etc/passwd
chk "ls /etc lists alpine files"  'alpine-release'   ls /etc
chk "ls /bin lists alpine bin"    'busybox'          ls /bin
chk "echo works"                  'DISTRO-OK'        echo DISTRO-OK
chk "shell pipeline (fork/exec)"  'HELLO'            sh -c 'echo hello | tr a-z A-Z'
chk "pipe+sort"                   '321'              sh -c 'seq 3 | sort -r | tr -d "\n"'
chk "redirection write+read"      'PIPED-DATA'       sh -c 'echo PIPED-DATA > /tmp/o; cat /tmp/o'
chk "package-style tar roundtrip" 'pkgfile.txt'      sh -c 'echo x > /tmp/pkgfile.txt; tar cf /tmp/p.tar /tmp/pkgfile.txt; tar tf /tmp/p.tar' 

echo "[dist] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "DISTRO_LINUX_FAIL"; exit 1; fi
echo "DISTRO_LINUX_PASS"
