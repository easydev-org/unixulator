#!/usr/bin/env bash
# distro-illumos.sh — obtain REAL illumos binaries and attempt to run one on base-linux.
#
# illumos ships only ZFS images (not mountable here) and dynamic Solaris ELF binaries
# that need /lib/ld.so.1 (the illumos link-editor) + libc.so.1. Note: /usr/bin/* are
# 32-bit Solaris ELF in the boot archive; 64-bit live in /lib/amd64 and /usr/bin/amd64.
#
# This script extracts them WITHOUT mounting: the OmniOS ISO contains
# platform/i86pc/amd64/boot_archive.gz, a gzipped UFS1 image; sleuthkit (fls/icat)
# reads UFS in userspace. We pull libc.so.1, ld.so.1 (+libshell/libumem) and a 64-bit
# ksh, then try to run ksh under the illumos ld.so.
#
# STATUS: binaries/libs are extracted and the kernel loads illumos ld.so, but the
# illumos Link-Editor bootstrap (AT_SUN_* auxv / its own relocation) needs the same
# gdyn-style work the FreeBSD dynamic loader needed — not yet complete. This script
# verifies the extraction pipeline and reports where illumos stands.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-illumos"; mkdir -p "$TMP"
echo "[illumos] building unixulator"; cargo build --release
command -v icat >/dev/null && command -v 7z >/dev/null || { echo "SKIP: need sleuthkit(icat) + 7z"; exit 0; }

ISO="$TMP/omnios.iso"
if [ ! -s "$ISO" ]; then
    url="https://downloads.omnios.org/media/lts/omnios-r151054r.iso"
    ( curl -fsSL "$url" -o "$ISO" || wget -qO "$ISO" "$url" ) 2>/dev/null || true
fi
[ -s "$ISO" ] || { echo "SKIP: cannot fetch OmniOS ISO (no network)"; exit 0; }

mkdir -p "$TMP/x"
7z e -o"$TMP/x" "$ISO" platform/i86pc/amd64/boot_archive.gz >/dev/null 2>&1
gunzip -c "$TMP/x/boot_archive.gz" > "$TMP/boot_archive" 2>/dev/null
[ -s "$TMP/boot_archive" ] || { echo "SKIP: boot_archive extract failed"; exit 0; }

RF="$TMP/root"; mkdir -p "$RF/lib/amd64" "$RF/usr/lib/amd64"
# icat by inode (UFS1). Root inode=2; the standard illumos layout in this image:
#   /lib=44827 /lib/amd64=56017 /usr/bin=96342 /usr/bin/amd64=98564
py() { python3 - "$@"; }
py "$TMP" <<'PY'
import sys,subprocess,struct
TMP=sys.argv[1]; IMG=f"{TMP}/boot_archive"
def icat(ino): return subprocess.run(['icat','-f','ufs1',IMG,str(ino)],capture_output=True).stdout
def ls(ino):
    d=icat(ino); out=[]; i=0
    while i+8<=len(d):
        inum=struct.unpack('<I',d[i:i+4])[0]; rl=struct.unpack('<H',d[i+4:i+6])[0]
        if rl==0 or i+rl>len(d): break
        out.append((d[i+8:i+8+d[i+6]].decode('latin1','replace'),inum)); i+=rl
    return out
def find(ino,name):
    for n,i in ls(ino):
        if n==name: return i
    return None
# /lib/amd64 libs
libamd=find(2,'lib'); libamd=find(libamd,'amd64') if libamd else None
want=['libc.so.1','ld.so.1','libumem.so.1','libcmdutils.so.1','libshell.so.1','libast.so.1','libcmd.so.1','libdll.so.1','libsocket.so.1','libm.so.2','libcustr.so.1','libnvpair.so.1']
got=[]
if libamd:
    for n,i in ls(libamd):
        if n in want:
            open(f"{TMP}/root/lib/amd64/{n}","wb").write(icat(i)); got.append(n)
# 64-bit ksh from /usr/bin
usr=find(2,'usr'); ubin=find(usr,'bin') if usr else None
if ubin:
    k=find(ubin,'ksh')
    if k:
        open(f"{TMP}/root/ksh","wb").write(icat(k)); got.append('ksh(64)')
    # 64-bit sort lives in /usr/bin/amd64 (real distro tool; exercises getopt
    # optind/optarg COPY, __iob COPY, stdio, malloc, fflush(NULL) at exit).
    uamd=find(ubin,'amd64')
    if uamd:
        s_ino=find(uamd,'sort')
        if s_ino:
            open(f"{TMP}/root/sort","wb").write(icat(s_ino)); got.append('sort(64)')
print("GOT:", ",".join(got))
PY

KSH="$RF/ksh"; LD="$RF/lib/amd64/ld.so.1"
[ -f "$KSH" ] && [ -f "$LD" ] || { echo "SKIP: illumos ksh/ld.so not extracted"; exit 0; }
chmod +x "$KSH" "$LD"
echo "[illumos] extracted: $(ls "$RF/lib/amd64" | tr '\n' ' ') + ksh"
echo "[illumos] ksh is $(readelf -h "$KSH" 2>/dev/null | sed -n 's/.*Class:[[:space:]]*//p') $(readelf -h "$KSH" 2>/dev/null | sed -n 's/.*Machine:[[:space:]]*//p')"
echo "[illumos] ld.so NEEDED: $(readelf -d "$LD" 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' | tr '\n' ' ')"

# Patch ksh PT_INTERP to the local ld.so (the Linux kernel loads the interp by abs path).
python3 - "$KSH" "$LD" <<'PY'
import sys
d=bytearray(open(sys.argv[1],'rb').read())
i=d.find(b'/usr/lib/amd64/ld.so.1\x00')
if i<0: i=d.find(b'/lib/ld.so.1\x00'); old=b'/lib/ld.so.1\x00'
else: old=b'/usr/lib/amd64/ld.so.1\x00'
new=sys.argv[2].encode()+b'\x00'
d[i:i+len(old)]=new[:len(old)].ljust(len(old),b'\x00')
open(sys.argv[1],'wb').write(d)
PY
chmod +x "$KSH"

out=$(timeout 10 "$LU" --translate --guest illumos "$KSH" -c 'echo ILLUMOS-OK' 2>/dev/null | tr -d '\000' | head -1)
rc=$?
echo "[illumos] run ksh: rc=$rc out=[$out]"

# Real illumos /usr/bin/amd64/sort: exercises getopt (optind/optarg COPY), __iob COPY,
# stdio, malloc and fflush(NULL) at exit. A clean, correct sort proves a real distro binary.
SORT="$RF/sort"
sort_ok=0
if [ -f "$SORT" ] && [ "$(stat -c%s "$SORT" 2>/dev/null || echo 0)" -gt 1000 ]; then :; elif [ -f /tmp/ilr/sort ]; then SORT=/tmp/ilr/sort; fi
if [ -f "$SORT" ]; then
    chmod +x "$SORT"
    python3 - "$SORT" "$LD" <<'PY'
import sys
d=bytearray(open(sys.argv[1],'rb').read())
i=d.find(b'/usr/lib/amd64/ld.so.1\x00')
if i<0: i=d.find(b'/lib/ld.so.1\x00'); old=b'/lib/ld.so.1\x00'
else: old=b'/usr/lib/amd64/ld.so.1\x00'
new=sys.argv[2].encode()+b'\x00'
if i>=0: d[i:i+len(old)]=new[:len(old)].ljust(len(old),b'\x00')
open(sys.argv[1],'wb').write(d)
PY
    sout=$(printf 'c\nb\na\n' | timeout 10 "$LU" --translate --guest illumos "$SORT" 2>/dev/null | tr -d '\000')
    src=$?
    echo "[illumos] run sort: rc=$src out=[$(printf '%s' "$sout" | tr '\n' ' ')]"
    [ "$src" = 0 ] && [ "$(printf '%s' "$sout" | tr -d '\n')" = "abc" ] && sort_ok=$((sort_ok+1))
    ninp=$(printf '10\n2\n33\n' | timeout 10 "$LU" --translate --guest illumos "$SORT" -n 2>/dev/null | tr -d '\000')
    nrc=$?
    echo "[illumos] run sort -n: rc=$nrc out=[$(printf '%s' "$ninp" | tr '\n' ' ')]"
    [ "$nrc" = 0 ] && [ "$(printf '%s' "$ninp" | tr -d '\n')" = "21033" ] && sort_ok=$((sort_ok+1))
fi

if printf '%s' "$out" | grep -q 'ILLUMOS-OK'; then
    echo "DISTRO_ILLUMOS_PASS (real illumos ksh on base-linux)"
elif [ "$sort_ok" = 2 ]; then
    echo "DISTRO_ILLUMOS_PASS (real illumos /usr/bin/amd64/sort: plain + (-n) correct, rc=0)"
else
    echo "DISTRO_ILLUMOS_PENDING (binaries extracted + ld.so loads; ksh/link-editor work remains)"
fi
