#!/usr/bin/env bash
# easyos-nginx.sh — run a REAL nginx container on the easyos backend:
# the supervisor embeds Debian trixie's ld.so + nginx + its shared libraries
# (libc, libssl, libcrypto, libpcre2, zlib, libcrypt) and nginx's config in the
# in-memory rootfs. nginx is a dynamic ELF: the kernel loads ld.so (ET_DYN), ld.so
# opens the libs through the supervisor (openat/read/mmap -> SUP_MMAP + SyscallFill),
# resolves symbols, then nginx parses its config (`nginx -t`) and starts.
# Success = "test is successful": Debian ld.so/glibc + libssl/libcrypto/libpcre2/
# zlib/zstd/libcrypt all resolved and relocated, nginx parsed its config AND opened
# its listening socket through the supervisor-hosted smoltcp/virtio-net stack.
#
# Requires: EASY_KERNEL (reconciled kernel), EASYRT_DIR, DEB_ROOTFS (Debian trixie
# rootfs with nginx installed), qemu+KVM.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
DEB_ROOTFS="${DEB_ROOTFS:-/tmp/debtrixie/rootfs}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-nginx"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
NGX="$DEB_ROOTFS/usr/sbin/nginx"
LIBC="$DEB_ROOTFS/lib/x86_64-linux-gnu/libc.so.6"
LDSO="$DEB_ROOTFS/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
for f in "$NGX" "$LIBC" "$LDSO"; do [ -f "$f" ] || { echo "SKIP: missing $f"; exit 0; }; done
LIBS=()
for l in libssl.so.3 libcrypto.so.3 libpcre2-8.so.0 libz.so.1 libzstd.so.1 libcrypt.so.1; do
    p=$(find "$DEB_ROOTFS" -name "$l" 2>/dev/null | head -1)
    [ -n "$p" ] && LIBS+=("$p")
done

echo "[eos-ngx] assembling easyos backend with Debian ld.so + nginx + libs"
cp "$ROOT/src/backend/easyos_no_std.rs" "$WORK/src/main.rs"
cat > "$WORK/Cargo.toml" <<CEOF
[package]
name="eznginx"
version="0.1.0"
edition="2021"
[[bin]]
name="eznginx"
path="src/main.rs"
[dependencies]
easyrt={path="$EASYRT_DIR"}
unixulator={path="$ROOT",default-features=false}
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp.git", tag = "v0.11.0", default-features = false, features = ["medium-ethernet","proto-ipv4","socket-tcp","socket-udp","socket-icmp"] }

[profile.release]
opt-level=2
CEOF
cat > "$WORK/.cargo/config.toml" <<'CEOF'
[target.x86_64-unknown-none]
rustflags=["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
CEOF
cat > "$WORK/build.rs" <<'CEOF'
use std::io::Write;
fn emit(f: &mut std::fs::File, name: &str, bytes: &[u8]) {
    writeln!(f, "pub static {}: &[u8] = &[{}];", name, bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
}
fn main(){
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/easyos_embed.rs", out)).unwrap();
    let ldso = std::fs::read(std::env::var("LD_SO").unwrap()).unwrap();
    emit(&mut f, "GUEST", &ldso);
    emit(&mut f, "OS_RELEASE", b"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n");
    writeln!(f, "pub static GUEST_ABI: &str = \"linux\";").unwrap();
    writeln!(f, "pub static GUEST_USE_CF: bool = false;").unwrap();
    let argv = b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\0--library-path\0/lib/x86_64-linux-gnu\0/usr/sbin/nginx\0-t\0-c\0/tmp/nginx-test.conf\0";
    writeln!(f, "pub static GUEST_ARGV: &[u8] = &[{}];", argv.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    writeln!(f, "pub static GUEST_STDIN: &[u8] = &[];").unwrap();
    writeln!(f, "pub static CAT_BIN: &[u8] = &[];").unwrap();
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut add = |p: &str, fpath: &str| {
        if let Ok(d) = std::fs::read(fpath) { entries.push((p.as_bytes().to_vec(), d)); }
    };
    add("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", &std::env::var("LD_SO").unwrap());
    add("/lib/x86_64-linux-gnu/libc.so.6", &std::env::var("LIBC_SO").unwrap());
    add("/usr/sbin/nginx", &std::env::var("NGX_ELF").unwrap());
    for spec in std::env::var("EXTRA_LIBS").unwrap_or_default().split(';') {
        if let Some((name, path)) = spec.split_once('=') { add(name, path); }
    }
    add("/tmp/nginx-test.conf", &std::env::var("NGX_CONF").unwrap());
    add("/etc/passwd", &std::env::var("PASSWD").unwrap());
    add("/etc/group", &std::env::var("GROUP").unwrap());
    let fmt = |p: &[u8], d: &[u8]| format!("(&[{}], &[{}])",
        p.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","),
        d.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","));
    let parts: Vec<String> = entries.iter().map(|(p,d)| fmt(p,d)).collect();
    writeln!(f, "pub static EXTRA_FILES: &[(&[u8], &[u8])] = &[{}];", parts.join(", ")).unwrap();
}
CEOF
cat > "$WORK/nginx-test.conf" <<'CONF'
worker_processes 1;
error_log /tmp/nginx-err.log info;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path /tmp/ngx_body;
  proxy_temp_path /tmp/ngx_proxy;
  fastcgi_temp_path /tmp/ngx_fcgi;
  uwsgi_temp_path /tmp/ngx_uwsgi;
  scgi_temp_path /tmp/ngx_scgi;
  server { listen 127.0.0.1:18080; location / { return 200 "NGINX-ON-EASYOS-OK\n"; } }
}
CONF
cat > "$WORK/nginx-serve.conf" <<'CONF'
worker_processes 1;
error_log /tmp/nginx-err.log info;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path /tmp/ngx_body;
  proxy_temp_path /tmp/ngx_proxy;
  fastcgi_temp_path /tmp/ngx_fcgi;
  uwsgi_temp_path /tmp/ngx_uwsgi;
  scgi_temp_path /tmp/ngx_scgi;
  server { listen 0.0.0.0:18080; location / { return 200 "NGINX-ON-EASYOS-SERVING\n"; } }
}
CONF
EXTRA=""
for p in "${LIBS[@]}"; do
    case "$p" in
      *libssl.so.3) n=libssl.so.3;; *libcrypto.so.3) n=libcrypto.so.3;; *libpcre2-8.so.0) n=libpcre2-8.so.0;;
      *libz.so.1) n=libz.so.1;; *libzstd.so.1) n=libzstd.so.1;; *libcrypt.so.1) n=libcrypt.so.1;; *) n=$(basename "$p");;
    esac
    EXTRA="$EXTRA/lib/x86_64-linux-gnu/$n=$p;"
done
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n' > "$WORK/passwd"
printf 'root:x:0:\nnogroup:x:65534:\n' > "$WORK/group"
( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH" LD_SO="$LDSO" LIBC_SO="$LIBC" NGX_ELF="$NGX" NGX_CONF="$WORK/nginx-test.conf" PASSWD="$WORK/passwd" GROUP="$WORK/group" EXTRA_LIBS="$EXTRA"; cargo build --release --target x86_64-unknown-none ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF="$WORK/target/x86_64-unknown-none/release/eznginx"
[ -f "$ELF" ] || { echo "FAIL: build"; exit 1; }
echo "[eos-ngx] booting kernel + backend: nginx -t via Debian ld.so/glibc"
LOG="$WORK/serial.log"
timeout 40 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
    -nographic -no-reboot -global virtio-mmio.force-legacy=false \
    -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
    -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'test is successful|syntax is ok|emerg|error while|not found|#PF|#GP' | head -6
if ! tr -d '\000' < "$LOG" | grep -q 'test is successful'; then
    echo "EASYOS_NGINX_FAIL (nginx -t)"; exit 1
fi

# Second build: serving mode (daemon off), hostfwd 127.0.0.1:18081 -> guest :18080.
# The embedded argv runs nginx in the foreground so the guest stays alive and the
# master forks a worker that accepts on the supervisor-hosted smoltcp socket.
python3 - "$WORK/build.rs" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("/usr/sbin/nginx\\0-t\\0-c\\0/tmp/nginx-test.conf\\0",
              "/usr/sbin/nginx\\0-g\\0daemon off;\\0-c\\0/tmp/nginx-serve.conf\\0")
s = s.replace('add("/tmp/nginx-test.conf",', 'add("/tmp/nginx-serve.conf",')
open(p, "w").write(s)
PYEOF
( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH" LD_SO="$LDSO" LIBC_SO="$LIBC" NGX_ELF="$NGX" NGX_CONF="$WORK/nginx-serve.conf" PASSWD="$WORK/passwd" GROUP="$WORK/group" EXTRA_LIBS="$EXTRA"; cargo build --release --target x86_64-unknown-none ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF2="$WORK/target/x86_64-unknown-none/release/eznginx"
[ -f "$ELF2" ] || { echo "FAIL: build serve"; exit 1; }
echo "[eos-ngx] booting kernel + backend: nginx daemon off, fetching HTTP via hostfwd"
LOG2="$WORK/serial-serve.log"
timeout 30 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
    -nographic -no-reboot -global virtio-mmio.force-legacy=false \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:18081-:18080 \
    -device virtio-net-device,netdev=n0 \
    -kernel "$KERNEL" -initrd "$ELF2" > "$LOG2" 2>&1 &
QP=$!
RESP=""
python3 - <<'PYEOF'
import socket, time
buf = b""
for _ in range(20):
    try:
        s = socket.create_connection(("127.0.0.1", 18081), 2); break
    except Exception:
        time.sleep(0.5)
else:
    print("EASYOS_NGINX_HTTP_FAIL (connect)"); raise SystemExit(1)
s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
s.settimeout(6)
try:
    while True:
        d = s.recv(4096)
        if not d: break
        buf += d
        if b"NGINX-ON-EASYOS-SERVING" in buf: break
except Exception:
    pass
print("HTTP_RESPONSE:", buf.decode(errors="replace").split("\r\n\r\n")[0].replace("\r\n", " | "))
if b"HTTP/1.1 200" not in buf or b"NGINX-ON-EASYOS-SERVING" not in buf:
    raise SystemExit(1)
PYEOF
RC=$?
kill $QP 2>/dev/null || true
wait $QP 2>/dev/null || true
if [ "$RC" -eq 0 ]; then
    echo "EASYOS_NGINX_PASS (real nginx dynamic binary + Debian glibc + fork worker + HTTP 200 via supervisor smoltcp/virtio-net on easyos)"
else
    echo "EASYOS_NGINX_FAIL (HTTP serving)"; exit 1
fi
