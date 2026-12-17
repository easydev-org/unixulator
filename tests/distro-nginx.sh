#!/usr/bin/env bash
# distro-nginx.sh — run a REAL nginx container on base-linux via unixulator:
# Debian trixie rootfs (Docker Hub) + nginx + its shared libs (libssl/libcrypto/
# libpcre2/zlib/libcrypt from Debian packages). Starts nginx (dynamic ELF, its own
# ld.so + glibc), fetches "/" over TCP, asserts the HTTP 200 response.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-nginx"; mkdir -p "$TMP"
echo "[ngx] building unixulator"; cargo build --release

RF="$TMP/rootfs"
if [ ! -x "$RF/usr/sbin/nginx" ]; then
    if [ -x /tmp/debtrixie/rootfs/usr/sbin/nginx ]; then
        RF=/tmp/debtrixie/rootfs
    else
        echo "[ngx] pulling Debian trixie-slim rootfs from Docker Hub"
        python3 "$ROOT/tools/pull-debian-rootfs.py" "$RF" trixie-slim || { echo "SKIP: cannot pull Debian rootfs"; exit 0; }
        # install nginx + deps from Debian pool
        mkdir -p "$TMP/debs"
        for u in \
          pool/main/n/nginx/nginx_1.26.3-3+deb13u10_amd64.deb \
          pool/main/n/nginx/nginx-common_1.26.3-3+deb13u10_all.deb \
          pool/main/o/openssl/libssl3t64_3.5.9-1~deb13u1_amd64.deb \
          pool/main/p/pcre2/libpcre2-8-0_10.46-1~deb13u3_amd64.deb \
          pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb \
          pool/main/libx/libxcrypt/libcrypt1_4.4.38-1_amd64.deb ; do
            ( cd "$TMP/debs" && curl -fsSL "https://deb.debian.org/debian/$u" -O ) 2>/dev/null || true
        done
        for d in "$TMP"/debs/*.deb; do dpkg-deb -x "$d" "$RF" 2>/dev/null || true; done
    fi
fi
[ -x "$RF/usr/sbin/nginx" ] || { echo "SKIP: no nginx in rootfs"; exit 0; }

# nginx needs writable temp dirs + /dev/null inside the rootfs view.
mkdir -p "$RF/tmp/ngx_body" "$RF/tmp/ngx_proxy" "$RF/tmp/ngx_fcgi" "$RF/tmp/ngx_uwsgi" "$RF/tmp/ngx_scgi" 2>/dev/null || true
[ -e "$RF/dev/null" ] || ( mknod "$RF/dev/null" c 1 3 2>/dev/null || touch "$RF/dev/null" )
cat > "$RF/tmp/nginx-test.conf" <<'CONF'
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
  server {
    listen 127.0.0.1:18080;
    location / { return 200 "NGINX-ON-BASE-LINUX-OK\n"; }
  }
}
CONF

pass=0; fail=0
out=$(timeout 10 "$LU" --translate --guest linux --fd-passthrough --rootfs "$RF" \
      "$RF/usr/sbin/nginx" -t -c /tmp/nginx-test.conf 2>&1 | tr -d '\000')
if printf '%s' "$out" | grep -q 'test is successful'; then
    pass=$((pass+1)); echo "[ngx]   OK   nginx -t (config parse via Debian ld.so/glibc)"
else
    fail=$((fail+1)); echo "[ngx]   FAIL nginx -t: $(printf '%s' "$out" | tail -1)"
fi

# Start nginx and fetch "/" from the host (the guest's socket is a real host socket).
rm -f /tmp/nginx-err.log /tmp/nginx.pid
( timeout 12 "$LU" --translate --guest linux --fd-passthrough --rootfs "$RF" \
    "$RF/usr/sbin/nginx" -c /tmp/nginx-test.conf >/dev/null 2>&1 & )
resp=""
for i in 1 2 3 4 5 6; do
    sleep 0.5
    resp=$(timeout 3 python3 - <<'PY' 2>/dev/null
import socket
try:
    s=socket.create_connection(('127.0.0.1',18080),2)
    s.sendall(b'GET / HTTP/1.0\r\nHost: x\r\n\r\n')
    print(s.recv(4096).decode(errors='replace'))
except Exception:
    pass
PY
)
    printf '%s' "$resp" | grep -q 'NGINX-ON-BASE-LINUX-OK' && break
done
if printf '%s' "$resp" | grep -q 'HTTP/1.1 200' && printf '%s' "$resp" | grep -q 'NGINX-ON-BASE-LINUX-OK'; then
    pass=$((pass+1)); echo "[ngx]   OK   nginx serves HTTP 200 (worker_processes 1, master+worker fork)"
else
    fail=$((fail+1)); echo "[ngx]   FAIL nginx HTTP: [$(printf '%s' "$resp" | head -1)] $(tail -1 /tmp/nginx-err.log 2>/dev/null)"
fi
echo "[ngx] pass=$pass fail=$fail"
if [ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]; then echo "DISTRO_NGINX_PASS (real nginx container on base-linux)"; else echo "DISTRO_NGINX_FAIL"; exit 1; fi
