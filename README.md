# unixulator — linuxserver (Ring-3 Linux ABI server for easyos zones)

`linuxserver` is the user-space Linux ABI server that runs inside an easyos
**zone**. It owns all Linux state in ring 3 and drives guest tasks only through
the microkernel's mechanism primitives (no kernel changes, seL4/Genode model):

* processes, threads, address spaces and page tables (Frame objects),
* ELF loading (static and dynamic, ld.so, vDSO, LD_PRELOAD fastlib),
* VFS: pluggable lower layer (`FsSession` served by `imagefs_rs`, or embedded)
  plus an in-memory writable upper overlay, and a synthesized `/proc` / `/dev`,
* syscalls: pipes, epoll, futex, signals, clone/fork/execve/wait4, memfd,
  SCM_RIGHTS, abstract Unix sockets, D-Bus support, futex/eventfd/timerfd,
* desktop ABIs: `/dev/fb0` backed by zone SharedPages, evdev input rings,
  Wayland and X11/Xorg/fbdev support.

The Linux guest binaries and rootfs files come from an OCI/zone image through
`imagefs_rs`; linuxserver never needs a Linux kernel underneath.

## Layout

```
src/main.rs        the server: syscalls, processes, memory, devices, desktop ABI
src/vfs.rs         VFS: dual-layer overlay, FsSession client, /proc synthesis
build.rs           embeds vDSO/fastlib payloads and optional LSRV_* defaults
vdso/              guest vDSO payload (vdso.c reference + prebuilt vdso.bin)
fastlib/           guest LD_PRELOAD fast-path library (fastlib.c + prebuilt .so)
tools/build_payloads.sh   rebuild the payload blobs
.cargo/config.toml target x86_64-unknown-none, easyos image base 0x8000000000
```

## Build

The server is a `no_std` Rust binary for `x86_64-unknown-none`, linking
`easyrt`:

```
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release
```

Build-time configuration (all optional, set as env vars; tests inline-generate
these too):

| env | meaning |
|---|---|
| `LSRV_PROG` | initial guest program path (default `/bin/guest`) |
| `LSRV_ARGV` | path to a NUL-separated argv file |
| `LSRV_CMD` | path to a NUL-separated argv override (container command) |
| `LSRV_FILES` | `guestpath=hostpath;...` embedded rootfs files |
| `LSRV_DIRS` | `;`-separated embedded directories |
| `LSRV_STDIN` | path to initial stdin bytes |
| `LSRV_GUEST_ELF` | path to a static guest ELF to embed |

Runtime (inside a zone) the server can also read its rootfs from an
`imagefs_rs` `FsSession`; lower-layer files are read lazily on demand.

## Consumers

* `easydev-org/easy-os-cube` — the zone runtime (`cube_rs` embeds this binary
  and spawns it per zone alongside `imagefs_rs`; its E2E tests copy
  `src/main.rs`, `src/vfs.rs`, `build.rs`, `vdso/` and `fastlib/` from here,
  overridable with `LSRV_SRC`).
