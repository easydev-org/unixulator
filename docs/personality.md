# Personalities and future Unix lators

A **lator** is deployed as a **server binary** (like `linuxserver`), started by
`init` from a manifest — not as a library crate other projects link.

## Layers

```
easy-abirt (coreland)      ABI-neutral mechanism: address spaces, frames, TCBs,
                           fault loop, syscall delegate, notification timer,
                           HandleTable, WaitQueue, FaultPolicy, Personality,
                           EventLoop. No Unix concepts.
ux-unix (this repo)        Unix/POSIX semantics shared by Unix-family lators:
                           FdTable, SignalState, Unix paths, parameterized
                           struct stat layout. Composable modules.
lator (server binary)      One ABI: syscall table, struct layouts, wait backend
                           (epoll / kqueue / event ports), interpreter path,
                           /proc, devices, graphics.
```

Linux is implemented directly in this repository as `linuxserver`
(`src/main.rs`, `src/abi.rs`, `src/vfs_mod.rs`, `src/drm_virt.rs`,
`crates/abi-layout`). There is no `ux-linux` crate: the server *is* the Linux
personality.

## Future lators

FreeBSD and illumos would each become their own server binary in their own
repository (for example `freebsdserver` / `illumosserver`), depending on
`easy-abirt` + `ux-unix`, with their own:

* syscall table and return convention (FreeBSD/illumos: `CF` carry + errno);
* struct layouts (`stat`, `dirent`, `sigaction`, `kevent`, ...);
* wait backend (`kqueue`/`kevent`, `event ports`) implementing
  `easy_abirt::WaitBackend`;
* interpreter path (`/libexec/ld-elf.so.1`, `/lib/amd64/ld.so.1`);
* `/proc` / `sysctl` / zones.

Windows (windulator) does not depend on `ux-unix`; it implements
`easy_abirt::Personality` directly and uses the generic primitives
(`HandleTable`, `WaitSet`, `Vma.committed`/`VMA_GUARD`, `TlsReg::Gs`).

This repository intentionally contains no `ux-freebsd` / `ux-illumos` crates:
placeholders for unimplemented lators do not belong in the workspace.

## P3-5：第二个 lator 验证（freebsd-lator）

`crates/freebsd-lator` 是第二个 lator 的最小实现（`freebsdserver` 二进制），
用来验证 `easy-abirt` + `ux-unix` 的分层对非 Linux 人格同样可用：

- 依赖：`ux-unix`（fd/signal/path/layout）、`easy-abirt`（`Personality` /
  `Outcome` / `FaultEvent`）、`easy-svc`（session/manifest）、`easyrt`、`easy-alloc`；
- `FreeBsdPersonality` 实现 `easy_abirt::Personality`（`State = Vec<FbProc>`），
  syscall 表是 FreeBSD 号（EXIT=1, READ=3, WRITE=4, OPEN=5, CLOSE=6, GETPID=20）；
- 复用 `ux_unix::fd::FdTable`（最低空闲 fd、dup2、cloexec）、`SignalState`、
  `path::norm_path`、参数化 `layout::write_stat`（提供 FreeBSD 13 x86_64 的
  `StatLayout` 偏移，而不是 Linux 的）；
- `freebsdserver` 在启动时跑自检并打印 `FREEBSD_LATOR_OK`，然后进入
  `easy_svc::session` 服务循环（OP_PING / OP_SELFTEST）。

QEMU 验证：`tmp/freebsd_smoke.sh`（coreland 基础服务 + freebsdserver，
`FREEBSD_LATOR_PASS`）。Linux 专属策略（syscall 表、epoll、/proc、DRM、结构布局）
仍留在 `linuxserver`；FreeBSD 专属策略（kqueue、jail、BSD 布局）将来放在这个
crate 里，不污染 `ux-unix`/`easy-abirt`。
