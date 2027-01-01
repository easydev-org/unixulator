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
