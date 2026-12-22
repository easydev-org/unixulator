# Android ABI gaps — base-linux (W1)

Status of running unmodified Android 35 x86_64 binaries through
`linuxserver` on the base-linux easyrt v2 mechanism emulation
(`tests/run_android_linux.sh`).

## Harness

```
ANDROID_DIR=/root/work/android bash tests/run_android_linux.sh
CUBE_CMD="/system/bin/linker64 /system/bin/toybox uname -a" bash tests/run_android_linux.sh
BINS=bin/getprop EXPECT="^35$" CUBE_CMD="/system/bin/linker64 /system/bin/getprop ro.build.version.sdk" bash tests/run_android_linux.sh
BINS=bin/logcat EXPECT="ring buffer" CUBE_CMD="/system/bin/linker64 /system/bin/logcat -g" bash tests/run_android_linux.sh
```

The test builds `imagefs_rs` (from easy-os-cube, consumer repo), builds
`linuxserver` for `x86_64-unknown-linux-gnu` against easyrt, packs a minimal
Android rootfs with `tools/android_rootfs.py` (linker64 + bionic + recursive
DT_NEEDED closure including the ART/i18n APEX lib dirs; it also runs
`tools/android_props.py` to synthesize `/dev/__properties__` and
`/linkerconfig/ld.config.txt`), embeds all three in `tests/android_launch.rs`
and runs the guest through the same v2 mechanism emulation used by easyos.
`EXPECT` (default `ANDROID_LINKER_OK`) selects the pass marker.

## Results

| binary | result | notes |
|---|---|---|
| `linker64 toybox echo ANDROID_LINKER_OK` | PASS | no linkerconfig warning anymore |
| `linker64 toybox uname/ls/sh` | PASS | |
| `linker64 getprop ro.build.version.sdk` | PASS | synthetic property store: prints `35`; full `getprop` dump lists all build.prop entries |
| `linker64 logcat -g` | PASS | synthetic `/dev/socket/{logd,logdr,logdw}`: ring buffer sizes |
| `linker64 logcat -c` | PASS | logd control protocol "clear" -> success |
| `linker64 servicemanager` | partial | links + runs; stops at `open("/dev/binder")` = ENOENT |
| `linker64 app_process64 --zygote --start-system-server` | running | links and loads the full system library graph (347 files, ~52 MB rootfs); keeps making progress through constructor registration (`__cxa_atexit` → `mremap`/`mprotect`); base-linux traps cost ~0.3 ms/syscall so a full zygote start needs minutes and still lacks `/dev/binder` |

## What is synthesized

* **`/dev/__properties__/`** (`tools/android_props.py`): the real Bionic
  property-store binary format, generated offline from the image's
  `build.prop` + `etc/selinux/plat_property_contexts`:
  * `property_info` — serialized property-context trie (AOSP
    `PropertyInfoAreaHeader` / `TrieNodeInternal` / `PropertyEntry`),
  * `properties_serial` — global serial area,
  * `<context>` — one 128 KiB `prop_area` hybrid trie per SELinux property
    context with all properties belonging to it,
  * `linkerconfig/ld.config.txt` — minimal default namespace config
    (silences the linker warning, allows `/system/lib64`, the runtime/art/i18n
    APEX bionic dirs, `/system/bin`, `/data`, `/linkerconfig`).
* **`/dev/socket/logd`, `logdr`, `logdw`** (`src/logd.rs`): AF_UNIX listeners
  created at server startup; connected sockets carry a `synth` tag so the
  ABI layer answers the logd control protocol (`getLogSize*`, `clear`,
  `getPruneList`, `setPruneList`), returns EOF on log reads and discards log
  writes.

## Gaps fixed (unixulator `andrulator` branch)

| syscall / area | issue | fix |
|---|---|---|
| `mremap` (25) | ENOSYS; Bionic linker CFI `ShadowWrite` mmap/mremap fails and aborts | implemented grow/shrink in place + `MREMAP_MAYMOVE`/`MREMAP_FIXED` moving VMAs **and materialised pages** |
| `rt_tgsigqueueinfo` (297) | ENOSYS; Bionic uses it for thread-directed signals | queue signal on target tid |
| `mprotect` (10) | walked the range page by page O(len/4K); Android linker mprotects multi-GB shadow ranges → multi-minute hang | iterate only materialised pages (`p.pages.range`) |
| `vfs` `OP_READ_AT` | argument words off by one → lazy-loaded `.so` pages were all read from offset 0 | corrected argument shape (leading 0 consumed by the session transport; offset now lands in `words[0]`) |
| fault delivery | Bionic raises SIGILL/SIGBUS/SIGFPE and user SIGSEGV through the same trap | pack signal number + `si_code` into the high bits of fault err; non-page exceptions delivered as fatal process-group signals |
| `stat` (vfs) | `fill_stat_from` wrote `1` into st_gid (offset 32): Bionic's property-store loader (`uid==0 && gid==0`) rejected every area file, so guest `getprop` read an empty store | write st_uid=0 at 28 and st_gid=0 at 32; st_nlink omitted |
| sockets | no `/dev/socket/*` | synthetic logd/logdr/logdw listeners + `synth` tag on UnixSock |

## Gaps fixed (easyrt base-linux, `easy-os-easyrt`)

| issue | fix |
|---|---|
| `CAP_REVOKE` was a no-op and `CAP_DELETE` leaked region fds; every fs RPC leaked a SharedBuffer cap → object table (8192) exhausted after ~8k RPCs → all `OP_READ_AT` failed `EINVAL` | `CAP_REVOKE` → `CAP_DELETE`; delete closes backing fds and clears `LAST_CAP_SLOT` |
| every `REGION_MAP` of a received buffer leaked one mmap (12k mappings, 2.3 GB RSS, stuck in kernel page-table walk) | per-process `memfd → VA` map cache + munmap on delete/revoke |
| `vspace_map`/`vspace_unmap` linear-scanned 32k map entries → quadratic lib loading | free-list + scan hint; `MAX_VMAPS` raised to 64k |
| object/frame/VMAP tables too small for Android | `MAX_OBJ` 8k→128k, backing frames 256 MiB→512 MiB |

## Open gaps (next)

1. **`/dev/binder`** (ring-3 binder driver in linuxserver): servicemanager,
   zygote, system_server, SurfaceFlinger all need it. Implement as an in-server
   endpoint/handle table + ioctl surface (BINDER_WRITE_READ,
   BINDER_SET_CONTEXT_MGR, BINDER_VERSION, mmap of binder buffer area), backed by
   mechanisms (shared memory + futex/eventfd), independent of base-linux/easyos.
2. **`/dev/ashmem` + `memfd` semantics**: ART/SurfaceFlinger allocate shared
   buffers via ashmem ioctls (`ASHMEM_SET_NAME/SIZE/PROT_MASK`) — map onto shm
   objects.
3. **logd full protocol**: `logdr` currently returns EOF; a real reader/stream
   (or a small ring buffer) is only needed for `logcat` text output and logd
   client tests.
4. **`/dev/null` fd 0 reassumption**: after a fatal signal bionic's
   `debuggerd`/`__libc_fatal` expects `/dev/null` at fd 0 when re-execing.
5. **base-linux performance**: each guest syscall trap costs ~0.3 ms; a real
   zygote start issues tens of thousands of syscalls during library
   construction. Options: loosen the `REPLY_RECV_REGS` fast path, or accept
   minutes on base-linux and focus on correctness; easyos traps are cheaper.
6. **`process_vm_readv`/`ptrace`-free unwind**: crash_dump64 not needed unless
   we want tombstone parity.
7. **properties writability**: the generated property store is read-only;
   `__system_property_set` in guest processes would need a writable overlay
   (memfd-backed area) and a property service.

## easyos (QEMU/KVM) verification

`tests/run_android_easyos.sh` builds `imagefs_rs` and `linuxserver` for
`x86_64-unknown-none` (using the `x86_64-unknown-none` rust-std target), packs
the Android rootfs and boots the easyos microkernel under QEMU/KVM with the
launcher as the PVH initrd module. The same Android binaries that pass on
base-linux also pass on easyos:

| binary | result |
|---|---|
| `linker64 toybox echo ANDROID_EASYOS_OK` | PASS |
| `linker64 getprop ro.build.version.sdk` (EXPECT=`^35$`) | PASS (`35`) |
| `linker64 logcat -g` (EXPECT=`ring buffer`) | PASS (ring buffer sizes) |

Prerequisites in the dev container: `rustup target add x86_64-unknown-none`
(or a rust-std package for that target), `qemu-system-x86_64` with KVM, and
the kernel at `easy-os-kernel/build/kernel.elf`. No kernel changes were needed.
