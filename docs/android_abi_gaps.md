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
| `linker64 servicemanager` | PASS (context manager) | opens `/dev/binder`, `BINDER_VERSION`=8, `SET_CONTEXT_MGR` accepted, `servicemanager.ready=true` written, enters binder looper |
| `linker64 /system/bin/btest` (forks+execs servicemanager, `getService("manager")`) | PASS | `BC_TRANSACTION` → servicemanager → `BR_REPLY` with `Status::ok` and `BINDER_TYPE_HANDLE` handle=1 |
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

## Ring-3 services implemented (unixulator `andrulator`)

### `/dev/binder` (`src/binder.rs`)
* ioctls: `BINDER_VERSION` (8), `BINDER_SET_MAX_THREADS`,
  `BINDER_SET_CONTEXT_MGR` / `_EXT`, `BINDER_WRITE_READ`, `BINDER_THREAD_EXIT`,
  `BINDER_ENABLE_ONEWAY_SPAM_DETECTION`, freeze/extended-error stubs.
* BC commands: `BC_TRANSACTION[_SG]`, `BC_REPLY[_SG]`, `BC_FREE_BUFFER`,
  refcounts (`BC_INCREFS/ACQUIRE/RELEASE/DECREFS`), looper enter/exit,
  death notifications.
* BR returns: `BR_TRANSACTION`, `BR_REPLY`, `BR_TRANSACTION_COMPLETE`,
  `BR_DEAD_REPLY`, `BR_FAILED_REPLY`, `BR_DEAD_BINDER`,
  `BR_CLEAR_DEATH_NOTIFICATION_DONE`.
* Per-proc handle/node tables, `flat_binder_object` translation
  (binder↔handle, fd passing between procs), per-proc mmap transaction area
  with alloc/free, blocking read parks via `pending_binder` (Reply cap) and is
  woken when work is queued; a replay after parking skips the already-consumed
  write side.
* Context-manager node is handle 0; `servicemanager` registers and answers
  `getService("manager")` with a handle.

### `/dev/socket/property_service` + writable property store (`src/prop.rs`)
* Bionic `__system_property_set()` v2 (`PROP_MSG_SETPROP2`) and v1
  (`PROP_MSG_SETPROP`) protocols on the synthesised socket.
* Updates the mmap'd `prop_area` binary in the VFS (hybrid trie/binary tree
  write, value-length serial bump) and bumps `properties_serial`; already
  materialised pages of those files are invalidated in every process so the
  next read faults in the new value.

### `/dev/kmsg` + `/dev/socket/kmsgd`
* `KernelLogger` writes are echoed to the server console for bring-up.

### `/sys/fs/selinux` (permissive synth)
* `status` (mmapped one-page `selinux_status_page`), `enforce=0`, `policyvers`,
  `mls`, `checkreqprot`, `deny_unknown`, `policy`, `class/<name>/{index,perms/*}`
  with permission indices <= 32 (libselinux `MAXVECTORS`), and
  `access` device returning an all-allowed `av_decision`.
* `/proc/filesystems` lists selinuxfs and `/proc/mounts` mounts it at
  `/sys/fs/selinux`; `/proc/self/attr/current` returns `u:object_r:init:s0`.

## Open gaps (next)

1. **`/dev/ashmem` + `memfd` semantics**: ART/SurfaceFlinger allocate shared
   buffers via ashmem ioctls (`ASHMEM_SET_NAME/SIZE/PROT_MASK`) — map onto shm
   objects.
2. **binder extras**: `BC_*` oneway spam/freeze notifications, `BR_INCREFS/`
   `BR_ACQUIRE/BR_RELEASE/BR_DECREFS` node-ref protocol to owners (libbinder
   tolerates their absence), flat `BINDER_TYPE_FDA`/`PTR` objects, large
   transaction buffer sizes.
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
7. **zygote + system_server bring-up**: with binder/property/SELinux in place,
   next is running `app_process64 --zygote` (needs `/dev/ashmem` and a few
   ART syscalls) and then `system_server`.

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
