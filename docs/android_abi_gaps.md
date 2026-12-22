# Android ABI gaps — base-linux (W1)

Status of running unmodified Android 35 x86_64 binaries through
`linuxserver` on the base-linux easyrt v2 mechanism emulation
(`tests/run_android_linux.sh`).

## Harness

```
ANDROID_DIR=/root/work/android bash tests/run_android_linux.sh
CUBE_CMD="/system/bin/linker64 /system/bin/toybox uname -a" bash tests/run_android_linux.sh
BINS=bin/logcat CUBE_CMD="/system/bin/linker64 /system/bin/logcat -g" bash tests/run_android_linux.sh
```

The test builds `imagefs_rs` (from easy-os-cube, consumer repo), builds
`linuxserver` for `x86_64-unknown-linux-gnu` against easyrt, packs a minimal
Android rootfs with `tools/android_rootfs.py` (linker64 + bionic + recursive
DT_NEEDED closure), embeds all three in `tests/android_launch.rs` and runs the
guest through the same v2 mechanism emulation used by easyos.

## Results

| binary | result | notes |
|---|---|---|
| `linker64 toybox echo ANDROID_LINKER_OK` | PASS | linker warning about `/linkerconfig/ld.config.txt` only |
| `linker64 toybox uname -a` | PASS | `Linux easyos 6.1.0 #1 SMP x86_64 Toybox` |
| `linker64 toybox ls /system/bin` | PASS | rootfs VFS visible to Bionic |
| `linker64 sh -c echo ...` | PASS | `/system/bin/sh` (toybox ash) runs |
| `linker64 logcat -g` | partial | links + runs; needs logd socket/buffers (`/dev/socket/logd`) and `/dev/__properties__` |
| `linker64 servicemanager` | partial | links + runs; Bionic CFI shadow setup needed `mremap`; stops at `open("/dev/binder")` = ENOENT |
| `linker64 app_process64` (zygote) | not yet | blocked on `/dev/binder`, `/dev/ashmem`, ART property/socket setup |

## Gaps fixed (unixulator `andrulator` branch)

| syscall | issue | fix |
|---|---|---|
| `mremap` (25) | ENOSYS; Bionic linker CFI `ShadowWrite` mmap/mremap fails and aborts | implemented grow/shrink in place + `MREMAP_MAYMOVE`/`MREMAP_FIXED` move of VMAs |
| `rt_tgsigqueueinfo` (297) | ENOSYS; Bionic uses it for thread-directed signals | queue signal on target tid |

## Open gaps (next)

1. **`/dev/binder`** (ring-3 binder driver in linuxserver): servicemanager,
   zygote, system_server, SurfaceFlinger all need it. Implement as an in-server
   endpoint/handle table + ioctl surface (BINDER_WRITE_READ,
   BINDER_SET_CONTEXT_MGR, BINDER_VERSION, mmap of binder buffer area), backed by
   mechanisms (shared memory + futex/eventfd), independent of base-linux/easyos.
2. **`/dev/ashmem` + `memfd` semantics**: ART/SurfaceFlinger allocate shared
   buffers via ashmem ioctls (`ASHMEM_SET_NAME/SIZE/PROT_MASK`) — map onto shm
   objects.
3. **`/dev/__properties__` / property service** (`libc` `__system_property_get`):
   bionic reads the property area from `/dev/__properties__/properties_serial`
   and per-context files; synthesize a small read-only property store from
   `build.prop`/`default.prop`.
4. **logd/logcat**: synthesize `/dev/socket/logd` (and `logdr`/`logdw`) or at
   least the `LOG_GET_READABLE_SIZES` path so logcat and liblog connect.
5. **`/linkerconfig/ld.config.txt`**: emit a minimal config (or provide the
   generated one) to silence the warning and control namespace search paths
   (`/system/lib64`, `/apex/com.android.runtime/lib64/bionic`, vendor/product).
6. **`/dev/null` fd 0 reassumption**: after a fatal signal bionic's
   `debuggerd`/`__libc_fatal` expects `/dev/null` at fd 0 when re-execing; our
   fd table should keep 0/1/2 sane across exec/fork (check `close_all_fds`).
7. **`process_vm_readv`/`ptrace`-free unwind**: crash_dump64 not needed unless
   we want tombstone parity.
