# Develop.md — easy-os 桌面 zone 重构（unixulator / easy-os-cube）

最后更新：2026-12-29（写给 unixulator / easy-os-cube 仓库与分支的开发者）

---

## 0. 一句话现状

**24 个 Arch 桌面里 xfce / sway（Wayland）/ xfce+vfsd 已验证 PASS 并截到真实 1024x768 桌面图**；
`easy-os-cube`（cube_rs/cubectl/zonecomp）已切到 coreland 机制服务（easy-svc / easy-alloc / displayd / init 动态 spawn / netstack / virtio-rng / vfsd）；
`unixulator`（linuxserver）已完成大部分 `easyrt::safe` 迁移与性能修复，但 **vfs.rs 自带的 upper overlay 还没退役**（等 coreland 新机制 / 自己接 OP_SYMLINK 等）；
**enlightenment 仍停在 EIO Init（efreetd 超时）**，**cinnamon-wayland 仍未 PASS**，24 桌面批量跑未做。
性能问题仍有 kernel issue **#40 开着**（Frame cap finalise 是 O(total caps)）。

---

## 1. 我管理的仓库与状态（全部已推送到 GitHub `origin/main`，工作树干净）

| 仓库 | 路径 | 本地 = 远端 HEAD | 说明 |
|---|---|---|---|
| **unixulator** | `/disks/work/unixulator` | `d4a9329` | `linuxserver`：ring-3 Linux 兼容层（syscall 拦截 + VFS + 进程/futex/pipe/socket 模拟）。**我负责的仓库** |
| **easy-os-cube** | `/disks/work/easy-os-cube` | `8d41f72` | `cube_rs`（控制面/编排）、`cubectl`、`desktop_rs/zonecomp`（displayd 策略客户端）、`tests/` 测试辅助（x11_launcher、desk_launch、desk_check、wlscreencopy、fake_logind、fake_session、fake_udisks2、arch_trim.py 等）。**我负责的仓库** |
| easy-os-coreland | `/disks/work/easy-os-coreland` | `354bea8` | **只读参考/本地编译依赖，不要提交**。问题通过 issue 提给上游（SilverMelon233 修） |
| easy-os-kernel | `/disks/work/easy-os-kernel` | `1da01e3` | 同上，不要提交 |

- 提交身份：`git -c user.name=easyos -c user.email=easyos@localhost commit`（两个仓库历史里都是这个作者）。
- 推送必须走代理：`export https_proxy=http://mihomo.infra.svc.cluster.local:7890 http_proxy=http://mihomo.infra.svc.cluster.local:7890`；remote 里带 token（`git remote get-url origin` 可见，`/tmp/opencode/check_issues.py` 会解析它调 GitHub API）。
- 容器内 **不 apt 安装**；用真实发行版二进制；rootfs 不压缩；跳过 cube 5-zone 回归；所有运行目录在 `/disks/work/uxa`（不要用 `/tmp` 存大文件，ephemeral-storage 很小）。
- 构建命令：
  - unixulator：`cd /disks/work/unixulator && PATH=/disks/work/rust/bin:$PATH CARGO_HOME=/disks/work/.cargo cargo build --release --target x86_64-unknown-none --offline`，产物 `target/x86_64-unknown-none/release/linuxserver`，拷到 `/disks/work/uxa/elfs/linuxserver`。
  - coreland 服务（init/store/fs-image/displayd/virtio-gpu/virtio-input/virtio-net/netstack/memmgr/console/timer/virtio-rng/vfsd/nameserver）：`cd /disks/work/easy-os-coreland && PATH=/disks/work/rust/bin:$PATH CARGO_HOME=/disks/work/.cargo cargo build --release --target x86_64-unknown-none -p init -p store ... -p vfsd -p nameserver`（需要代理，不能 `--offline`），产物拷到 `/disks/work/uxa/elfs/`（**elfs/ 里不要留备份文件**，runner 会扫描整个目录）。
  - kernel：`cd /disks/work/easy-os-kernel && bash build.sh` → `build/kernel.elf`。
  - cube：`cd /disks/work/easy-os-cube && PATH=/disks/work/rust/bin:$PATH CARGO_HOME=/disks/work/.cargo cargo build --release --offline`。
- `easy-os-cube` 的 `Cargo.lock` 被 `.gitignore` 忽略（改动不进 git）；`unixulator` 的 `Cargo.lock` 是跟踪的，换依赖后用 `cargo update -p easy-svc -p easy-alloc` 再 commit。
- 单测注意：`cargo test` 在 target x86_64-unknown-none 下因缺 `test` crate 会失败，cube 用 `cargo build` 验证即可。

---

## 2. 最终目标（用户原话要点）

1. 在每个 zone 中让全部 **24 个 Arch 桌面**用 unixulator + coreland 启动成功并渲染出真正的桌面（`DESK_DESKTOP_OK` / `XLAUNCH_KEEP_READY`），然后为每个桌面截图。
2. 全面重构 easy-os-cube 与 unixulator，使其使用 coreland 的机制服务（`easy-svc`、`easy-alloc`、`easyrt::safe`、`fs-image`、`vfsd`、`displayd`、`virtio-gpu`、`virtio-rng`、`netstack`、`init` manifest）；**遇到 coreland/kernel/easyrt 的问题就提 issue 并等待修复，不绕过，也不改不属于自己的 repo**。
3. 不要薄封装，coreland 已有的一律退役直接使用；能 safe Rust 就 safe Rust（`#![deny(unsafe_code)]`）。
4. 宿主机 128 核，性能问题要修或提 issue；要和 QEMU 直接启动 Arch 桌面盘对比。
5. 每步汇报进展并展示证据（命令输出、测试结果、相关文件内容）。

用户强调的任务顺序（早期）：先删 rngd/gpud/displaysrv/displaymux 并把 cube_rs/cubectl/zonecomp 切到 easy-svc/easy-alloc/virtio-rng/displayd；再处理 unixulator 的 `compat.rs` 退场（已完成→`abi.rs`）、vfsd 接入（lower 已接）、`easyrt::safe` 迁移（大部分完成）。

---

## 3. 工作进度（按主题）

### 3.1 已完成的迁移

**easy-os-cube：**
- `540fcc8` 删除 `imagefs_rs`/`rngd`/`gpud`/`displaysrv`/`displaymux`；`zonecomp` 改为 displayd 策略客户端（`desktop_rs/src/bin/zonecomp.rs`）。
- `b4184af` cube_rs/cubectl 切到 `easy-svc` + `easy-alloc` + coreland 服务；删除手写 allocator / cube_embed / 旧 easyrt API；cubectl 用 Frame + startup；tests 改用 coreland fs-image；docs/README 更新。
- `940bcb3` cube_rs 用 init `IF_INIT_CTL` `OP_SPAWN/OP_WAIT/OP_KILL`（coreland #10），去掉虚构 `IF_CUBE_SPAWN`；`service.rs` requires `IF_INIT_CTL`。
- `02fcbef` `cube_rs/src/net.rs` 改用 `easy_svc::net::NetClient`/`TcpSession` + `easy_svc::rng::RngClient`。
- `8d41f72` `cube_rs::spawn` 通过 `OP_SPAWN` 的 startup-strings Frame 透传 per-instance argv/env（coreland #15 修复后）；`spawn_with_startup`，无参数回退 manifest spawn。

**unixulator：**
- `f5eb434`、`4c76d1a` `compat.rs` → `abi.rs`；删旧 cap 名 shim；服务 caps 来自 startup page；displayd/input/netstack 走 `easy_svc::ipc`。
- `e30af18` abi retype 路径修正（slot 由 `easy_svc::caps` 分配，避免与 safe 层 claim 冲突）。
- `9ded970` 服务主循环每 200 ms `e::fb_present()`，让 virtio-gpu scanout 看到 Xorg mmap 写入的 arena 像素（coreland #14 配套）。
- `8615d36` `abi.rs` 寄存器读写与 TLS base 迁移到 `easyrt::safe::Tcb`（kernel #38）。
- `4a40954` `set_fault_endpoint` 迁移到 `easyrt::safe`：`CNode::mint_into` + `Endpoint::borrow_slot` + `Tcb::set_fault_endpoint`。**关键坑**：不能用 `Endpoint::from_slot`（会把 minted 的 fault cap 槽 claim 进 safe 层 bitmap，`into_raw()` 又把仍存活的槽还回 safe 空闲表，后续 safe 分配覆盖它 → Xorg `Failed to activate virtual core keyboard`）。`borrow_slot` 只校验不 claim（槽归 `easy_svc::caps::alloc_slot`）。验证 `xfce_safe3 PASS`。
- `80f370f` 修两个 linuxserver bug：
  1. `pipe2` 忽略 `O_CLOEXEC`（0x80000）→ fork+exec 子进程继承父进程 write end，父进程读 pipe 永远等不到 EOF（cinnamon 卡在 Xwayland 就绪 pipe）。
  2. `wait4` 对非 leader 线程错误比较 `procs[pi].pid`（应为 thread group id）→ 误报 ECHILD，GLib `waitpid(pid:25) failed: No child processes`，muffin 报 `X Wayland crashed` 退出。修后 `cinnwl46/49` 能跑到 `Cinnamon started`、`Cinnamon took 262928 ms to start`、applets 加载、背景揭示。
- `c2ed840` `vfs.rs` lower 的 FsClient 用 2 MiB `open_large`（coreland #13 让服务端映射持久化后不再慢），fs 时间减半（`LSRV_STATS=1`：fs 31.5s → 13.2s，后来 4.7s）。
- `73a8745` `execve` 只读 ELF 头 + program header 表（`elf_head`/`elf_interp_head`），不再把整个 2 MiB+ ELF materialise 进服务端堆。
- `ccc1df4` `execve` 改为新建 VSpace + `detach_proc_mem` + `TCB_SetSpace`（`task_replace_vspace`）+ 整体销毁旧 VSpace（`cap_delete` 先删 VSpace cap，dup Frame cap 后删）；`LSRV_STATS` 加 exec 分阶段计时（`exec_n/exec_ms/exec_clr/exec_head/exec_ld/exec_stk/sub_vs/sub_det/sub_rep/sub_del`）；`stats_nr` 计入 ud2-trapped syscall（guest syscall 走 `FAULT_USER` 而非 `FAULT_SYSCALL`）。
- `d4a9329` Cargo.lock pin coreland `354bea8`（vfsd 2 MiB SHM #21、OP_SYMLINK #22）+ kernel `1da01e3`（#39）；`cap_delete` 加计时 `cd_vs/cd_dup/cd_n`。

**uxa（测试工作区 `/disks/work/uxa`，不在 git）：**
- `src/sys.ncl.bak`：vfsd 在 `fs-image -> vfsd -> linuxserver` 链上；vfsd requires 现为 6 个 `alloc_frame`（bits 21 ×6：shm 2 MiB + 4 arena + 2 MiB paths；见下节注意）。
- `run_coreland_desktop.sh`：单 zone runner，含 QMP 截图（`qmp_shot.py` → `shot.ppm` → `ppm2png.py` → `shot.png`），检测到 `DESK_DESKTOP_OK`/`XLAUNCH_KEEP_READY` 后等截图落地再杀 QEMU。`KERNEL` 默认 `/disks/work/easy-os-kernel/build/kernel.elf`，`ELFS=/disks/work/uxa/elfs`。
- 辅助脚本：`/tmp/opencode/killq.sh`（杀 QEMU）、`/tmp/opencode/check_issues.py`、`/tmp/opencode/post*.py`。

### 3.2 上游 issue 状态（全部通过 GitHub API 提给 easydev-org）

| repo | # | 标题 | 状态 |
|---|---|---|---|
| coreland | 9 | easy-svc 缺 displayd/netstack/rng/name 类型化客户端 | closed (4c94846) |
| coreland | 10 | 无动态 spawn/wait/kill API | closed (4c94846) |
| coreland | 11 | init arena 大小 | closed |
| coreland | 12 | init 接口表只按 kind 且不排除 self（vfsd 链） | closed (4c94846) |
| coreland | 13 | `FsClient::open_large` 2 MiB 帧比 4 KiB 慢数倍 | closed (4c94846) |
| coreland | 14 | virtio-gpu 不创建 scanout resource | closed (4c94846) |
| coreland | 15 | `OP_SPAWN` 单接收槽无法同时传 ELF + startup strings | closed (16030f6，SPAWN_BLOB + manifest+STARTUP 回退) |
| coreland | 16 | vfsd Overlay 128 entries / 4 KiB paths / 无 dump | closed (dea86c6：1024 entries、2 MiB paths、8 MiB arena、`OP_DUMP_OVERLAY` CUBELAYER1) |
| coreland | 21 | vfsd IpcLower 每次只转发 3840 B（4 KiB SHM 帧） | closed (4c35211：2 MiB SHM 帧) |
| coreland | 22 | FsSession/vfsd 无 symlink 创建 op | closed (354bea8：`OP_SYMLINK` 0x61 + 目录 rename) |
| kernel | 38 | easyrt::safe fault/registers/copy-mint/ProcessBuilder | closed (cb649f0 等) |
| kernel | 39 | VSpace teardown `free_user_space` O(pages×object-table) | closed (1da01e3：OwnedFrameIndex/UntypedPageIndex 快照 + 批量 PMM free) |
| kernel | **40** | **Frame cap finalisation 每次 O(total caps)（`any_cap_to` 全表扫描）** | **OPEN** — 等上游修 |

> kernel #40 的数据：`LSRV_STATS=1` 在 `archxfcetrim` 上 `exec_n=15 exec_ms=20460 sub_del=20066 cd_vs=197 cd_dup=32006 cd_n=36116`。即 VSpace 销毁已只要 197 ms，但删 36116 个 dup Frame cap 要 32 s（每个 `CNode_Delete(dup)` → `finalise_cap` → `any_cap_to()` 扫所有任务 CapTable/CNode/TCB 槽 + `revoke_object_everywhere`）。等上游修好后 merge 并重测。

### 3.3 性能基线与发现（用户要求 QEMU 直接启动 Arch 盘对比）

- **直接启动基线**：`/disks/work/uxa/directboot/`。用 `archimg-deepin/arch.raw` 的 `/boot/vmlinuz-linux` + `/boot/initramfs-linux.img`（用 `debugfs -R "dump ..."` 导出），qcow2 overlay（`qemu-img create -f qcow2 -b arch.raw -F raw deepin.qcow2`，避免写原盘）：
  ```
  qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 2 -m 3072M -nographic -no-reboot \
    -global virtio-mmio.force-legacy=false -device virtio-gpu-device,xres=1024,yres=768 \
    -device virtio-keyboard-device -device virtio-net-device,netdev=n0 -netdev user,id=n0 \
    -drive id=hd0,file=deepin.qcow2,if=none,format=qcow2 -device virtio-blk-device,drive=hd0 \
    -kernel vmlinuz-linux -initrd initramfs-linux.img \
    -append "root=/dev/vda rw console=ttyS0 init=/sbin/init"
  ```
  结果：**wall 10.06 s** 到 `ARCH-SESSION-STARTING: deepin`（guest 时间戳 9.65 s）。
- **zone 内 xfce**：`DESK_DESKTOP_OK` 约 76–92 s（宿主 load 20–37 时更慢），比直接启动慢 ~8–14×。
- **xfce profiling（`LSRV_STATS=1`，`runs/run_xfce_upperstat`、`run_xfce_prof`、`run_xfce_cdprof`）**：
  - `stats_t ms wait=13878 fault=42132 syscall=55930 fs=31562 ... wall=143227`（优化前）
  - fs 已从 31.5s → 4.0s（2 MiB FsClient frame + vfsd 2 MiB SHM）。
  - exec：29.9s 的 `clear_proc_mem` → 新 VSpace 后 `cd_vs=197ms`，但 `cd_dup=32s`（kernel #40）。
  - `spin/yield 各 ~100k`：`has_epoll` 时服务端在 10ms tick 内自旋 yield（`e::sleep(1)`/`yield_now`），与 guest 抢 CPU。
  - 宿主 load average 20–37、pod cgroup `cpu.max 800000 100000`（8 CPU）、QEMU `-smp 2`，单线程 trap server 是串行瓶颈。
  - 注意：stats 的 `stats_nr` 曾只统计 `FAULT_SYSCALL`；已在 `ccc1df4` 修正计入 ud2 触发的 `FAULT_USER`（`w[1]==6`）。
- 还有 `stats_nr_ms` 里 `munmap`（7.6s→11s）、`shmdt`/`shmat`（X 共享内存）等 syscall 时间，未深挖。
- 可做的优化方向（未做）：has_epoll 自旋改阻塞等待/降低 yield 频率；munmap/shmdt 批量；displayd 每 200ms 全帧 3 MiB present 可改脏区/降频。

### 3.4 桌面验证结果与截图（证据在 `/disks/work/uxa/runs/`）

已 PASS 且截图（1024x768 真实桌面像素）：
- **xfce**（X11，Xorg fbdev+evdev）：`run_xfce_v3/shot.png`（13771 B，`ff8000`/`0040ff` 像素）、`run_xfce_after_wait4/shot.png`、`run_xfce_newup/shot.png`（新 kernel/coreland 后）、`run_xfce_vfsd16b/shot.png`（经 vfsd 链）。
- **sway**（Wayland，wlroots headless+pixman）：`run_sway_v2/shot.png`（7354 B，`ff8000`/`0040ff`/`000000`）。
- 截图链路：virtio-gpu scanout 1024x768 + QMP `screendump`；Xorg 通过 mmap 写 `/dev/fb0` 不调 `displayd OP_PRESENT`，所以 unixulator 服务循环每 200ms 调 `e::fb_present()`（`9ded970`）。

### 3.5 未完成 / 阻塞项

1. **enlightenment 停 EIO Init 第 20 步**（`enl_new1`/`enl_new2`/`mytest`/`enl_fix1` 全 `EIO Done=0`）：
   - 现象：`enlightenment` 的 e-log 到 `EFX Init Done` 后 `EIO Init ERR<17>: efreet_cache.c:167 _ipc_launch() Timeout in trying to start and then connect to efreetd`；eina_btlog 子进程 `sh` 退出 `code=127`（2 次）。
   - `enl_bt1`（12:30，旧 coreland/kernel）是唯一 187 步、`EIO Init Done` 的基线。
   - 已排除：同输入（同 elfs/rootfs/disk）在当前宿主重跑 `mytest` 也停第 20 步，换旧 kernel `3f8a6a4` 也一样 → 与 coreland/kernel 版本无关，和宿主负载/时序有关（宿主机 load 20-37，8 CPU cgroup）。
   - `enl_trace1`（`LSRV_TRACE_PID=12`，新 kernel/coreland）卡得更早（未到 `DESK_STAGE`），stats 显示 33 次 exec 里 146s 花在 VSpace teardown（kernel #39 修复前的数据），syscall 817s（munmap 27s）。需要等 kernel #40 修好后重跑。
   - 待查方向：efreetd 启动/连接（`/tmp/efreetd` socket、`ecore_ipc_server_connect`）为何超时；`sh` code=127 的 exec 失败路径（efreetd 的 `efreet_mime_cache_create` 调 `sh`？）；`efreetd` 本身在 st1 里能起线程、子进程退出 0。
2. **cinnamon-wayland 仍 FAIL**：
   - `cinnwl49`（旧 linuxserver 6b8d28）能走到 `Cinnamon started`、`Cinnamon took 262928 ms`、applets 加载、背景揭示，但 `wlscreencopy` 停在 `WL_CONNECTED`，无 `WL_BUFFER_COMMITTED`/`KEEP_READY`（muffin 的 wl_registry/xdg_surface 往返没完成？需继续查）。
   - `cinnwl51/52/53`（新 linuxserver）出现新回归：`muffin-WARNING Failed to create backend: Could not take control: GDBus.Error:org.freedesktop.DBus.Error.NoReply: Message did not receive a reply (timeout by message bus)` 后 cinnamon 退出（`XLAUNCH_COMP_EXITED st=256`）。怀疑新 linuxserver 的 exec/VSpace 改动或 `fake_logind` 在 system bus 上的启动/应答时序（`XLAUNCH_SYSTEM_BUS=1` → `/tmp/sysbus.conf` + `/tmp/fake_logind`；`TakeControl` 无回复）。对照 `cinnwl49` 无此问题。**这是当前最优先要定位的回归**（`runs/cinnwl53.out` / `runs/run_cinnwl53/serial-full.log`）。
   - 注意 cinnamon-wayland 需要 rootfs 里有 `tmp/fake_logind` 与 `run/systemd/{sessions/1,seats/seat0,users/0}`（`archcinnamon-waylandtrim` 已满足）。
   - 当前 `cinnwl53`（新 linuxserver d4a9329 + 新 kernel 1da01e3）的结果：仍是 `muffin-WARNING Failed to create backend: Could not take control: GDBus.Error:org.freedesktop.DBus.Error.NoReply`、`XLAUNCH_COMP_EXITED st=256`，说明该回归不是 kernel #39 修复造成的，而是新 linuxserver 的 `80f370f`/`c2ed840`/`73a8745`/`ccc1df4` 某次改动引入（或与 `fake_logind`/system bus 时序相关）。对照 `cinnwl49`（linuxserver 6b8d28）能过 TakeControl。
3. **vfs.rs upper overlay 未退役**：
   - vfsd 现已具备：1024 entries、2 MiB paths、8 MiB arena（4×2 MiB）、`OP_DUMP_OVERLAY`（CUBELAYER1）、`OP_SYMLINK`、目录 rename、`write_at`/`truncate`/`mkdir`/`unlink`/`rename`。**但**：
     - `sys.ncl.bak` 里 vfsd requires 目前写的是 6 个 `alloc_frame bits=21`（shm + 4 arena + paths），**而 coreland `vfsd/src/service.rs` 的 `REQUIRES` 仍是旧的（4 KiB shm + 2 arena + 4 KiB paths）**；`service.ncl` 已更新为 `shm_bits=21, arena_frames=4, paths_bits=21`。manifest 生成用 `service.ncl`（`easy-manifests --nickel`），所以 `sys.ncl.bak` 的 requires 要与 `service.ncl` 对齐：`own_ep, own_reply, interface(2), own_reply, alloc_frame 21 (shm), alloc_frame 21 ×4 (arena), alloc_frame 21 (paths)`。当前 `xfce_newup` PASS 说明 6 个 21 的配置可用，但需核对顺序/数量（vfsd main.rs 取 `paths_cap = slot(5+ARENA_FRAMES)`，ARENA_FRAMES=2 in main.rs？需看最新 `vfsd/src/main.rs`：`ARENA_FRAMES` 仍为 2、`ARENA_LEN=4MiB`，而 service.ncl 是 4 帧；**这是 coreland 自身 service.ncl 与 main.rs 不一致**，可能需要再确认/提 issue）。
     - 退役方案：`vfs.rs` 保留 `resolve`/symlink 语义、缓存层，但所有写操作（create/write/truncate/mkdir/unlink/rename/symlink）改为转发到 vfsd 的 FsSession（`FsClient::write_at/truncate/mkdir/unlink/rename/symlink`），upper 节点不再放 `Vec<NodeEnt>` 里；`dump_upper` 改为调 `FsClient::dump_overlay`；`vfs_sysfs_init` 的合成树也需通过 vfsd（mkdir/symlink/write_at）建立——前提是 vfsd 对 `/sys` 等合成路径的 lower 不存在时 `mkdir` 只检查 parent（`Overlay::mkdir` 用 `self.stat(parent)`，父目录不存在会 ENOENT，需要按顺序建）。
     - 内嵌 `Lower::Embedded` 回退路径（单测/无 fs server 时）可保留或删除。
     - `main.rs` 中大量直接访问 `v.nodes`/`v.idx`/`create_upper`/`remove_tree`/`upper_materialised`/`ensure_upper` 的地方（约 129 处）需逐步改到 vfsd 接口；`procfs_open`/`/dev/shm` 等合成节点也要走 vfsd（或保留极小的只读合成层）。
4. **24 桌面批量跑与截图未做**：只有 xfce、sway、xfce+vfsd。目录里已 trim 的 rootfs：`archbudgietrim archcinnamon-waylandtrim archcinnamontrim archdeepintrim archenlightenmenttrim archflashbacktrim archgnometrim archhyprlandtrim archi3trim archlabwctrim archlxqt-waylandtrim archlxqttrim archmangowmtrim archmatetrim archphoshtrim archplasma-bigscreentrim archplasma-mobiletrim archplasmatrim archqtile-waylandtrim archqtiletrim archswaytrim archwayfiretrim archxfce-waylandtrim archxfcetrim`（24 个）。
   - 用 `/disks/work/uxa/run_coreland_desktop.sh <rootfs> <timeout> <tag>`，`SESS` 由 tag/rootfs 的 `/etc/cube/desktop` 推断（`*cinnwl*` → cinnamon-wayland 等；见脚本 40-70 行）。
   - 宿主 load 高时每个桌面 3–15 分钟，建议串行后台跑并记录 `runs/<tag>.out`。
   - 已知部分桌面（gnome/hyprland/plasma 等）需要额外 rootfs 调整（见 `/disks/work/uxa/README.md` 里的 GNOME/cinnamon-wayland trim 说明、Hyprland/mangowm env）。
5. **kernel #40 未修**：等上游；修好后重测 exec 时间和 enlightenment。
6. **其它未迁移/清理项**：
   - `vfs.rs` 里 `README.md`（uxa）仍写着“Host load ~20-27 (8 cpus)”等旧信息，可更新。
   - `abi.rs` 仍有约 1200 行机制层（VSpace/TCB/Frame 工厂、fault endpoint 事件循环、`vmap` dup cap 表）；`easyrt::safe` 迁移已做寄存器/TLS/fault endpoint，VSpace 映射因需要 per-guest-VSpace 大量 dup cap 仍走 raw `rt::frame_map`/`cnode_copy`（无 safe 等价批量接口）。
   - cube_rs 的 `run_container`/`run` 目前 spawn manifest `linuxserver` 并传 startup strings（argv/env），但 container 的 rootfs 挂载/fs-image 每实例隔离还没做（依赖 coreland 后续）。
   - `enl_*` 运行目录的 `disk-full.img`/`rootfs.img` 可删以省磁盘（`/disks` 71% 使用，`/disks/work/uxa/runs` 已从 741GB 清到 85GB 左右，注意再清）。

---

## 4. 关键文件地图

### unixulator
- `src/main.rs`（~7000 行）：Linux syscall 拦截、进程/线程/futex/pipe/AF_UNIX/AF_INET、`/dev/fb0`、DRM 虚拟设备、VFS 调用点、服务主循环（`main()` 里每 200ms `fb_present`，`has_epoll` 自旋，`reply_recv_regs`）。
- `src/vfs.rs`（~1013 行）：`FsClient` 适配（2 MiB frame）、`Vfs`（`nodes: Vec<NodeEnt>`、`idx`、`whiteout`、`create_upper`、`remove_tree`、`upper_materialised`、`dump_upper`、`resolve`、`lstat`、`readdir`、`read_at`、缓存 `LOWER_STAT/READDIR/READLINK/READ_CACHE`）、`vfs_sysfs_init`（合成 /sys + udev + /dev/dri + /dev/input）、`procfs_open`、`fs_open/fs_stat/fs_lstat/fs_fstat`。
- `src/abi.rs`（~1250 行）：seL4 机制边界：`cap_delete`、`vspace_map_rights/range`、`create_task_in_vspace`、`task_replace_vspace`、`task_kill`、`set_fault_endpoint`、`read_regs/write_regs/set_tls`、`recvv/recvv_nb/reply/reply_cap/reply_recv_regs`、`decode_msg`、`fb_present`、`fb_arena`、`startup_argv/env`。
- `src/common.rs`：`Proc`/`AsCtx`、`clear_proc_mem(_opt)`、`detach_proc_mem`、`destroy_proc_space`、`load_elf_into`、`elf_interp`、`populate_page/populate_window`、`gread/gwrite`、`frame_read/write`、`fcache_*`、`fcache_for_vma`、`vma_for`。
- `src/service.rs`：linuxserver manifest（caps：own_ep, own_reply, IF_FS_OPEN, untyped 29, IF_DISPLAY, IF_INPUT, IF_NET_REQ, untyped 28, untyped 28, IF_MEMMGR）。
- `Cargo.lock`：pin coreland `354bea8` + kernel `1da01e3`。

### easy-os-cube
- `cube_rs/src/{main.rs,service.rs,spawn.rs,net.rs,tls.rs,builder.rs,time.rs,registry.rs}`。
- `desktop_rs/src/bin/zonecomp.rs`：displayd 策略客户端（argv[0] 是 zone letter）。
- `cubectl/`：控制面客户端（startup caps + Frame payloads + session Reply）。
- `tests/`：`x11_launcher.c`（X11/Wayland 启动器，含 Wayland socket 等待、`WAYLAND_KEEP`、`XLAUNCH_KEEP_READY`、system bus + fake_logind/fake_session、`XLAUNCH_COMP_LOG` 回显）、`desk_launch.c`（X11 会话启动：xfce/cinnamon/enlightenment/qtile…）、`desk_check.c`（检查组件+像素输出 `DESK_DESKTOP_OK`）、`wlscreencopy.c`（Wayland 客户端 + wlr-screencopy 写 /dev/fb0 + `WL_KEEP_READY`）、`fake_logind.c`、`fake_session.c`、`fake_udisks2.c`、`tools/arch_trim.py`、`run_wayland_sway.sh`、`run_arch_desktop.sh`（旧的 5-zone 测试，跳过）。
- `docs/phase1.md`、`docs/zonefile.md`、`README.md`。

### uxa（测试工作区，非 git）
- `run_coreland_desktop.sh`：单 zone runner（`SRC`、`T`、`TAG`；env `QEMU_MEM`、`EXTRA_ENV`、`KERNEL`、`SYSBAK`、`CMD_OVERRIDE`、`SESS_OVERRIDE`、`LSRV`）。
- `src/sys.ncl.bak`：manifest 模板（store/console/timer/virtio-gpu(2×alloc_frame 21)/displayd(5×alloc_frame 21)/virtio-input/virtio-net/netstack/fs-image(5×alloc_frame 21)/vfsd(6×alloc_frame 21)/memmgr/linuxserver/store；linuxserver deps vfsd, displayd, virtio-input, netstack, memmgr）。
- `elfs/`：最新构建产物（每次跑前确认与 `target/.../release` 一致；当前 linuxserver=d4a9329 构建，kernel=`/disks/work/easy-os-kernel/build/kernel.elf` 1da01e3 构建）。
- `bin/`：测试辅助二进制（`x11_launcher desk_launch desk_check wlscreencopy kwin_capture gnome_capture glshim.so fake_session fake_logind fake_udisks2`）；`src/` 有对应 .c 源码。
- `qmp_shot.py`、`ppm2png.py`：QMP screendump 握手重试 + PPM→PNG。
- `directboot/`：直接启动基线（`vmlinuz-linux`、`initramfs-linux.img`、`deepin.qcow2`、`xfce.qcow2`、`run_deepin.sh`、`run_timed.sh`、`direct.log`、`direct-xfce.log`、`t0`/`t_session`）。
- `runs/`：运行记录（`run_<TAG>/` 含 `serial-full.log`、`shot.png`、`elfs/`、`rootfs/`、`disk-full.img`、`sys.ncl`、`run.sh`、`qmp.log`；`<TAG>.out` 结果摘要；`<TAG>.done` 完成标记）。
- `arch*/`：解开的 trim rootfs；`archimg-*/arch.raw`：原始磁盘镜像（`archimg-deepin` 有 /boot/vmlinuz+initramfs；其它镜像无 /boot，直接启动需从别处拷 kernel/initramfs 或加 arch 官方包）。

---

## 5. 运行/调试速查

```bash
export KUBECONFIG=/root/.kube/config
# 在 pod 里操作
kubectl -n sandbox exec ehypdev-fork2 -- bash -c '<cmd>'
# 杀所有 QEMU（每次运行前先做）
/tmp/opencode/killq.sh
# 单桌面运行（例：xfce，420s 超时，tag xfce_test）
timeout 480 env QEMU_MEM=2048M EXTRA_ENV="LSRV_STATS=1" \
  /disks/work/uxa/run_coreland_desktop.sh /disks/work/uxa/archxfcetrim 420 xfce_test \
  > /disks/work/uxa/runs/xfce_test.out 2>&1
tail -4 /disks/work/uxa/runs/xfce_test.out
# 看 serial 里的关键行（serial 含 NUL，用 tr -d '\000'）
tr -d '\000' < /disks/work/uxa/runs/run_xfce_test/serial-full.log | grep -a "DESK_\|XLAUNCH_\|stats_t ms\|stats_nr" | tail -20
# 长跑放后台（nohup ... & 写 .done）
nohup bash -c "timeout 1800 env QEMU_MEM=3072M /disks/work/uxa/run_coreland_desktop.sh /disks/work/uxa/archcinnamon-waylandtrim 1760 cinnwlXX > /disks/work/uxa/runs/cinnwlXX.out 2>&1; echo DONE > /disks/work/uxa/runs/cinnwlXX.done" >/dev/null 2>&1 &
```
- 单次运行 3–15 分钟；宿主 load ~20–37、cgroup 8 CPU、QEMU `-smp 2`，guest 比真实慢 10–50×，超时给足（1200–2400s）。
- `serial-full.log` 可能很大（`LSRV_STATS=1`/`LSRV_TRACE_PID=` 时）；`enl_*`/`cinnwl*` 的 `disk-full.img`/`rootfs.img` 跑完可删。
- 读 issue/评论用 `/tmp/opencode/check_issues.py`（或 `python3` + token from `git -C /disks/work/unixulator remote get-url origin`）。
- 提 issue 的脚本示例：`/tmp/opencode/post_kf.py`（从文件读 body，POST `/repos/easydev-org/<repo>/issues`）。
- GitHub 上 coreland 的 `easy-manifests` 工具在 `/disks/work/easy-os-coreland/easy-manifests/target/x86_64-unknown-linux-gnu/debug/easy-manifests`（runner 里用 `$EM`）。

---

## 6. 建议的下一步顺序

1. **先看 `runs/cinnwl53.*`（当前后台运行）**：确认新 linuxserver 下 cinnamon-wayland 的 `muffin Failed to create backend ... NoReply` 是否仍出现。若是，定位 `fake_logind` 在 `/tmp/xf-sysbus` 上的启动/应答（`x11_launcher.c` 里 `run("/tmp/fake_logind")` + `msleep(300)`；system bus `dbus-daemon --config-file=/tmp/sysbus.conf` 的 `auth_timeout`；`fake_logind.c` 的 `TakeControl` 回复 `send_empty`）。也可用 `LSRV_STATS=1` + `LSRV_TRACE_PID=<fake_logind pid>` 看它是否被调度/收到 dbus 消息。对照 `cinnwl49`（旧 linuxserver 能过这一步）。
2. **enlightenment**：等 kernel #40 修复（或先用旧 kernel `df2366d` + 旧 linuxserver 6b8d28 复现 EIO 第 20 步），用 `LSRV_TRACE_PID` 跟踪 `efreetd` 的 `/tmp/efreetd` socket 连接与 `sh` exec；检查 `desk_launch.c` 里 enlightenment 环境（`XDG_*`、`HOME=/root`、`/tmp/xfcfg`/`/tmp/xfrun`/`/tmp/xfcache`、`DBUS_SESSION_BUS_ADDRESS=/tmp/xf-bus`、`ECORE_EVAS_ENGINE=software_x11`）；`EIO Init ERR<17>` 是 `_ipc_launch` 超时，注意 `efreet` 用 `ecore_ipc_server_connect` 到 `/tmp/efreetd`，看 `unix_find_listener`/AF_UNIX connect 与 `efreetd` 是否成功 listen（`strace` 不可用，用 `LSRV_TRACE_PID`）。
3. **vfs.rs upper overlay 退役**：先核对 coreland `vfsd/service.ncl`（shm_bits 21, arena_frames 4, paths_bits 21）与 `vfsd/src/main.rs`（`ARENA_FRAMES=2`、`ARENA_LEN=4MiB`）不一致——若确实不一致，提 coreland issue（或等上游）。然后把 `vfs.rs` 写路径转发到 `easy_svc::fs::FsClient`（`write_at/truncate/mkdir/unlink/rename/symlink`），`dump_upper` → `dump_overlay`，合成树用 vfsd 建立；跑 `xfce_vfsd` 回归。
4. **kernel #40**：等上游修复后 merge、重编 kernel，重跑 `xfce_cdprof`/`enl_*`，确认 `cd_dup` 从 32s 降到 <1s。
5. **24 桌面批量**：串行（或 2 路）跑 `arch*trim`，每个记录 `RESULT`、`shot.png`、serial 关键行；失败的按 rootfs 需要修（gnome/cinnamon 需要 fake_session/fake_logind/run/systemd 目录；hyprland/mangowm 需要 README 里的 env；plasma 需要 `KWIN_COMPOSE=Q` 等，runner 已带）。收集 `runs/run_*/shot.png`。
6. 更新 `/disks/work/uxa/README.md` 和本 `develop.md`。

---

## 7. 其它注意事项 / 踩过的坑

- **`easyrt::safe` 与 `easy_svc::caps` 的 slot 不能混用**：safe 层有独立 claim bitmap；`Endpoint::from_slot`/`Frame::from_slot` 会 claim，`into_raw()` 会把仍存活的槽还回 safe 空闲表。对 easy-svc 分配的槽用 `borrow_slot`/`from_slot_borrowed`（见 `4a40954`、`e30af18`）。
- **coreland manifest 的 `requires` 顺序**决定启动页 cap 槽位；`service.rs` 的 `REQUIRES` 与 `service.ncl` 必须一致，`sys.ncl.bak` 里 vfsd/displayd/virtio-gpu 的 `alloc_frame` 数量要跟 `service.ncl` 一致（virtio-gpu 需 2 个 21：DMA arena 3 MiB scanout；displayd 5 个 21；vfsd 现 6 个 21）。
- **`elfs/` 目录不要放备份文件**（`easy-manifests` 会扫描所有文件）；runner 每次会用 `$LSRV`（`/disks/work/unixulator/target/.../release/linuxserver`）覆盖 `elfs/linuxserver`。
- `run_coreland_desktop.sh` 的 `KERNEL` 默认是 `/disks/work/easy-os-kernel/build/kernel.elf`（当前 1da01e3 构建，01:25 生成）。
- `easy-os-coreland` / `easy-os-kernel` 的改动**不要 commit/push**（不属于我）；只需 `git fetch` + `merge --ff-only` + 本地编译。
- 如果 `cargo build` 因网络失败：coreland 需要代理（不能 `--offline`）；unixulator 用 `--offline` 依赖 `/disks/work/.cargo` 里的 git checkout（`cargo update` 时需代理）。
- 不要 `apt install`；系统已有 gcc/wayland-scanner/qemu-img/debugfs/qemu-system-x86_64。
- 截图/验证：`DESK_DESKTOP_OK` 后 runner 会等 `shot.ppm` 落地（QMP）再杀 QEMU，然后 `ppm2png.py` 生成 `shot.png`；QMP socket 是 `runs/run_<TAG>/qmp.sock`，`qmp_shot.py` 已做握手重试。
- 宿主负载会严重影响一切（同输入重跑结果不同），A/B 对比要记录 `uptime`/load；尽量选低 load 窗口。
- 当前没有正在运行的 QEMU（已 kill）。

### 2026-12-31 12:30：issue #1/#2 —— 适配最新 kernel / easyrt / coreland（部分完成）

issue #1（迁移到 sel4-align）与 issue #2（2026-12-31 观察报告）的要点与处理：

1. **Cargo.lock 更新（完成）**：`cargo update` 后 lock 指向最新 main：
   - `easyrt`/`easy-abi` = easy-os-kernel `main` `7f85b836`（issue #2 时是 `93fc2a2`，已前进）；
   - `easy-svc`/`easy-alloc` = easy-os-coreland `main` `225c5c2e`（issue #2 时是 `d9e2320`）。
   `cargo build --release --target x86_64-unknown-none` 通过（0 error）。
2. **时间接口（完成）**：`abi.rs::clock_ns()` 已改为 `easyrt::clock::now_ns()`（Design D：rdtsc/CNTVCT，
   无内核 clock page，无 `CLOCK_VA` 读取）；`common.rs::mono_ms()` 的死代码（读 `0x80_2000_0000` clock page）
   与过时注释已删除，现为 `mono_ns()/1_000_000`。`CLOCK_VA` 与 guest `stack_top=0x80_2000_0000` 的地址冲突也随之消除
   （仅剩 guest 栈顶部该地址）。
3. **manifest / IF_MEMMGR（已是现状）**：`src/service.rs` 的 REQUIRES 已含 `CapDecl::Interface(IF_MEMMGR)`（index 9），
   `service.ncl` 也已加 `{ kind = "interface", kind_id = 21 }`（10 项，与 REQUIRES 顺序一致）。
4. **displayd 多 head（完成，兼容旧 head-0）**：`abi.rs` 读 startup env `DISPLAY_HEAD=<n>`（zone 配置
   `display = { kind = "head", head = N }`），`OP_HEAD_COUNT(12)` 取 heads；head=0 走原 `OP_ACQUIRE(2)`/
   `OP_GET_FRAME(10)`/`OP_PRESENT(4)`；head>0 走 `OP_ACQUIRE_HEAD(13)`/`OP_GET_FRAME_HEAD(18)`/
   `OP_PRESENT_HEAD(15)`（`OP_PRESENT_HEAD` 的参数是全局 buffer id `head*MAX_BUFFERS+local`，按 displayd 的
   `dispatch` 约定 word0=arg）。
5. **daemon-d 服务名（待办）**：最新 coreland main 已把服务改名为 `consoled`/`timerd`/`named`/`netd`/`memd`/
   `platformd`/`stored`/`imagefsd`/`minixfsd`/`zoned`/`virtio-*d`。unixulator 代码不按名字查找服务
   （cap 全来自 startup page 的 slot 16+i），但 `service.ncl` 注释、`~/work/desk/sys.ncl`、runner 脚本
   仍写旧名。待 coreland 工作树更新到最新 main 后同步 manifest 与 runner。
6. **zoned / easy-os-zone 接入（待办）**：最新 coreland 的 `zoned`（`IF_ZONE_CTL=13`/`IF_ZONE_ADMIN_CTL=23`）
   + `ZONE_PLAN=` 启动 env + easy-os-zone 的 `service` preset；unixulator 目前不读 zone 配置，
   需要 coreland 侧 manifest 更新后再接。

注：issue #1 的 sel4-align 分支在 GitHub 上已不存在（合并进 main）；本地 `~/src/easy-os-kernel` 与
`~/src/easy-os-coreland` 工作树仍是旧 main（18a67e8 / a26411a），最新 main 只在 `origin/main`（fetch 后）
与 cargo git checkout 中。要在 easyos 实际启动最新服务需先重建 kernel/coreland 二进制并更新 manifest。
