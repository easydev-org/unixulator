# linuxserver 后续补齐计划（P0–P3）

最后更新：2027-01-02

目标：把 `linuxserver`（unixulator 的 Linux 人格 / ring-3 用户态内核）补成
「除内核模块与真实硬件驱动外，可运行普通 Linux 用户态二进制，并支持
**zone 内的 Linux 原生容器机制**（mount/namespace/overlay/cgroup/PTY/netns）」。

> 范围澄清（2026-01-02 与用户确认）：容器 = **一个 easyos zone 内部**用 Linux
> 原生机制（`unshare/clone(CLONE_NEW*)`、`mount` overlay、`/sys/fs/cgroup`、
> seccomp、netns/veth）实现的容器，**与 easyos zone 本身无关**。easyos zone
> 仍是隔离单元；linuxserver 扮演「容器里的 Linux 内核」。

## 现状（2027-01-02）

- 代码量：`src/main.rs` 7,813 行 + `vfs_mod.rs` 994 + `abi.rs` 1,475 +
  `drm_virt.rs` 956 + `crates/ux-unix` 406 + `hostsys`/`abi-layout` ≈ **11,796 行 Rust**；
  coreland 共享机制 `easy-abirt` 2,475 行。
- syscall 覆盖：**242 / 385**（`tests/abi/syscall_supported.json`），unknown 143。
- 已知**架构性缺口**：`Vfs` 单根（lower=imagefs + upper + whiteout）；`Proc` 无
  mount/ns 字段；netd 全局单例；无 `/dev/ptmx`；无 `/sys/fs/cgroup`；
  `capget/capset` 假成功；`seccomp/bpf` ENOSYS；AF_INET 只接 TCP（`bind/listen`
  未接 netstack，4195 行 `ret=-98`）；AF_NETLINK 空壳。
- 验证基线：`tests/run_all.sh` 10 passed；`regress24` 24/24；10 个 docker.io 镜像
  的 rootfs 已在 zone 中运行（见 `~/DEVELOP.md` 2027-01-01 20:40）。

## 验证原则

- 每个新增机制/ syscall 都配 `tests/semantics/probes/*.c` 双跑探针（宿主 oracle
  vs guest），`unknown_baseline.json` / `autostub_baseline.json` **只许降**。
- 容器机制类：用 **原生 Linux 用户态二进制**（`bwrap`、`unshare`、`runc`/`crun`、
  `systemd-run`、`docker` CLI、`nsenter`）做验收，因为它们只认 syscall + 文件
  系统 + 设备节点语义。
- 每批改动后：`tests/run_all.sh` + 至少 `sway`/`i3` 回归；里程碑节点跑
  `regress24` 24/24。
- 上游问题（kernel/coreland）只提 issue，不改上游仓库。

---

## P0 — 普通程序就会碰的语义（先做，不依赖容器机制）

> 目标：让桌面/工具链/服务器程序「不再踩空」。这些是 24 桌面与 10 镜像之外，
> 普通 Linux 二进制最常碰到的缺口。

- [ ] P0.1 **文件锁**：`fcntl` `F_GETLK/F_SETLK/F_SETLKW/F_OFD_*` + `flock` 真锁
      （按 inode/文件描述符的锁表；SQLite、dpkg、cargo、npm、编辑器）。
- [ ] P0.2 **inotify 真事件**：在 VFS 变更点（create/write/rename/unlink/chmod）
      向 watch 队列发事件；`fd_ready` 按事件就绪（`fs.watch`、构建工具、文件管理器）。
- [ ] P0.3 **xattr**（188–199）：`user.*` / `security.capability` / `trusted.*`
      存储；overlay/容器会读（现全部 ENOTSUP）。
- [ ] P0.4 **`/proc` 与 `/sys` 完整性**：`/proc/<pid>/{stat,status,maps,smaps,environ,auxv,fd,fdinfo,exe,cwd,root,cgroup,ns/*}`、
      `/proc/{meminfo,stat,cpuinfo,mountinfo,loadavg,uptime,diskstats,net/*}`、
      `/proc/sys/*`、`/sys/class/*`、`/sys/devices/*`（V8/Go/npm/runc 读这些）。
- [ ] P0.5 **memfd seals**（`F_ADD_SEALS/F_GET_SEALS`）+ `O_TMPFILE`（+`linkat AT_EMPTY_PATH`）。
- [ ] P0.6 **POSIX timers**（`timer_create/settime/gettime/getoverrun/delete` 222–226）
      与 **SysV IPC**（`sem*/msg*` 64–71/220）、**POSIX mq**（240–245）。
- [ ] P0.7 **`waitid`(247)**、`membarrier`(324) 返回 0、`sched_setattr/getattr`(314/315) 默认值。
- [ ] P0.8 **`madvise` 真语义**（DONTNEED/FREE/HUGEPAGE/WILLNEED 区分）、
      `MAP_GROWSDOWN`/`MAP_LOCKED`/`MAP_HUGETLB`、`mremap` 细节。
- [ ] P0.9 **网络接入**：`socket(AF_INET, SOCK_DGRAM)` + `sendto/recvfrom/bind/connect`（UDP，
      netd 已有 UDP）、**loopback `127.0.0.1`**、`bind/listen/accept` 接 netstack
      （nginx/redis 真监听）、`getsockopt/setsockopt` 常用项（REUSEADDR/KEEPALIVE/TCP_NODELAY/SO_ERROR/SO_PEERCRED）、
      `accept4`/`SOCK_CLOEXEC`/`SOCK_NONBLOCK`、`recvmmsg/sendmmsg`(299/307)、`epoll` 边界语义
      （EPOLLET/EPOLLONESHOT/`epoll_pwait2`(441)）、`SCM_CREDENTIALS`。
- [ ] P0.10 **`PTY / devpts`**：`/dev/ptmx` + `/dev/pts/N` + `posix_openpt` +
      `TIOCGPTN/TIOCSPTLCK/TIOCSWINSZ/TIOCGWINSZ/TCGETS/TCSETS` + 主从双向流 +
      `/dev/tty`（`docker run -it`/`exec -it`、`script`、`ssh`）。

**验收**：每个新增 dual-run 探针；`unknown` 从 143 下降；`sway`/`i3` 回归。

---

## P1 — Linux 原生容器机制（zone 内容器，Linux 用户态二进制直接可用）

> 目标：`unshare(1)`、`bwrap`、`runc`/`crun`、`systemd-run`、`docker` CLI（对端
> 有 daemon 或本地起）在 zone 内工作。**不是只补 syscall 号**：每个 syscall 背后
> 要在 linuxserver 里造出对应内核对象。

- [ ] P1.1 **mount 表 + mnt_ns**：`Proc.mnt_ns: Shared<MountTable>`
      （`Mount{mountpoint, kind: Overlay{layers,upper} | Bind{root,path} | Tmpfs | Proc | Sysfs | Devpts, flags}`）；
      `resolve_at` 先查挂载表最长前缀 → `(root, relpath)`；`mount/umount2/pivot_root`；
      `unshare(CLONE_NEWNS)` 复制表；`/proc/self/{mountinfo,mounts}` 合成；
      `open_tree/fsopen/fsconfig/fsmount/move_mount/mount_setattr`（新 mount API 最小集）。
- [ ] P1.2 **overlay 多层**：`Vfs.lower` 从单个 imagefs session 变为 `Vec<Layer>`
      （每层 whiteout/opaque），`lstat/readdir/readlink/read` 自上而下，写走 upper
      copy-up；层可来自任意目录（配合 bind mount）。**可先保留 `oci_import.py` 展平方案**，
      运行时叠层为可选。
- [ ] P1.3 **pid namespace**：`Proc.pid_ns: Shared<PidNs>`（内核 pid ↔ ns 内 pid 映射）；
      `getpid/gettid/kill/wait4`、`/proc` 合成、信号投递、`execve` 按 ns 翻译；
      `unshare(CLONE_NEWPID)` 只影响下一个子进程（Linux 语义）；`/proc/self/status` 的 `NSpid`。
- [ ] P1.4 **uts / ipc / user / cgroup namespace**：
      uts `Shared<(hostname, domain)>`（`sethostname` 写它、`uname` 读它）；
      user `UidMap` + 真实 `capget/capset` 位图 + 特权检查；
      cgroup ns 给新子树；ipc ns 包住 SysV IPC/mq（P0.6）。
- [ ] P1.5 **cgroup2 虚拟文件系统**：合成 `/sys/fs/cgroup` 树：`mkdir` 建 cgroup、
      `cgroup.procs`（记录 pid 到 `CgroupObj`）、`memory.max/cpu.max/pids.max` 可读写、
      `memory.current`/`cpu.stat` 返回值、`cgroup.controllers` 返回 `"cpu memory pids"`、
      `cgroup.subtree_control`；`runc` 写文件成功即认为限制生效（真实限制映射到
      easyos zone 级 `zoned quota`，否则仅记录）。
- [ ] P1.6 **net namespace + netlink**：
      `Proc.net_ns` → 每个 netns 一份 socket/端口表（改 coreland `netd` 多实例或
      linuxserver 内部多表）；`NETLINK_ROUTE` 的 `RTM_GETLINK/NEWLINK/DELLINK/GETADDR/NEWADDR/GETROUTE/...`
      编解码；veth 对 + bridge + NAT/端口转发；`socket()` 按 `net_ns` 路由；
      `NETLINK_KOBJECT_UEVENT` 最小集。**先支持 `--network=host` 让 dockerd 能起**。
- [ ] P1.7 **seccomp 最小实现**：`seccomp(SECCOMP_SET_MODE_FILTER)` 接受并记录 BPF 程序
      （返回 0），可选在 syscall 入口执行 `SECCOMP_RET_KILL/ERRNO/TRAP`；
      `/proc/self/status` 的 `Seccomp`/`Seccomp_filters`/`NoNewPrivs` 字段。
- [ ] P1.8 **`mknod`**（chr/blk/fifo/sock）、`clone3/unshare/setns` 的 `CLONE_NEW*` 语义、
      `/proc/<pid>/ns/*` symlink（`mnt:[4026531840]` 等）、`setns` 通过 ns fd 切换。
- [ ] P1.9 **/proc 容器视角**：`/proc/1/*`（容器内自己是 PID 1）、`/proc/self/cgroup`、
      `/proc/self/mountinfo`、`/proc/sys/kernel/hostname`。

**里程碑**：`bwrap --ro-bind / / --tmpfs /tmp true` → `unshare -m -p -u -n` →
`runc run` 一个 `hello-world` rootfs → `systemd-run --scope` → `docker` CLI
（对端 daemon 或本地 `dockerd`，先 `--network=host`）。

---

## P2 — 设备 / 网络 / 安全 的其余内核机制

- [ ] P2.1 **设备节点**：`/dev/loop-control`+`/dev/loopN`、`/dev/fuse`（FUSE 协议转发）、
      `/dev/net/tun`、`/dev/uinput`、`/dev/kmsg`、`/dev/rtc`、`/dev/snd/*`（按需；
      不支持则明确 ENODEV）。
- [ ] P2.2 **AF_INET6**（至少 EAFNOSUPPORT 让双栈库 fallback）、`AF_PACKET`/raw/ICMP
      （可 EACCES）、更多 socket 选项与 `ioctl`（`SIOCGIFADDR` 等）。
- [ ] P2.3 **安全**：真实 capabilities 检查、`landlock_*`（可选 ENOSYS）、
      `/proc/self/status` 的 `Cap*` 字段、`setfsuid/setfsgid`(122/123)、`keyctl/add_key`
      （ENOSYS 可）。
- [ ] P2.4 **`/proc`/`/sys` 扩展**：`/proc/net/*`、`/proc/sys/net/*`、`/sys/kernel/*`、
      `/sys/fs/cgroup`（与 P1.5 合并）。
- [ ] P2.5 **`binfmt_misc`**（注册解释器；qemu-user/wine 类）、`name_to_handle_at/open_by_handle_at`(303/304)。
- [ ] P2.6 **`vmsplice`(278)**、`mlock2`(325)、`pkey_*`（ENOSYS/EINVAL）、`mseal`(462) 等小号。

---

## P3 — 按需大项 + 性能 + 可观测

- [ ] P3.1 **`io_uring`(425–427)** 评估：默认 ENOSYS（libuv/SQLite fallback）；若目标要求
      现代高性能 I/O 再做最小 `setup/enter/register`。
- [ ] P3.2 **`ptrace`(101) 子集**（ATTACH/GETREGS/SETREGS/PEEKDATA/CONT）、
      `process_vm_readv/writev`(310/311)、`userfaultfd`(323)、`pidfd_getfd`(438)。
- [ ] P3.3 **`futex_waitv/wait/wake/requeue`(449/454–456)**、`rseq` 切片（glibc 2.39+）。
- [ ] P3.4 **性能**：file-backed mmap 页缓存接 coreland `FileMap`（`OP_PAGE_GET/PUT`）；
      多线程服务端/事件批量处理；缺页批量映射；`LSRV_STATS` 前后对比。
- [ ] P3.5 **调试/可观测**：`perf_event_open`/`bpf`（ENOSYS）、`syslog(103)`/`dmesg`、
      `/proc/kallsyms` 类合成、`clock_adjtime`(305)/`adjtimex`(159)。
- [ ] P3.6 **明确不做（保持 ENOSYS/EPERM 并在文档写清）**：
      内核模块 `init_module/finit_module/delete_module/create_module/query_module/get_kernel_syms`、
      `kexec_load/kexec_file_load`、`swapon/swapoff`、`reboot`、`acct`、`quotactl`、
      `iopl/ioperm`、`modify_ldt/set_thread_area`、`vhangup`、`uselib/ustat/_sysctl/vserver/...`、
      `bpf`、`perf_event_open`、`memfd_secret`、`lsm_*`。

---

## 工作量估算

| 阶段 | 内容 | 新增行数（粗估） |
|---|---|---|
| P0 | 文件锁、inotify、xattr、/proc+/sys、memfd seals、POSIX timers、SysV IPC/mq、madvise、网络接入、PTY | 5,000–9,000 |
| P1 | mount 表/mnt_ns、overlay 多层、pid/uts/ipc/user/cgroup ns、cgroup2 fs、netns+netlink+netd、seccomp、mknod、/proc 容器视角 | 5,000–10,000 |
| P2 | 设备节点、AF_INET6、安全、binfmt_misc、小号 | 3,000–5,000 |
| P3 | io_uring/ptrace/userfaultfd（按需）、性能、可观测 | 2,000–4,000 |

合计新增 **15,000–28,000 行** → linuxserver 总量约 **27,000–40,000 行 Rust**
（对照：easyos 内核 36,045 行）。不含 coreland `netd`/`vfsd` 改造。

## 依赖与顺序

1. P0 全部（无依赖，先做；PTY 与 P1.1 的 `/dev/pts` 挂载可并行）。
2. P1.1 mount 表 → P1.2 overlay → P1.3 pid ns → P1.4 uts/user/cgroup ns → P1.5 cgroup2 fs →
   P1.7 seccomp → P1.8 mknod/clone3/unshare/setns → P1.9 /proc 容器视角 → P1.6 netns（最重，最后）。
3. P2 按需；P3 按需。

## 风险

- `runc`/`dockerd` 的探测式行为（`/proc/self/mountinfo`、`/sys/fs/cgroup/cgroup.controllers`、
  `CapEff`/`Seccomp` 字段）——缺一个细节就报难懂的错，需要逐项对照真实 Linux 输出。
- pid ns 牵动 `/proc`、`wait4`、`kill`、信号、`execve`，最易出回归；每次改动跑 `regress24`。
- netns/netlink + netd 改造跨 coreland，需要与上游协作（issue）。
- 性能：页缓存（FileMap）与多线程服务端不做，工具链/编译场景仍偏慢。

## 验收标准

- `tests/run_all.sh` 10 passed / 1 skipped；`unknown_baseline.json` 只降；
- 每个机制有 dual-run 探针（host oracle = guest）；
- `regress24` 24/24；
- P1 里程碑：`bwrap`/`unshare`/`runc`/`systemd-run` 在 zone 内通过，并有日志证据；
- 10 个 docker.io 镜像 rootfs 仍可运行（回归）。
