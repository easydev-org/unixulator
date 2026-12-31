
### 2026-12-31 14:15：B5 fork flake —— COW 日志证明父子栈 COW 正常，问题在子进程自身

- 加了 `cowbreak` 与 `fork protect partial` 调试（`LSRV_STATS` 下）：
  失败样本时间线（xfce-wayland 第 2 次失败）：
  ```
  fork child pid=7 ... parent=1
  cowbreak pid=7 pg=0x801fff3000 (栈) oldslot=3918   ← 子进程写栈，COW break 正常
  cowbreak pid=7 pg=0x700000254000 / 0x70000024b000 / 0x70000024a000  ← libc 数据页 COW
  p7 #UD #1 fip=0x700000011601c rax=0x111  (set_robust_list, libc _Fork)
  p7 #UD #2 fip=0x70000006f9c1 rax=0xe    (rt_sigprocmask; libc base=0x7000000300000 → off 0x3f9c1 ✓)
  faultraw pid=7 fip=7 rip=7 rsp=0x801fff3490 ... lastnrs=273,14
  ```
  即：**子进程栈页 COW 正常发生（子进程自己 break 了 0x801fff3000）**，父进程 fork 后也正常
  cowbreak 自己的栈页（pid=1 在稍后 break 0x801fff3000）。所以不是「父写栈覆盖子栈」。
  子进程在 `rt_sigprocmask`（_Fork 内）返回后，下一处执行跳到 7（=子进程 pid）。
  结合栈顶 `3, 0x7000000163b6, 0x801fff354c, 0x7000000120ee7, …`（ld.so `_dl_signal_exception` 附近），
  怀疑是 **fork 后子进程继续走 glibc 的 fork 返回路径（_Fork → __fork → fork@plt → x11_launcher run()）** 时，
  某处间接跳转/返回地址读到了 7（值 = 子进程 pid，恰好是 fork 的返回值，被父进程存在栈上某位置）。
  仍属 timing 相关（约 50% 复现），继续查 `_Fork` 返回后 glibc 的路径与 unixulator fork 的寄存器/内存写回。

- 新增 `tests/guest/fork_stress.c`（最小 fork+setenv+execv 循环复现器，用于在 zone 内快速验证 flake）。
