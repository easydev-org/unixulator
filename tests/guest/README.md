# guest-side test programs (B5 fork/exec diagnostics)

- `x11_launcher.c` — zone-side orchestrator (starts Xorg/Wayland compositor, wlscreencopy, XLAUNCH_* markers).
- `wlscreencopy.c` — minimal Wayland client probe.
- `fork_stress.c` — fork + setenv + execv loop (reproduces fork+exec failures in the zone).
- `fork_only.c` — fork + write + exit loop (pure fork, passes 40/40).
- `exec_only.c` — direct execv without fork (passes).
- `fork_ret.c` — fork + child/parent print self/child pids (exposes fork stack/data cross-talk: `PARENT self=56720`).
- `desk_check.c`, `desk_launch.c`, `kwin_capture.c`, `fb0_probe.c`, `x11demo.c`, `x11multi.c`, `xfce_check.c`, `xfce_launch.c`, `xfwm_launch.c`.

Build: `gcc -O2 -o <out> tests/guest/<name>.c` (wlscreencopy/kwin_capture need wayland-client protocol headers).
