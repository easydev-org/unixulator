# unixulator tools & guest test programs

Everything needed to build the linuxserver rootfs, boot a desktop zone in
easyos and run the 24-desktop matrix now lives in this repository (the
easy-os-cube repo is being retired).

## tools/
- `cubepack.py` — pack a rootfs directory into a CUBEIMG1 `rootfs.img`
  (used by `~/tmp/desks/run_wl.sh` / `run_desk.sh`).
- `arch_trim.py` — trim a full Arch rootfs to a desktop rootfs (bins/data
  lists; shared-library closure is checked by `tools/rootfs_closure.py`).
- `arch_fetch.py` — fetch an Arch rootfs image.
- `oci_import.py` — import an OCI rootfs layer.
- `rootfs_closure.py` — ELF DT_NEEDED closure gate (`--check` / `--src`).
- `build_payloads.sh` — rebuild `vdso/vdso.bin` + `fastlib/fastlib.so`
  from the `no_std` Rust sources in `guest/`.

## tests/guest/ — guest-side programs compiled into each desktop rootfs
- `x11_launcher.c` — zone-side orchestrator: starts Xorg/Wayland compositor,
  waits for the socket, starts `wlscreencopy`, emits `XLAUNCH_*` markers.
  Build: `gcc -O2 -o x11_launcher tests/guest/x11_launcher.c`.
- `wlscreencopy.c` — minimal Wayland client probe (`WL_CONNECTED`,
  `WL_OUTPUT`, `WL_KEEP_READY`, …).  Needs `xdg-shell-client.h` +
  `wlr-screencopy-client.h` (generated via wayland-scanner; the prebuilt
  binary is `~/tmp/desks/bin/wlscreencopy`).
- `desk_check.c`, `desk_launch.c` — X11 desktop check/launch (`DESK_DESKTOP_OK`).
- `kwin_capture.c` — Plasma D-Bus ScreenShot2 capture client.
- `fb0_probe.c`, `x11demo.c`, `x11multi.c`, `xfce_check.c`, `xfce_launch.c`,
  `xfwm_launch.c` — smaller probes/launchers.

## Build
- `tools/build_guest.sh [dest]` compiles the C guest programs (x11_launcher etc.)
  with plain gcc; `wlscreencopy`/`kwin_capture` need the wayland-client
  protocol headers from wayland-scanner and are prebuilt in `~/tmp/desks/bin`.
- `tools/build_payloads.sh` rebuilds vdso/fastlib (no_std Rust + ld).
