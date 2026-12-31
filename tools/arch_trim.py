#!/usr/bin/env python3
"""Prepare a trimmed Arch rootfs for unixulator zone boot (tools copied from easy-os-cube, now retired).

Usage: arch_trim.py <src_rootfs> <dst_rootfs> <desktop>
The source rootfs is a full Arch desktop image extracted with debugfs rdump.
We keep: the real desktop binaries + all their shared-library closure, the Xorg
server + fbdev/evdev drivers, the session's config/data (xkb, fonts, icons,
themes, dbus, xfce/lxqt/mate/etc. data), and our zone helpers (x11_launcher,
xfce_launch/xfce_check or the desktop's own session). Development headers, docs,
man pages, locales other than C/C.utf8, and unrelated packages are dropped.
"""
import os, re, shutil, subprocess, sys

src, dst, desktop = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]

# Desktop-specific binaries and session command
DESKTOPS = {
    "xfce": {
        "bins": ["usr/lib/Xorg", "usr/bin/xfwm4", "usr/bin/xfce4-panel", "usr/bin/xfdesktop",
                 "usr/bin/thunar", "usr/bin/xfce4-terminal", "usr/bin/xfce4-session",
                 "usr/bin/xfsettingsd", "usr/lib/xfce4/xfconf/xfconfd",
                 "usr/lib/xfce4/panel/wrapper-2.0", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session",
                 "usr/bin/dbus-launch", "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "plugins": "usr/lib/xfce4/panel/plugins",
        "data": ["etc/fonts", "etc/xdg/xfce4", "etc/xdg/menus", "etc/xdg/autostart", "etc/dbus-1",
                 "etc/passwd", "etc/group", "etc/machine-id", "etc/os-release", "etc/nsswitch.conf",
                 "etc/ld.so.conf", "etc/ld.so.conf.d", "etc/profile.d",
                 "usr/share/xfce4", "usr/share/xsessions", "usr/share/applications",
                 "usr/share/icons/Adwaita", "usr/share/icons/hicolor", "usr/share/icons/AdwaitaLegacy",
                 "usr/share/fonts", "usr/share/themes/Default", "usr/share/themes/Adwaita",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/lib/gtk-3.0", "usr/share/gtk-3.0",
                 "usr/share/desktop-directories", "usr/lib/xfce4/panel", "usr/lib/xfce4/session",
                 "usr/lib/xfce4/xfconf", "usr/lib/xfce4/notifyd", "usr/share/zoneinfo/UTC",
                 "usr/share/xfwm4"],
        "session": "xfce",
    },
    "i3": {
        "bins": ["usr/lib/Xorg", "usr/bin/i3", "usr/bin/i3-msg", "usr/bin/i3bar", "usr/bin/i3status", "usr/bin/xterm",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC"],
        "etc": ["etc/i3"],
        "session": "i3",
    },
    "sway": {
        "bins": ["usr/bin/sway", "usr/bin/swaymsg", "usr/bin/swaybar", "usr/bin/swaybg", "usr/bin/foot",
                 "usr/bin/Xwayland", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC"],
        "etc": ["etc/sway"],
        "session": "sway",
    },
    "labwc": {
        "bins": ["usr/bin/labwc", "usr/bin/Xwayland", "usr/bin/foot", "usr/bin/swaybg",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC"],
        "etc": ["etc/labwc", "usr/share/doc/labwc"],
        "session": "labwc",
    },
    "mate": {
        "bins": ["usr/lib/Xorg", "usr/bin/mate-session", "usr/bin/marco", "usr/bin/mate-panel",
                 "usr/bin/caja", "usr/bin/mate-terminal", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session",
                 "usr/bin/dbus-launch", "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas",
                 "usr/share/dbus-1", "usr/share/X11/xkb", "usr/share/X11/locale",
                 "usr/share/xkeyboard-config-2", "usr/lib/locale", "usr/lib/gio/modules",
                 "usr/lib/mate-settings-daemon", "usr/share/zoneinfo/UTC",
                 "usr/share/mate-panel", "usr/share/caja", "usr/share/marco", "usr/share/mate"],
        "session": "mate",
    },
    "lxqt": {
        "bins": ["usr/lib/Xorg", "usr/bin/startlxqt", "usr/bin/lxqt-session", "usr/bin/openbox",
                 "usr/bin/pcmanfm-qt", "usr/bin/qterminal", "usr/bin/lxqt-panel", "usr/bin/mkdir",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC"],
        "etc": ["etc/xdg/openbox"],
        "session": "lxqt",
    },
    "cinnamon": {
        "bins": ["usr/lib/Xorg", "usr/bin/cinnamon-session", "usr/bin/cinnamon", "usr/bin/cinnamon-settings-daemon",
                 "usr/lib/cinnamon-session/cinnamon-session-binary",
                 "usr/bin/muffin", "usr/bin/nemo", "usr/bin/cinnamon-launcher",
                 "usr/lib/dri/swrast_dri.so", "usr/lib/dri/kms_swrast_dri.so",
                 "usr/lib/dri/libdril_dri.so",
                 "usr/bin/cjs", "usr/lib/gvfsd", "usr/bin/pkill",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas",
                 "usr/share/dbus-1", "usr/share/X11/xkb", "usr/share/X11/locale",
                 "usr/share/xkeyboard-config-2", "usr/lib/locale", "usr/lib/gio/modules",
                 "usr/share/cinnamon", "usr/share/nemo", "usr/share/zoneinfo/UTC",
                 "usr/lib/girepository-1.0", "usr/lib/cjs/girepository-1.0",
                 "usr/lib/gvfs", "usr/share/xml/iso-codes"],
        "extra_libs": ["libEGL.so.1", "libEGL_mesa.so.0", "libGL.so.1", "libGLX.so.0",
                       "libGLX_mesa.so.0", "libGLESv2.so.2", "libGLdispatch.so.0",
                       "libgbm.so.1", "libdrm.so.2", "libglapi.so.0",
                       "libibus-1.0.so.5", "libfuse3.so.4", "libaccountsservice.so.1",
                       "libupower-glib.so.3", "libgnome-desktop-3.so.20", "libcinnamon-desktop.so.4",
                       "libgweather-4.so.0", "libpolkit-agent-1.so.0", "libpolkit-gobject-1.so.0"],
        "session": "cinnamon",
    },
}
DESKTOPS.update({
    "cinnamon-wayland": {
        "bins": ["usr/bin/cinnamon", "usr/bin/cinnamon-session",
                 "usr/lib/cinnamon-session/cinnamon-session-binary",
                 "usr/bin/nemo", "usr/bin/cjs", "usr/lib/gvfsd", "usr/bin/pkill",
                 "usr/lib/dri/swrast_dri.so", "usr/lib/dri/kms_swrast_dri.so",
                 "usr/lib/dri/libdril_dri.so",
                 "usr/bin/Xwayland",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas",
                 "usr/share/dbus-1", "usr/share/X11/xkb", "usr/share/X11/locale",
                 "usr/share/xkeyboard-config-2", "usr/lib/locale", "usr/lib/gio/modules",
                 "usr/share/cinnamon", "usr/share/nemo", "usr/share/zoneinfo/UTC",
                 "usr/lib/girepository-1.0", "usr/lib/cjs/girepository-1.0",
                 "usr/lib/gvfs", "usr/share/xml/iso-codes",
                 "usr/share/cinnamon-session"],
        "extra_libs": ["libEGL.so.1", "libEGL_mesa.so.0", "libGL.so.1", "libGLX.so.0",
                       "libGLX_mesa.so.0", "libGLESv2.so.2", "libGLdispatch.so.0",
                       "libgbm.so.1", "libdrm.so.2", "libglapi.so.0",
                       "libibus-1.0.so.5", "libfuse3.so.4", "libaccountsservice.so.1",
                       "libupower-glib.so.3", "libgnome-desktop-3.so.20", "libcinnamon-desktop.so.4",
                       "libgweather-4.so.0", "libpolkit-agent-1.so.0", "libpolkit-gobject-1.so.0",
                       "libwayland-client.so.0", "libwayland-server.so.0", "libwayland-egl.so.1",
                       "libxkbcommon.so.0", "libinput.so.10", "libudev.so.1",
                       "libwlroots-0.20.so", "libpixman-1.so.0", "libepoxy.so.0"],
        "session": "cinnamon-wayland",
    },
    "mangowm": {
        "bins": ["usr/bin/mango", "usr/bin/foot", "usr/bin/swaybg", "usr/bin/Xwayland",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/mango"],
        "etc": ["etc/mango"],
        "extra_libs": ["libwlroots-0.20.so"],
        "session": "mangowm",
    },
    "hyprland": {
        "bins": ["usr/bin/Hyprland", "usr/bin/start-hyprland", "usr/bin/foot", "usr/bin/swaybg",
                 "usr/bin/Xwayland",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/hypr", "usr/share/hyprland", "usr/lib/hyprland"],
        "etc": ["etc/hypr", "etc/xdg/hypr"],
        "extra_libs": ["libaquamarine.so.15", "libhyprutils.so.13", "libhyprcursor.so.0",
                       "libhyprgraphics.so.6", "libGLESv2.so.2", "libEGL.so.1"],
        "session": "hyprland",
    },
    "gnome": {
        "bins": ["usr/bin/gnome-shell", "usr/bin/gnome-session", "usr/bin/mutter",
                 "usr/bin/gnome-terminal", "usr/bin/foot", "usr/bin/nautilus",
                 "usr/bin/cjs", "usr/lib/gvfsd", "usr/bin/pkill",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true",
                 "usr/bin/Xwayland", "usr/bin/xkbcomp"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/gnome-shell", "usr/share/gnome-session", "usr/lib/gnome-shell",
                 "usr/lib/girepository-1.0", "usr/lib/mutter-51",
                 "usr/lib/cjs/girepository-1.0", "usr/lib/gjs/girepository-1.0",
                 "usr/lib/gvfs", "usr/share/xml/iso-codes", "usr/share/gnome-shell",
                 "usr/lib/gweather-locations", "usr/libexec"],
        "plugins": "usr/lib/gnome-shell",
        "extra_libs": ["libmutter-51.so.0", "libshell-51.so", "libst-51.so", "libgvc.so",
                       "libEGL.so.1", "libEGL_mesa.so.0", "libGLESv2.so.2", "libgbm.so.1",
                       "libdrm.so.2", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-egl.so.1", "libxkbcommon.so.0", "libinput.so.10",
                       "libudev.so.1", "libpixman-1.so.0", "libepoxy.so.0",
                       "libfuse3.so.4", "libaccountsservice.so.1", "libibus-1.0.so.5"],
        "session": "gnome",
    },
    "phosh": {
        "bins": ["usr/bin/phoc", "usr/bin/phosh-session", "usr/bin/gnome-shell",
                 "usr/bin/gnome-session", "usr/bin/mutter",
                 "usr/bin/foot", "usr/bin/nautilus", "usr/bin/cjs", "usr/lib/gvfsd", "usr/bin/pkill",
                 "usr/bin/Xwayland", "usr/bin/xkbcomp",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/gnome-shell", "usr/share/gnome-session", "usr/lib/gnome-shell",
                 "usr/lib/girepository-1.0", "usr/lib/mutter-51",
                 "usr/lib/cjs/girepository-1.0", "usr/lib/gjs/girepository-1.0",
                 "usr/lib/gvfs", "usr/share/xml/iso-codes", "usr/lib/gweather-locations",
                 "usr/share/phosh", "usr/lib/phosh", "usr/libexec"],
        "etc": ["etc/phosh"],
        "plugins": "usr/lib/gnome-shell",
        "extra_libs": ["libmutter-51.so.0", "libshell-51.so", "libst-51.so", "libgvc.so",
                       "libEGL.so.1", "libEGL_mesa.so.0", "libGLESv2.so.2", "libgbm.so.1",
                       "libdrm.so.2", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-egl.so.1", "libxkbcommon.so.0", "libinput.so.10",
                       "libudev.so.1", "libpixman-1.so.0", "libepoxy.so.0",
                       "libfuse3.so.4", "libaccountsservice.so.1", "libibus-1.0.so.5",
                       "libdconf.so.1", "libgweather-4.so.0", "libgnome-desktop-3.so.20",
                       "libupower-glib.so.3"],
        "session": "phosh",
    },
    "deepin": {
        "bins": ["usr/bin/kwin_x11", "usr/bin/kwin_wayland", "usr/bin/dde-session",
                 "usr/bin/dde-shell", "usr/bin/dde-desktop", "usr/bin/dde-dock",
                 "usr/bin/dde-file-manager", "usr/bin/dde-control-center",
                 "usr/lib/Xorg", "usr/bin/xkbcomp",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/wayland-sessions", "usr/share/applications",
                 "usr/share/icons/Adwaita", "usr/share/icons/hicolor", "usr/share/fonts",
                 "usr/share/themes", "usr/share/mime", "usr/share/glib-2.0/schemas",
                 "usr/share/dbus-1", "usr/share/X11/xkb", "usr/share/X11/locale",
                 "usr/share/xkeyboard-config-2", "usr/lib/locale", "usr/lib/gio/modules",
                 "usr/share/zoneinfo/UTC", "usr/share/dde", "usr/share/deepin",
                 "usr/lib/dde-dock", "usr/lib/dde-shell", "usr/lib/dde-session-ctl",
                 "usr/lib/dde-application-manager", "usr/lib/dde-file-manager",
                 "usr/lib/dde-control-center", "usr/lib/dde-grand-search-daemon",
                 "usr/lib/dde-widgets", "usr/share/treeland", "usr/lib/treeland",
                 "usr/lib/qt6", "usr/lib/qt6/plugins", "usr/lib/treeland/plugins"],
        "extra_libs": ["libEGL.so.1", "libEGL_mesa.so.0", "libGLESv2.so.2", "libgbm.so.1",
                       "libdrm.so.2", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-egl.so.1", "libxkbcommon.so.0", "libinput.so.10",
                       "libudev.so.1", "libpixman-1.so.0", "libepoxy.so.0",
                       "libdde-wlroots.so.0", "libtreeland.so.0",
                       "libQt6Core.so.6", "libQt6Gui.so.6", "libQt6Widgets.so.6",
                       "libQt6Quick.so.6", "libQt6Qml.so.6", "libQt6WaylandClient.so.6"],
        "session": "deepin",
    },
    "plasma-mobile": {
        "bins": ["usr/bin/kwin_wayland", "usr/bin/kwin_wayland_wrapper", "usr/bin/plasmashell",
                 "usr/bin/startplasma-wayland", "usr/bin/startplasmamobile",
                 "usr/bin/plasma-mobile-initial-start", "usr/bin/ksmserver", "usr/bin/kded6",
                 "usr/bin/kglobalacceld", "usr/bin/qdbus6", "usr/bin/kwriteconfig6",
                 "usr/bin/foot", "usr/lib/plasma-dbus-run-session-if-needed",
                 "usr/bin/Xwayland", "usr/bin/xkbcomp",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/plasma", "usr/share/plasma-mobile", "usr/share/kwin",
                 "usr/share/kservices6", "usr/share/kglobalaccel", "usr/share/config",
                 "usr/share/knotifications6", "usr/share/kpackage", "usr/share/color-schemes",
                 "usr/share/aurorae", "usr/share/kconf_update", "usr/share/icons/breeze",
                 "usr/share/icons/breeze-dark", "usr/share/plasma/phone",
                 "usr/lib/qt6", "usr/lib/kwin", "usr/lib/qt6/plugins",
                 "usr/lib/plasma", "usr/lib/qt6/qml"],
        "extra_libs": ["libEGL.so.1", "libEGL_mesa.so.0", "libGLESv2.so.2", "libgbm.so.1",
                       "libdrm.so.2", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-egl.so.1", "libxkbcommon.so.0", "libinput.so.10",
                       "libudev.so.1", "libpixman-1.so.0", "libepoxy.so.0",
                       "libQt6Core.so.6", "libQt6Gui.so.6", "libQt6Widgets.so.6",
                       "libQt6Quick.so.6", "libQt6Qml.so.6", "libQt6WaylandClient.so.6",
                       "libKF6CoreAddons.so.6", "libKF6ConfigCore.so.6"],
        "session": "plasma-mobile",
    },
    "plasma": {
        "bins": ["usr/bin/kwin_wayland", "usr/bin/kwin_wayland_wrapper", "usr/bin/plasmashell",
                 "usr/bin/startplasma-wayland", "usr/bin/ksmserver", "usr/bin/kded6",
                 "usr/bin/kglobalacceld", "usr/bin/qdbus6", "usr/bin/kwriteconfig6",
                 "usr/bin/foot", "usr/lib/plasma-dbus-run-session-if-needed",
                 "usr/bin/Xwayland", "usr/bin/xkbcomp",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/plasma", "usr/share/kwin", "usr/share/kservices6",
                 "usr/share/kglobalaccel", "usr/share/config", "usr/share/knotifications6",
                 "usr/share/kpackage", "usr/share/color-schemes", "usr/share/aurorae",
                 "usr/share/kconf_update", "usr/share/icons/breeze", "usr/share/icons/breeze-dark",
                 "usr/lib/qt6", "usr/lib/kwin", "usr/lib/qt6/plugins",
                 "usr/lib/plasma", "usr/lib/qt6/qml"],
        "extra_libs": ["libEGL.so.1", "libEGL_mesa.so.0", "libGLESv2.so.2", "libgbm.so.1",
                       "libdrm.so.2", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-egl.so.1", "libxkbcommon.so.0", "libinput.so.10",
                       "libudev.so.1", "libpixman-1.so.0", "libepoxy.so.0",
                       "libQt6Core.so.6", "libQt6Gui.so.6", "libQt6Widgets.so.6",
                       "libQt6Quick.so.6", "libQt6Qml.so.6", "libQt6WaylandClient.so.6",
                       "libKF6CoreAddons.so.6", "libKF6ConfigCore.so.6"],
        "session": "plasma",
    },
    "plasma-bigscreen": {
        "bins": ["usr/bin/kwin_wayland", "usr/bin/kwin_wayland_wrapper", "usr/bin/plasmashell",
                 "usr/bin/startplasma-wayland", "usr/bin/plasma-bigscreen-wayland",
                 "usr/bin/ksmserver", "usr/bin/kded6", "usr/bin/kglobalacceld",
                 "usr/bin/qdbus6", "usr/bin/kwriteconfig6", "usr/bin/foot",
                 "usr/lib/plasma-dbus-run-session-if-needed",
                 "usr/bin/Xwayland", "usr/bin/xkbcomp",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/plasma", "usr/share/kwin", "usr/share/kservices5", "usr/share/kservices6",
                 "usr/share/kglobalaccel", "usr/share/config", "usr/share/knotifications6",
                 "usr/share/kpackage", "usr/share/color-schemes", "usr/share/aurorae",
                 "usr/share/kconf_update", "usr/lib/qt6", "usr/lib/kwin", "usr/lib/qt6/plugins",
                 "usr/share/icons/breeze", "usr/share/icons/breeze-dark", "usr/share/xdg",
                 "usr/lib/plasma", "usr/lib/systemd/user", "usr/lib/qt6/qml"],
        "extra_libs": ["libEGL.so.1", "libEGL_mesa.so.0", "libGLESv2.so.2", "libgbm.so.1",
                       "libdrm.so.2", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-egl.so.1", "libxkbcommon.so.0", "libinput.so.10",
                       "libudev.so.1", "libpixman-1.so.0", "libepoxy.so.0",
                       "libQt6Core.so.6", "libQt6Gui.so.6", "libQt6Widgets.so.6",
                       "libQt6Quick.so.6", "libQt6Qml.so.6", "libQt6WaylandClient.so.6",
                       "libKF6CoreAddons.so.6", "libKF6ConfigCore.so.6"],
        "session": "plasma-bigscreen",
    },
    "wayfire": {
        "bins": ["usr/bin/wayfire", "usr/bin/wayfire-plugin", "usr/bin/foot", "usr/bin/swaybg",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/wayfire"],
        "etc": ["etc/wayfire"],
        "session": "wayfire",
    },
    "qtile": {
        "bins": ["usr/lib/Xorg", "usr/bin/qtile", "usr/bin/python3", "usr/bin/xterm",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/lib/python3.14"],
        "etc": ["etc/xdg/qtile", "etc/qtile"],
        "extra_libs": ["libpango-1.0.so.0", "libpangocairo-1.0.so.0", "libpangoft2-1.0.so.0",
                       "libgobject-2.0.so.0", "libglib-2.0.so.0", "libcairo.so.2",
                       "libffi.so.8", "libgdk_pixbuf-2.0.so.0", "libfontconfig.so.1",
                       "libfreetype.so.6", "libharfbuzz.so.0", "libxcb.so.1", "libX11.so.6",
                       "libX11-xcb.so.1", "libxcb-render.so.0", "libxcb-shm.so.0"],
        "session": "qtile",
    },
    "qtile-wayland": {
        "bins": ["usr/bin/qtile", "usr/bin/python3", "usr/bin/foot",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/bash", "usr/bin/env", "usr/bin/true", "usr/bin/Xwayland"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/lib/python3.14"],
        "etc": ["etc/xdg/qtile", "etc/qtile"],
        "extra_libs": ["libpango-1.0.so.0", "libpangocairo-1.0.so.0", "libpangoft2-1.0.so.0",
                       "libgobject-2.0.so.0", "libglib-2.0.so.0", "libcairo.so.2",
                       "libffi.so.8", "libgdk_pixbuf-2.0.so.0", "libfontconfig.so.1",
                       "libfreetype.so.6", "libharfbuzz.so.0", "libxcb.so.1", "libX11.so.6",
                       "libX11-xcb.so.1", "libxcb-render.so.0", "libxcb-shm.so.0",
                       "libxcb-xfixes.so.0", "libxcb-randr.so.0", "libxcb-xkb.so.1",
                       "libxkbcommon.so.0", "libxkbcommon-x11.so.0", "libwlroots-0.20.so",
                       "libpixman-1.so.0", "libwayland-client.so.0", "libwayland-server.so.0",
                       "libwayland-cursor.so.0", "libwayland-egl.so.1", "libinput.so.10",
                       "libxkbregistry.so.0", "libudev.so.1",
                       "libXfont2.so.2", "libxcvt.so.0", "libxshmfence.so.1", "libepoxy.so.0",
                       "libei.so.1", "liboeffis.so.1", "libdecor-0.so.0", "libnettle.so.9",
                       "libtirpc.so.3", "libXau.so.6", "libdrm.so.2", "libgbm.so.1",
                       "libGL.so.1", "libGLX.so.0", "libGLdispatch.so.0", "libEGL.so.1"],
        "session": "qtile-wayland",
    },
    "xfce-wayland": {
        "bins": ["usr/bin/startxfce4", "usr/bin/xfce4-session", "usr/bin/xfwm4", "usr/bin/xfce4-panel",
                 "usr/bin/xfdesktop", "usr/bin/thunar", "usr/bin/xfce4-terminal", "usr/bin/xfsettingsd",
                 "usr/bin/labwc", "usr/bin/foot", "usr/bin/Xwayland",
                 "usr/lib/xfce4/xfconf/xfconfd", "usr/lib/xfce4/panel/wrapper-2.0",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "plugins": "usr/lib/xfce4/panel/plugins",
        "data": ["etc/fonts", "etc/xdg/xfce4", "etc/xdg/menus", "etc/xdg/autostart", "etc/dbus-1",
                 "etc/passwd", "etc/group", "etc/machine-id", "etc/os-release", "etc/nsswitch.conf",
                 "etc/ld.so.conf", "etc/ld.so.conf.d", "etc/profile.d",
                 "usr/share/xfce4", "usr/share/xsessions", "usr/share/wayland-sessions",
                 "usr/share/applications", "usr/share/icons/Adwaita", "usr/share/icons/hicolor",
                 "usr/share/icons/AdwaitaLegacy", "usr/share/fonts", "usr/share/themes/Default",
                 "usr/share/themes/Adwaita", "usr/share/mime", "usr/share/glib-2.0/schemas",
                 "usr/share/dbus-1", "usr/share/X11/xkb", "usr/share/X11/locale",
                 "usr/share/xkeyboard-config-2", "usr/lib/locale", "usr/lib/gio/modules",
                 "usr/lib/gtk-3.0", "usr/share/gtk-3.0", "usr/share/desktop-directories",
                 "usr/lib/xfce4/panel", "usr/lib/xfce4/session", "usr/lib/xfce4/xfconf",
                 "usr/lib/xfce4/notifyd", "usr/share/zoneinfo/UTC", "usr/share/xfwm4"],
        "etc": ["etc/labwc"],
        "session": "xfce-wayland",
    },
})
DESKTOPS.update({
    "flashback": {
        "bins": ["usr/lib/Xorg", "usr/bin/gnome-session", "usr/bin/gnome-flashback", "usr/bin/metacity",
                 "usr/bin/gnome-panel", "usr/bin/nautilus", "usr/bin/gnome-terminal",
                 "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
                 "usr/lib/gvfsd", "usr/bin/pkill",
                 "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/gnome-panel", "usr/share/gnome-flashback", "usr/share/nautilus",
                 "usr/share/metacity", "usr/share/gnome-shell", "usr/share/gnome-session",
                 "usr/lib/gvfs", "usr/lib/girepository-1.0"],
        "extra_libs": ["libfuse3.so.4", "libgnome-desktop-3.so.20", "libupower-glib.so.3",
                       "libaccountsservice.so.1"],
        "etc": ["etc/xdg/gnome-flashback", "etc/xdg/metacity"],
        "session": "flashback",
    },
    "enlightenment": {
        "bins": ["usr/lib/Xorg", "usr/bin/enlightenment", "usr/bin/enlightenment_start",
                 "usr/bin/efreetd",
                 "usr/bin/terminology", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session",
                 "usr/bin/dbus-launch", "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/xsessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/enlightenment", "usr/share/terminology", "usr/share/elementary",
                 "usr/lib/enlightenment",
                 "usr/lib/evas", "usr/lib/ecore_evas", "usr/lib/edje", "usr/lib/elementary",
                 "usr/lib/efreet"],
        "etc": ["etc/enlightenment", "etc/xdg/enlightenment"],
        "extra_libs": ["libbluetooth.so.3"],
        "session": "enlightenment",
    },
    "budgie": {
        "bins": ["usr/bin/budgie-desktop", "usr/bin/budgie-panel", "usr/bin/budgie-session",
                 "usr/bin/startbudgielabwc", "usr/bin/labwc", "usr/bin/swaybg", "usr/bin/foot",
                 "usr/bin/Xwayland", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session",
                 "usr/bin/dbus-launch", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/budgie-desktop", "usr/share/budgie-session", "usr/share/labwc"],
        "etc": ["etc/xdg/labwc", "etc/xdg/budgie"],
        "session": "budgie",
    },
    "lxqt-wayland": {
        "bins": ["usr/bin/startlxqtwayland", "usr/bin/labwc", "usr/bin/lxqt-panel", "usr/bin/lxqt-session",
                 "usr/bin/pcmanfm-qt", "usr/bin/qterminal", "usr/bin/foot", "usr/bin/swaybg",
                 "usr/bin/Xwayland", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session",
                 "usr/bin/dbus-launch", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
        "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
                 "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
                 "usr/share/wayland-sessions", "usr/share/applications", "usr/share/icons/Adwaita",
                 "usr/share/icons/hicolor", "usr/share/fonts", "usr/share/themes",
                 "usr/share/mime", "usr/share/glib-2.0/schemas", "usr/share/dbus-1",
                 "usr/share/X11/xkb", "usr/share/X11/locale", "usr/share/xkeyboard-config-2",
                 "usr/lib/locale", "usr/lib/gio/modules", "usr/share/zoneinfo/UTC",
                 "usr/share/lxqt", "usr/share/labwc"],
        "etc": ["etc/xdg/labwc", "etc/xdg/lxqt"],
        "session": "lxqt-wayland",
    },
})
DEFAULT = {
    "bins": ["usr/lib/Xorg", "usr/bin/dbus-daemon", "usr/bin/dbus-run-session", "usr/bin/dbus-launch",
             "usr/bin/xkbcomp", "usr/bin/bash", "usr/bin/env", "usr/bin/true"],
    "data": ["etc/fonts", "etc/xdg", "etc/dbus-1", "etc/passwd", "etc/group", "etc/machine-id",
             "etc/os-release", "etc/nsswitch.conf", "etc/ld.so.conf", "etc/ld.so.conf.d",
             "usr/share/xsessions", "usr/share/wayland-sessions", "usr/share/applications",
             "usr/share/icons/Adwaita", "usr/share/icons/hicolor", "usr/share/fonts",
             "usr/share/themes/Default", "usr/share/mime", "usr/share/glib-2.0/schemas",
             "usr/share/dbus-1", "usr/share/X11/xkb", "usr/share/X11/locale",
             "usr/share/xkeyboard-config-2", "usr/lib/locale", "usr/lib/gio/modules",
             "usr/share/zoneinfo/UTC"],
    "session": "generic",
}
cfg = DESKTOPS.get(desktop, DEFAULT)

if os.path.exists(dst):
    shutil.rmtree(dst)
os.makedirs(dst)

# Extra Arch packages fetched for Xorg fbdev/evdev drivers (must match xorg-server ABI)
EXTRA_PKGS = os.environ.get("ARCH_EXTRA_PKGS", "/tmp/archpkgs")

def resolve(vpath):
    p = os.path.join(src, vpath.lstrip("/"))
    if os.path.exists(p):
        return os.path.realpath(p)
    return None

def copy_file(real):
    if not real:
        return
    rel = os.path.relpath(real, src)
    if rel.startswith(".."):
        return
    out = os.path.join(dst, rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if not os.path.exists(out):
        shutil.copy2(real, out)

def copy_tree(vpath):
    sp = os.path.join(src, vpath.lstrip("/"))
    if not os.path.lexists(sp):
        return
    dp = os.path.join(dst, vpath.lstrip("/"))
    if os.path.islink(sp):
        os.makedirs(os.path.dirname(dp), exist_ok=True)
        if not os.path.lexists(dp):
            os.symlink(os.readlink(sp), dp)
        return
    if os.path.isfile(sp):
        copy_file(sp)
        return
    for root, dirs, files in os.walk(sp):
        rel = os.path.relpath(root, src)
        droot = os.path.join(dst, rel)
        os.makedirs(droot, exist_ok=True)
        for n in files:
            p = os.path.join(root, n)
            q = os.path.join(droot, n)
            if os.path.islink(p):
                if not os.path.lexists(q):
                    os.symlink(os.readlink(p), q)
            elif os.path.isfile(p):
                if not os.path.exists(q):
                    shutil.copy2(p, q)

# symlink skeleton
for lnk, tgt in [("bin", "usr/bin"), ("sbin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib")]:
    os.symlink(tgt, os.path.join(dst, lnk))
for d in ["etc", "tmp", "root", "var/lib/dbus", "var/lib/xkb", "var/tmp", "proc", "sys", "dev", "run",
          "usr/bin", "usr/sbin", "usr/lib", "usr/lib/xorg/modules/drivers", "usr/lib/xorg/modules/input",
          "usr/lib/xorg/modules/extensions", "usr/share", "opt", "home/vmuser"]:
    os.makedirs(os.path.join(dst, d), exist_ok=True)

# Xorg server and modules (Arch xorg-server 26.1 + ABI-matched fbdev/evdev drivers)
for vp in ["usr/lib/Xorg", "usr/lib/xorg/protocol.txt"]:
    real = resolve(vp)
    if real:
        copy_file(real)
        if vp == "usr/lib/Xorg":
            # the zone launcher execs /usr/lib/xorg/Xorg
            out = os.path.join(dst, "usr/lib/xorg/Xorg")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copy2(real, out)
        sp = os.path.join(src, vp.lstrip("/"))
        dp = os.path.join(dst, vp.lstrip("/"))
        if os.path.islink(sp) and not os.path.lexists(dp):
            os.symlink(os.readlink(sp), dp)
for moddir in ["usr/lib/xorg/modules", "usr/lib/xorg/modules/drivers", "usr/lib/xorg/modules/input",
               "usr/lib/xorg/modules/extensions"]:
    sp = os.path.join(src, moddir)
    if os.path.isdir(sp):
        for n in os.listdir(sp):
            p = os.path.join(sp, n)
            if os.path.isfile(p) and (n.endswith(".so") or n.endswith(".conf")):
                copy_file(p)
# The fetched xorg-server (xs) is the same release as the fetched fbdev/evdev
# drivers; use its Xorg binary so the module ABI versions match the image.
xs_xorg = os.path.join(EXTRA_PKGS, "xs/usr/lib/Xorg")
if os.path.exists(xs_xorg):
    for rel in ["usr/lib/Xorg", "usr/lib/xorg/Xorg"]:
        out = os.path.join(dst, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        shutil.copy2(xs_xorg, out)

# ABI-matched fbdev/evdev drivers from fetched Arch packages
for pkgdir in [EXTRA_PKGS + "/x", EXTRA_PKGS + "/xs"]:
    md = os.path.join(pkgdir, "usr/lib/xorg/modules")
    if os.path.isdir(md):
        for root, dirs, files in os.walk(md):
            rel = os.path.relpath(root, pkgdir)
            for n in files:
                if n.endswith(".so"):
                    out = os.path.join(dst, rel, n)
                    os.makedirs(os.path.dirname(out), exist_ok=True)
                    shutil.copy2(os.path.join(root, n), out)

# needed binaries
libs = set()
missing = []
def ldd_libs(rel_in_src):
    try:
        out = subprocess.check_output(["chroot", src, "/usr/bin/bash", "-c",
                                       "LD_LIBRARY_PATH=/usr/lib ldd %s 2>&1 || true" % rel_in_src],
                                      text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return set()
    s = set()
    for line in out.splitlines():
        m = re.search(r"=>\s+(/\S+)", line) or re.match(r"\s*(/\S+\.so\S*)", line)
        if m and m.group(1).startswith("/"):
            s.add(m.group(1))
    return s

for vp in cfg["bins"]:
    real = resolve(vp)
    if not real:
        missing.append(vp)
        continue
    copy_file(real)
    sp = os.path.join(src, vp.lstrip("/"))
    dp = os.path.join(dst, vp.lstrip("/"))
    if os.path.islink(sp) and not os.path.lexists(dp):
        os.makedirs(os.path.dirname(dp), exist_ok=True)
        os.symlink(os.readlink(sp), dp)
    libs |= ldd_libs("/" + os.path.relpath(real, src))

# dconf-service is activated by D-Bus (ca.desrt.dconf) and lives at
# usr/lib/dconf-service on Arch; without it every GTK/GIO app blocks on the
# dconf activation timeout.
for _dc in ["usr/lib/dconf-service", "usr/libexec/dconf-service"]:
    _r = resolve(_dc)
    if _r:
        copy_file(_r)
        libs |= ldd_libs("/" + os.path.relpath(_r, src))

# gvfsd/gvfsd-fuse link libgvfscommon/libgvfsdaemon from usr/lib/gvfs;
# glibc does not search that subdir, so place copies in usr/lib.
for _gv in ["usr/lib/gvfs/libgvfscommon.so", "usr/lib/gvfs/libgvfsdaemon.so"]:
    _r = resolve(_gv)
    if _r:
        copy_file(_r)
        _out = os.path.join(dst, "usr/lib", os.path.basename(_gv))
        if not os.path.exists(_out):
            shutil.copy2(_r, _out)

# desktop plugins (all .so in plugin dir)
if cfg.get("plugins"):
    sp = os.path.join(src, cfg["plugins"])
    if os.path.isdir(sp):
        for n in os.listdir(sp):
            p = os.path.join(sp, n)
            if os.path.isfile(p) and n.endswith(".so"):
                copy_file(p)
                libs |= ldd_libs("/" + os.path.relpath(os.path.realpath(p), src))

# Mesa software rasterizer: dri/swrast_dri.so is dlopen()ed by libEGL/libGLX_mesa
# and links libgallium-*.so + libLLVM; copy them and let the closure below pull
# in their dependencies.
if cfg.get("session") in ("cinnamon", "cinnamon-wayland", "hyprland", "mangowm", "gnome", "phosh", "plasma-bigscreen", "plasma", "plasma-mobile", "niri"):
    # GLVND EGL vendor JSON (needed for EGL_MESA_platform_surfaceless)
    glvnd_src = os.path.join(src, "usr/share/glvnd")
    if os.path.isdir(glvnd_src):
        for root, dirs, files in os.walk(glvnd_src):
            rel = os.path.relpath(root, src)
            outd = os.path.join(dst, rel)
            os.makedirs(outd, exist_ok=True)
            for n in files:
                shutil.copy2(os.path.join(root, n), os.path.join(outd, n))
    dri_src = os.path.join(src, "usr/lib/dri")
    dri_dst = os.path.join(dst, "usr/lib/dri")
    if os.path.isdir(dri_src):
        os.makedirs(dri_dst, exist_ok=True)
        for n in ("swrast_dri.so", "kms_swrast_dri.so", "libdril_dri.so"):
            sp2 = os.path.join(dri_src, n)
            if os.path.exists(sp2):
                real = os.path.realpath(sp2)
                shutil.copy2(real, os.path.join(dri_dst, n))
                libs |= ldd_libs("/" + os.path.relpath(real, src))
    for n in os.listdir(os.path.join(src, "usr/lib")):
        if n.startswith("libgallium-") and n.endswith(".so"):
            libs.add("/usr/lib/" + n)
    for n in ("libEGL_mesa.so.0", "libGLX_mesa.so.0", "libgbm.so.1", "libglapi.so.0"):
        if os.path.exists(os.path.join(src, "usr/lib", n)):
            libs.add("/usr/lib/" + n)
    # Every GIR typelib names the shared library it wraps; GJS fails to use a
    # namespace when that library is absent ("Unsupported type void, deriving
    # from fundamental void"). Add all of them from the source tree.
    for troot in ("usr/lib/girepository-1.0", "usr/lib/gjs/girepository-1.0",
                  "usr/lib/cjs/girepository-1.0", "usr/lib/gnome-shell/girepository-1.0",
                  "usr/lib/mutter-51", "usr/lib/cinnamon", "usr/lib/muffin"):
        td = os.path.join(src, troot)
        if not os.path.isdir(td):
            continue
        for fn in os.listdir(td):
            if not fn.endswith(".typelib"):
                continue
            try:
                data = open(os.path.join(td, fn), "rb").read()
            except OSError:
                continue
            for m in re.finditer(rb"lib[A-Za-z0-9_+.-]+\.so(?:\.[0-9]+)*", data):
                nm = m.group(0).decode()
                for cand in (os.path.join(src, "usr/lib", nm),):
                    if os.path.exists(cand) and ("/usr/lib/" + nm) not in libs:
                        libs.add("/usr/lib/" + nm)
    gbm_src = os.path.join(src, "usr/lib/gbm")
    if os.path.isdir(gbm_src):
        gbm_dst = os.path.join(dst, "usr/lib/gbm")
        os.makedirs(gbm_dst, exist_ok=True)
        for n in os.listdir(gbm_src):
            sp2 = os.path.join(gbm_src, n)
            if os.path.isfile(sp2):
                shutil.copy2(sp2, os.path.join(gbm_dst, n))
                libs |= ldd_libs("/" + os.path.relpath(sp2, src))

# extra dlopen()ed libraries per session (ctypes/cffi load these by soname, so
# they are not DT_NEEDED of any shipped binary)
for lib in cfg.get("extra_libs", []):
    for base in [src, "/tmp/archroot"]:
        for cand in [os.path.join(base, "usr/lib", lib), os.path.join(base, "usr/lib/x86_64-linux-gnu", lib)]:
            if os.path.exists(cand):
                libs.add("/usr/lib/" + lib)
                break
        else:
            continue
        break

# lib closure (worklist: never mutate the set being iterated)
seen = set()
while True:
    todo = [l for l in libs if l not in seen]
    if not todo:
        break
    for l in todo:
        seen.add(l)
        real = resolve(l)
        if not real:
            real = resolve("/usr/lib/" + os.path.basename(l))
        if not real:
            continue
        copy_file(real)
        sp = os.path.join(src, l.lstrip("/"))
        dp = os.path.join(dst, l.lstrip("/"))
        if os.path.islink(sp) and not os.path.lexists(dp):
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            os.symlink(os.readlink(sp), dp)
        libs |= ldd_libs("/" + os.path.relpath(real, src))

# Desktop compositor plugin dirs (muffin/cinnamon load libs by path, not as
# DT_NEEDED): copy /usr/lib/muffin, /usr/lib/cinnamon and their deps.
for plugdir in ["usr/lib/muffin", "usr/lib/cinnamon", "usr/lib/cinnamon-session", "usr/lib/wayfire", "usr/lib/gvfs", "usr/lib/cjs"]:
    sp = os.path.join(src, plugdir)
    if os.path.isdir(sp):
        for root, dirs, files in os.walk(sp):
            rel = os.path.relpath(root, src)
            for n in files:
                p = os.path.join(root, n)
                out = os.path.join(dst, rel, n)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                if os.path.islink(p):
                    if not os.path.lexists(out):
                        os.symlink(os.readlink(p), out)
                elif os.path.isfile(p) and not os.path.exists(out):
                    shutil.copy2(p, out)
                if n.endswith(".so"):
                    libs |= ldd_libs("/" + os.path.join(rel, n))

# gvfs daemons (dbus-activated by gio modules): /usr/lib/gvfsd* + libs
for n in os.listdir(os.path.join(src, "usr/lib")):
    if n.startswith("gvfsd") and os.path.isfile(os.path.join(src, "usr/lib", n)):
        copy_file(os.path.realpath(os.path.join(src, "usr/lib", n)))
        libs |= ldd_libs("/usr/lib/" + n)

# Qt6 plugin tree (the xcb platform plugin is dlopen()ed by Qt apps; without
# it Qt aborts in QGuiApplication). Also libqtxdg/qt6 data dirs.
qt6 = os.path.join(src, "usr/lib/qt6")
if os.path.isdir(qt6):
    for root, dirs, files in os.walk(qt6):
        rel = os.path.relpath(root, src)
        for n in files:
            p = os.path.join(root, n)
            out = os.path.join(dst, rel, n)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            if os.path.islink(p):
                if not os.path.lexists(out):
                    os.symlink(os.readlink(p), out)
            elif os.path.isfile(p) and not os.path.exists(out):
                shutil.copy2(p, out)

# data trees
for vp in cfg["data"]:
    copy_tree(vp)
# desktop config files under /etc (i3 config etc.)
for vp in cfg.get("etc", []):
    copy_tree(vp)

# gdk-pixbuf 2.42 with built-in PNG/JPEG decoders (the Arch 2.44 routes PNG
# through glycin, whose async-io worker threads fail under the zone ABI).
gpk = os.environ.get("GPK242", "/disks/work/uxa/gpk242/usr/lib/x86_64-linux-gnu")
if not os.path.isdir(gpk) and os.path.isdir("/tmp/gpk242/usr/lib/x86_64-linux-gnu"):
    gpk = "/tmp/gpk242/usr/lib/x86_64-linux-gnu"
if os.path.isdir(gpk):
    os.makedirs(os.path.join(dst, "usr/lib/gdk-pixbuf-2.0/2.10.0/loaders"), exist_ok=True)
    for n in os.listdir(gpk):
        if n.startswith("libgdk_pixbuf-2.0.so"):
            shutil.copy2(os.path.join(gpk, n), os.path.join(dst, "usr/lib", n))
    ld = os.path.join(gpk, "gdk-pixbuf-2.0/2.10.0/loaders")
    for n in os.listdir(ld):
        # The Ubuntu 2.42 tiff loader requires Ubuntu libtiff.so.6 (jpeg8
        # ABI), which conflicts with Arch libtiff.so.6 needed by GTK4's
        # typelibs; drop it (PNG/JPEG are built into libgdk_pixbuf anyway).
        if n.endswith(".so") and "tiff" not in n:
            shutil.copy2(os.path.join(ld, n), os.path.join(dst, "usr/lib/gdk-pixbuf-2.0/2.10.0/loaders", n))
    cache = os.path.join(gpk, "gdk-pixbuf-2.0/2.10.0/loaders.cache")
    if os.path.exists(cache):
        txt = open(cache).read().replace(gpk, "/usr/lib")
        blocks = txt.split("\n\n")
        txt = "\n\n".join(b for b in blocks if "pixbufloader-tiff" not in b)
        open(os.path.join(dst, "usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache"), "w").write(txt)
    # libjpeg.so.8 is required by the 2.42 pixbuf (Arch ships libjpeg.so.8 too
    # but keep the Ubuntu one when the distro lacks it); never ship the Ubuntu
    # libtiff/other libs over the distro's own.
    for n in ["libjpeg.so.8", "libjpeg.so.8.3.2"]:
        for base in [gpk, os.path.join(src, "usr/lib")]:
            p = os.path.join(base, n)
            if os.path.exists(p):
                shutil.copy2(os.path.realpath(p), os.path.join(dst, "usr/lib", n))
                break

# Resolve dynamic-library dependencies of every shared object we shipped
# (Xorg modules, gdk-pixbuf loaders, plugins): the bin closure above only
# covers the executables, while dlopen()ed modules have their own NEEDED set.
def dst_ldd_missing(so_rel):
    # NOTE: ld.so --list exits non-zero when a library is missing, so do NOT use
    # check_output (it would raise and hide the missing-library diagnostic).
    out2 = subprocess.run(["chroot", dst, "/usr/lib/ld-linux-x86-64.so.2", "--list", "/" + so_rel],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    miss = [m.group(1) for m in re.finditer(r"^\s*(\S+)\s+=> not found", out2, re.M)]
    miss += re.findall(r"error while loading shared libraries: ([^:]+):", out2)
    return miss

for _round in range(12):
    missing_libs = set()
    for root, dirs, files in os.walk(os.path.join(dst, "usr")):
        for n in files:
            if n.endswith(".so") or ".so." in n:
                rel = os.path.relpath(os.path.join(root, n), dst)
                for lib in dst_ldd_missing(rel):
                    missing_libs.add(lib)
    if not missing_libs:
        break
    progress = False
    for lib in sorted(missing_libs):
        # search every lib dir of the source tree (usr/lib, usr/lib/gvfs, ...)
        found = None
        for root, dirs, files in os.walk(os.path.join(src, "usr")):
            for cand_name in (lib, lib + ".so"):
                cand = os.path.join(root, cand_name)
                if os.path.isfile(cand):
                    found = cand
                    break
            if found:
                break
        if not found:
            for base in ["/tmp/archroot", gpk]:
                for cand in [os.path.join(base, "usr/lib", lib), os.path.join(base, "usr/lib/x86_64-linux-gnu", lib)]:
                    if os.path.exists(cand):
                        found = cand
                        break
                if found:
                    break
        if found:
            real = os.path.realpath(found)
            # keep the same relative lib subdir (e.g. usr/lib/gvfs/) so a module's
            # $ORIGIN-relative dependency resolves.
            rel = os.path.relpath(os.path.dirname(real), src)
            out = os.path.join(dst, rel, os.path.basename(lib))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            if not os.path.exists(out):
                shutil.copy2(real, out)
                progress = True
    if not progress:
        break

# Python C-extension libraries use ctypes/cffi dlopen("libfoo.so"), which
# needs the unversioned SONAME symlink that Arch only ships with -devel
# packages. For every libX*.so.N present, create libX*.so -> libX*.so.N.
libdir = os.path.join(dst, "usr/lib")
if os.path.isdir(libdir):
    names = os.listdir(libdir)
    for n in list(names):
        if ".so." in n and not n.endswith(".so"):
            base = n.split(".so.")[0] + ".so"
            bp = os.path.join(libdir, base)
            if not os.path.lexists(bp):
                os.symlink(n, bp)

# ldconfig + ld.so.cache: Python's ctypes.util.find_library (and cffi's
# dlopen-by-soname fallback) consult the ld.so cache / ldconfig; without them
# they fail to resolve libraries that are present.
if os.path.exists(os.path.join(src, "etc/ld.so.cache")):
    shutil.copy2(os.path.join(src, "etc/ld.so.cache"), os.path.join(dst, "etc/ld.so.cache"))
for ldbin in ["usr/bin/ldconfig", "usr/sbin/ldconfig"]:
    if os.path.exists(os.path.join(src, ldbin)):
        out = os.path.join(dst, "usr/bin/ldconfig")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        shutil.copy2(os.path.join(src, ldbin), out)
        break
for ln in ["sbin/ldconfig", "usr/sbin/ldconfig"]:
    lp = os.path.join(dst, ln)
    if not os.path.lexists(lp):
        os.makedirs(os.path.dirname(lp), exist_ok=True)
        if ln.startswith("usr/"):
            os.symlink("../bin/ldconfig", lp)
        else:
            os.symlink("usr/bin/ldconfig", lp)

# qtile-wayland compositor wrapper: /usr/bin/qtile is a python script (and
# script-path execs have argv handling quirks under the zone ABI), so wrap it
# as a python3 runpy launcher that writes the minimal config and selects the
# wayland backend.
if cfg["session"] == "qtile-wayland":
    wd = os.path.join(dst, "usr/libexec")
    os.makedirs(wd, exist_ok=True)
    wrapper = os.path.join(wd, "qtile-wayland")
    open(wrapper, "w").write(
        "#!/usr/bin/python3\n"
        "import os, sys, runpy\n"
        "os.environ.setdefault('XDG_RUNTIME_DIR', '/tmp/wlrun')\n"
        "os.environ.setdefault('WLR_BACKENDS', 'headless')\n"
        "os.environ.setdefault('WLR_RENDERER', 'pixman')\n"
        "os.environ.setdefault('WLR_LIBINPUT_NO_DEVICES', '1')\n"
        "os.environ.setdefault('WLR_HEADLESS_OUTPUTS', '1')\n"
        "os.makedirs('/tmp/wlrun', exist_ok=True)\n"
        "os.makedirs('/tmp/xfcfg/qtile', exist_ok=True)\n"
        "open('/tmp/xfcfg/qtile/config.py', 'w').write(\n"
        "    'from libqtile import bar, layout\\n'\n"
        "    'from libqtile.config import Screen\\n'\n"
        "    'screens = [Screen(top=bar.Bar([], 24))]\\n'\n"
        "    'keys = []\\nmouse = []\\n'\n"
        "    'layouts = [layout.Tile()]\\n'\n"
        "    'floating_layout = layout.Floating()\\n'\n"
        "    'wmname = \\'qtile\\'\\n')\n"
        "sys.argv = ['/usr/bin/qtile', 'start', '-b', 'wayland', '-p', '/tmp/qtile.log',\n"
        "            '-c', '/tmp/xfcfg/qtile/config.py']\n"
        "runpy.run_path('/usr/bin/qtile', run_name='__main__')\n")
    os.chmod(wrapper, 0o755)
    # the launcher (x11_launcher) is a C binary: allow the wayland compositor
    # wrapper to be a script by running it via python3 explicitly.

# /bin/sh -> bash (the Xorg xkbcomp/evdev helpers and session scripts use sh)
shp = os.path.join(dst, "usr/bin/sh")
if not os.path.lexists(shp) and os.path.exists(os.path.join(dst, "usr/bin/bash")):
    os.symlink("bash", shp)

# libqtile resolves its dynamic libraries through a build-time generated
# _build_config.py (the distro leaves it empty, falling back to
# ctypes.util.find_library() which shells out to ldconfig — that fails under
# the zone ABI). Hard-code the absolute .so paths, as distros with it set do.
if cfg["session"] in ("qtile", "qtile-wayland"):
    libs_dir = os.path.join(dst, "usr/lib")
    def _find(prefix):
        for n in sorted(os.listdir(libs_dir)):
            if n.startswith(prefix + ".so."):
                return "/usr/lib/" + n
        return "/usr/lib/" + prefix + ".so"
    def _find_opt(prefix):
        for n in sorted(os.listdir(libs_dir)):
            if n.startswith(prefix + ".so."):
                return "/usr/lib/" + n
        return None
    bc = os.path.join(dst, "usr/lib/python3.14/site-packages/libqtile/_build_config.py")
    if os.path.isdir(os.path.dirname(bc)):
        open(bc, "w").write(
            "# generated for easy-os-cube zone rootfs\n"
            "GOBJECT_PATH = %r\n"
            "PANGO_PATH = %r\n"
            "PANGOCAIRO_PATH = %r\n"
            "XCBCURSOR_PATH = %r\n"
            "FONTCONFIG_PATH = %r\n" % (
                _find("libgobject-2.0"), _find("libpango-1.0"), _find("libpangocairo-1.0"),
                _find_opt("libxcb-cursor"), _find("libfontconfig")))

# zone runtime helpers are added by the test (x11_launcher, xfce_launch/xfce_check)
os.makedirs(os.path.join(dst, "etc/cube"), exist_ok=True)
os.makedirs(os.path.join(dst, "var/lib/dbus"), exist_ok=True)
os.makedirs(os.path.join(dst, "var/lib/xkb"), exist_ok=True)
os.makedirs(os.path.join(dst, "tmp/.X11-unix"), exist_ok=True)
os.makedirs(os.path.join(dst, "etc/fonts"), exist_ok=True)
os.makedirs(os.path.join(dst, "etc/X11"), exist_ok=True)
open(os.path.join(dst, "etc/fonts/fonts.conf"), "w").write(
    '<?xml version="1.0"?>\n<!DOCTYPE fontconfig SYSTEM "fonts.dtd">\n<fontconfig>\n'
    '  <dir>/usr/share/fonts</dir>\n  <cachedir>/tmp/fontcache</cachedir>\n</fontconfig>\n')
open(os.path.join(dst, "etc/X11/xorg.conf"), "w").write('''Section "Device"
    Identifier "fb0"
    Driver "fbdev"
    Option "fbdev" "/dev/fb0"
EndSection
Section "Screen"
    Identifier "screen0"
    Device "fb0"
    Monitor "mon0"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Modes "1024x768"
    EndSubSection
EndSection
Section "Monitor"
    Identifier "mon0"
    HorizSync 1-100
    VertRefresh 1-100
EndSection
Section "InputDevice"
    Identifier "kbd0"
    Driver "evdev"
    Option "Device" "/dev/input/event0"
EndSection
Section "InputDevice"
    Identifier "mouse0"
    Driver "evdev"
    Option "Device" "/dev/input/event1"
    Option "AccelerationScheme" "none"
EndSection
Section "ServerFlags"
    Option "AutoAddDevices" "false"
    Option "AutoEnableDevices" "false"
EndSection
Section "ServerLayout"
    Identifier "layout0"
    Screen "screen0"
    InputDevice "mouse0" "CorePointer"
    InputDevice "kbd0" "CoreKeyboard"
EndSection
''')
import uuid
mid = uuid.uuid4().hex + "\n"
open(os.path.join(dst, "var/lib/dbus/machine-id"), "w").write(mid)
open(os.path.join(dst, "etc/machine-id"), "w").write(mid)
# desktop session command for our launcher
open(os.path.join(dst, "etc/cube/desktop"), "w").write(cfg["session"] + "\n")
print("missing:", missing)
print("trimmed rootfs:", dst, "files:", sum(len(f) for _, _, f in os.walk(dst)))
