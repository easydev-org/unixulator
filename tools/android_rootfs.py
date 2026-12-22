#!/usr/bin/env python3
"""android_rootfs.py — build a minimal Android test rootfs for linuxserver.

Usage: android_rootfs.py ANDROID_DIR OUTDIR [BIN...]
ANDROID_DIR is the unpacked Android x86_64 system image layout used by the
andrulator work:
  apex_runtime/bin/linker64
  apex_runtime/lib64/bionic/*.so
  sysroot/system/system/bin/<BIN>
  sysroot/system/system/lib64/*.so
The script resolves each binary's recursive DT_NEEDED closure, copies the
linker + bionic + closure into a /system layout, writes /etc/cube/cmd from
CUBE_CMD (NUL-separated argv) or the default, and prints the rootfs path.
"""
import os, re, shutil, subprocess, sys

android = os.path.abspath(sys.argv[1])
out = os.path.abspath(sys.argv[2])
bins = sys.argv[3:] or ["bin/toybox"]
if os.path.exists(out):
    shutil.rmtree(out)
for d in ["system/bin", "system/lib64", "etc/cube", "linkerconfig",
          "apex/com.android.runtime/bin", "apex/com.android.runtime/lib64/bionic",
          "apex/com.android.runtime/etc", "tmp", "dev", "proc", "root"]:
    os.makedirs(os.path.join(out, d), exist_ok=True)

apex = os.path.join(android, "apex_runtime")
sysdir = os.path.join(android, "sysroot", "system", "system")


def needed(path):
    s = subprocess.run(["readelf", "-d", path], capture_output=True, text=True).stdout
    return re.findall(r"Shared library: \[(.+?)\]", s)


APEX_LIBDIRS = [
    os.path.join(apex, "lib64", "bionic"),
    os.path.join(android, "apex_art", "lib64"),
    os.path.join(android, "apex_i18n", "lib64"),
    os.path.join(sysdir, "lib64"),
    os.path.join(sysdir, "lib64", "bionic"),
]


def resolve(name, cur):
    for d in [cur] + APEX_LIBDIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return None


seen = set()
todo = [os.path.join(sysdir, b) for b in bins]
missing = []
while todo:
    f = todo.pop()
    if f in seen:
        continue
    seen.add(f)
    for n in needed(f):
        p = resolve(n, os.path.dirname(f))
        if p:
            todo.append(p)
        else:
            missing.append((n, f))
for n, f in missing:
    print("android_rootfs: missing %s (needed by %s)" % (n, f), file=sys.stderr)

# Linker + bionic runtime.
linker = os.path.join(apex, "bin", "linker64")
for rel in ["system/bin/linker64", "apex/com.android.runtime/bin/linker64"]:
    shutil.copy2(linker, os.path.join(out, rel))
for n in os.listdir(os.path.join(apex, "lib64", "bionic")):
    if n.endswith(".so"):
        for rel in ["system/lib64/" + n, "apex/com.android.runtime/lib64/bionic/" + n]:
            shutil.copy2(os.path.join(apex, "lib64", "bionic", n), os.path.join(out, rel))
etc = os.path.join(apex, "etc")
if os.path.isdir(etc):
    for n in os.listdir(etc):
        shutil.copy2(os.path.join(etc, n), os.path.join(out, "apex/com.android.runtime/etc", n))

for f in sorted(seen):
    name = os.path.basename(f)
    if name.endswith(".so"):
        shutil.copy2(f, os.path.join(out, "system/lib64", name))
    else:
        # Preserve the path under /system/system/... as /system/bin/<name>.
        shutil.copy2(f, os.path.join(out, "system/bin", name))

# SELinux contexts read by libselinux at runtime (service_manager etc.).
_etc_selinux = os.path.join(sysdir, "etc", "selinux")
if os.path.isdir(_etc_selinux):
    dst_selinux = os.path.join(out, "system", "etc", "selinux")
    os.makedirs(dst_selinux, exist_ok=True)
    for n in os.listdir(_etc_selinux):
        if n.endswith("_contexts") or n in ("plat_seapp_contexts", "plat_property_contexts",
                                            "plat_sepolicy.cil", "plat_sepolicy_and_mapping.sha256",
                                            "plat_mac_permissions.xml", "plat_pub_versioned.cil"):
            src = os.path.join(_etc_selinux, n)
            if os.path.isfile(src) and not os.path.islink(src):
                shutil.copy2(src, os.path.join(dst_selinux, n))
                print("android_rootfs: selinux context file", n)

# Android property store + linker namespace config.
import subprocess as _sp
_props_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "android_props.py")
if os.path.exists(_props_script):
    _sp.run([sys.executable, _props_script, out, android], check=False)

# Android 15 binaries use /system/bin/bootstrap/linker64 as PT_INTERP.
_boot = os.path.join(sysdir, "bin", "bootstrap", "linker64")
if os.path.exists(_boot):
    os.makedirs(os.path.join(out, "system", "bin", "bootstrap"), exist_ok=True)
    shutil.copy2(_boot, os.path.join(out, "system", "bin", "bootstrap", "linker64"))

cmd = os.environ.get("CUBE_CMD")
if cmd is not None:
    argv = cmd.split()
else:
    argv = ["/system/bin/linker64", "/system/bin/toybox", "echo", "ANDROID_LINKER_OK"]
open(os.path.join(out, "etc/cube/cmd"), "wb").write(b"".join(a.encode() + b"\0" for a in argv))
open(os.path.join(out, "etc/cube/workdir"), "w").write("/\n")
print("android_rootfs: %d files, %d bytes" % (sum(len(fs) for _, _, fs in os.walk(out)),
      sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(out) for f in fs)))
