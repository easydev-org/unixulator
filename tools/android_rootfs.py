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

# ---- ART runtime / framework payload (zygote needs the full boot classpath) ----
# The Java framework + ART APEX + i18n APEX live outside /system in a real
# device (mounted apexes).  We assemble the same logical layout here:
#   /system/framework/*.jar + x86_64/{boot*.art,boot*.oat}
#   /apex/com.android.art/{bin,lib64,javalib,etc}
#   /apex/com.android.i18n/{lib64,javalib,etc}
#   /data/{dalvik-cache,data,misc,property,local/tmp,system}
# and write /etc/cube/env with the CLASSPATH variables init normally derives.
if os.environ.get("ANDROID_ART_ROOTFS", "0") == "1" or os.environ.get("ANDROID_FRAMEWORK", "0") == "1":
    fw_src = os.path.join(sysdir, "framework")
    fw_dst = os.path.join(out, "system", "framework")
    os.makedirs(fw_dst, exist_ok=True)
    for n in os.listdir(fw_src):
        s = os.path.join(fw_src, n)
        if os.path.isfile(s) and (n.endswith(".jar") or n.endswith(".apk") or
                                  n.endswith(".vdex") or n.endswith(".prof") or
                                  n in ("boot-image.bprof", "boot-image.prof")):
            shutil.copy2(s, os.path.join(fw_dst, n))
    x86_src = os.path.join(fw_src, "x86_64")
    if os.path.isdir(x86_src):
        x86_dst = os.path.join(fw_dst, "x86_64")
        os.makedirs(x86_dst, exist_ok=True)
        for n in os.listdir(x86_src):
            s = os.path.join(x86_src, n)
            if os.path.isfile(s):
                shutil.copy2(s, os.path.join(x86_dst, n))
    # /system/etc/classpaths + a few config files ART reads.
    for sub in ["etc/classpaths", "etc/aconfig_flags.pb", "etc/dirty-image-objects"]:
        s = os.path.join(sysdir, sub)
        d = os.path.join(out, "system", sub)
        if os.path.isdir(s):
            shutil.copytree(s, d, dirs_exist_ok=True)
        elif os.path.isfile(s):
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(s, d)

    art = os.path.join(android, "apex_art")
    if os.path.isdir(art):
        for sub in ["bin", "lib64", "javalib", "etc"]:
            s = os.path.join(art, sub)
            d = os.path.join(out, "apex", "com.android.art", sub)
            if os.path.isdir(s):
                shutil.copytree(s, d, dirs_exist_ok=True)
    i18n = os.path.join(android, "apex_i18n")
    if os.path.isdir(i18n):
        for sub in ["lib64", "javalib", "etc"]:
            s = os.path.join(i18n, sub)
            d = os.path.join(out, "apex", "com.android.i18n", sub)
            if os.path.isdir(s):
                shutil.copytree(s, d, dirs_exist_ok=True)
    # com.android.os.statsd.apex carries libstatspull/libstatssocket, which
    # libart.so needs at load time. Extract its payload (an ext2 image) with
    # debugfs when the host has it.
    stats_apex = os.path.join(sysdir, "apex", "com.android.os.statsd.apex")
    if os.path.isfile(stats_apex) and shutil.which("debugfs"):
        import zipfile, tempfile
        try:
            tmpd = tempfile.mkdtemp(prefix="statsd_apex_")
            with zipfile.ZipFile(stats_apex) as z:
                z.extract("apex_payload.img", tmpd)
            img = os.path.join(tmpd, "apex_payload.img")
            for lib in ["libstatspull.so", "libstatssocket.so"]:
                outs = os.path.join(tmpd, lib)
                subprocess.run(["debugfs", "-R", f"dump /lib64/{lib} {outs}", img],
                               capture_output=True, check=False)
                if os.path.exists(outs):
                    shutil.copy2(outs, os.path.join(out, "system", "lib64", lib))
            shutil.rmtree(tmpd, ignore_errors=True)
        except Exception as e:
            print("android_rootfs: statsd apex extract failed:", e)
    for n in ["heapprofd_client_api.so", "libunwindstack.so"]:
        src = os.path.join(sysdir, "lib64", n)
        dst = os.path.join(out, "system", "lib64", n)
        if os.path.isfile(src) and not os.path.exists(dst):
            shutil.copy2(src, dst)
    # ART's runtime libs are dlopen'd at run time; copy them and their full
    # DT_NEEDED closure into /system/lib64 (no apexd/apex mount here).
    art_roots = [
        os.path.join(art, "lib64", "libart.so"),
        os.path.join(sysdir, "lib64", "libartpalette-system.so"),
    ]
    extra_todo = [p for p in art_roots if os.path.isfile(p)]
    extra_seen = set()
    while extra_todo:
        f = extra_todo.pop()
        if f in extra_seen: continue
        extra_seen.add(f)
        for n in needed(f):
            p = resolve(n, os.path.dirname(f))
            if p: extra_todo.append(p)
            else: print("android_rootfs: missing art dep %s (needed by %s)" % (n, f), file=sys.stderr)
    for f in extra_seen:
        if f.endswith(".so"):
            dst = os.path.join(out, "system", "lib64", os.path.basename(f))
            if not os.path.exists(dst):
                shutil.copy2(f, dst)
    # Also provide the apex paths under /system/lib64 / /system/bin as some
    # binaries resolve libraries through /system/lib64 (no apexd mount here).
    for src in [os.path.join(art, "lib64"), os.path.join(i18n, "lib64")]:
        if os.path.isdir(src):
            for n in os.listdir(src):
                if n.endswith(".so"):
                    dst = os.path.join(out, "system", "lib64", n)
                    if not os.path.exists(dst):
                        shutil.copy2(os.path.join(src, n), dst)
    for n in os.listdir(os.path.join(art, "bin")):
        if os.path.isfile(os.path.join(art, "bin", n)):
            shutil.copy2(os.path.join(art, "bin", n), os.path.join(out, "system", "bin", n))

    for d in ["data/dalvik-cache/x86_64", "data/data", "data/misc", "data/local/tmp",
              "data/system", "data/property", "data/app", "data/cache"]:
        os.makedirs(os.path.join(out, d), exist_ok=True)

    # Boot classpath must match the on-device classpath protos so the prebuilt
    # boot image's component count lines up:
    #   /apex/com.android.art/etc/classpaths/bootclasspath.pb:
    #     core-oj, core-libart, okhttp, bouncycastle, apache-xml
    #   /system/etc/classpaths/bootclasspath.pb:
    #     framework, framework-graphics, framework-location, ext,
    #     telephony-common, voip-common, ims-common, core-icu4j
    # ART's GetFirstMainlineFrameworkLibraryFilename additionally requires
    # DEX2OATBOOTCLASSPATH to be a strict prefix of BOOTCLASSPATH; the entry
    # right after the prefix is the mainline framework jar (framework.jar,
    # matching the boot-framework.art image extension).
    art_bcp = ":".join([
        "/apex/com.android.art/javalib/core-oj.jar",
        "/apex/com.android.art/javalib/core-libart.jar",
        "/apex/com.android.art/javalib/okhttp.jar",
        "/apex/com.android.art/javalib/bouncycastle.jar",
        "/apex/com.android.art/javalib/apache-xml.jar",
    ])
    sys_bcp = ":".join([
        "/system/framework/framework.jar",
        "/system/framework/framework-graphics.jar",
        "/system/framework/framework-location.jar",
        "/system/framework/ext.jar",
        "/system/framework/telephony-common.jar",
        "/system/framework/voip-common.jar",
        "/system/framework/ims-common.jar",
        "/apex/com.android.i18n/javalib/core-icu4j.jar",
    ])
    dex2oat_cp = art_bcp
    boot_cp = art_bcp + ":" + sys_bcp
    sys_cp = "/system/framework/com.android.location.provider.jar:/system/framework/services.jar"
    env_pairs = [
        "ANDROID_DATA=/data",
        "ANDROID_ROOT=/system",
        "ANDROID_ART_ROOT=/apex/com.android.art",
        "ANDROID_I18N_ROOT=/apex/com.android.i18n",
        "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
        "BOOTCLASSPATH=" + boot_cp,
        "DEX2OATBOOTCLASSPATH=" + dex2oat_cp,
        "SYSTEMSERVERCLASSPATH=" + sys_cp,
        "STANDALONE_SYSTEMSERVER=true",
    ]
    open(os.path.join(out, "etc/cube/env"), "wb").write(
        b"".join(p.encode() + b"\0" for p in env_pairs))
    print("android_rootfs: ART framework payload installed")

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
