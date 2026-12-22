#!/usr/bin/env python3
"""android_props.py — synthesize Android system-property areas and linker config.

Generates a read-only view of Android's property service (the binary format
Bionic's libc mmaps directly, no daemon needed):

  OUT/dev/__properties__/property_info      serialized property context trie
  OUT/dev/__properties__/properties_serial  global serial area
  OUT/dev/__properties__/<context>          per-context property area
  OUT/linkerconfig/ld.config.txt            minimal linker namespace config

Format references (AOSP 15):
  bionic/libc/system_properties/{prop_area,prop_info,system_properties}.cpp
  system/core/init/property_service/libpropertyinfoparser/*
  system/core/init/property_service/libpropertyinfoserializer/*

Usage:
  android_props.py ROOTFS ANDROID_DIR
ANDROID_DIR is the unpacked Android tree (sysroot/system/system/{build.prop,
etc/selinux/plat_property_contexts,...}). Extra properties can be supplied in
PROPS_FILE (KEY=VALUE lines) or the ANDROID_PROPS env var ("k=v;k=v").
"""
import os
import struct
import sys

PROP_VALUE_MAX = 92
PROP_AREA_MAGIC = 0x504F5250
PROP_AREA_VERSION = 0xFC6ED0AB
PA_SIZE = 128 * 1024
HEADER_SIZE = 128  # bytes_used, serial, magic, version, reserved[28]
PROP_INFO_SIZE = 96  # serial + value[92] union; name follows at offset 96
TRIE_NODE_SIZE = 20  # namelen, prop, left, right, children
PROPERTY_ENTRY_SIZE = 16  # name_offset, namelen, context_index, type_index
TRIE_NODE_INTERNAL_SIZE = 28  # property_entry + 6 u32 fields
PROP_INFO_AREA_HEADER_SIZE = 24
DEFAULT_CONTEXT = "u:object_r:default_prop:s0"
DEFAULT_TYPE = "string"


def align4(n):
    return (n + 3) & ~3


# --------------------------------------------------------------------------
# property_info trie serialization
# --------------------------------------------------------------------------
class BuilderNode:
    def __init__(self, name):
        self.name = name
        self.context = None
        self.type = None
        self.prefixes = []  # (name, context, type)
        self.exact = []     # (name, context, type)
        self.children = []  # BuilderNode

    def find_child(self, name):
        for c in self.children:
            if c.name == name:
                return c
        return None

    def add_child(self, name):
        c = BuilderNode(name)
        self.children.append(c)
        return c


class TrieBuilder:
    def __init__(self, default_context, default_type):
        self.root = BuilderNode("root")
        self.root.context = default_context
        self.root.type = default_type
        self.contexts = set([default_context])
        self.types = set([default_type])

    def _ctx(self, c):
        self.contexts.add(c)
        return c

    def _typ(self, t):
        self.types.add(t)
        return t

    def add(self, name, context, typ, exact):
        context = self._ctx(context)
        typ = self._typ(typ)
        current = self.root
        pieces = name.split(".")
        ends_with_dot = False
        if pieces and pieces[-1] == "":
            ends_with_dot = True
            pieces.pop()
        while len(pieces) > 1:
            child = current.find_child(pieces[0])
            if child is None:
                child = current.add_child(pieces[0])
            current = child
            pieces.pop(0)
        if not pieces:
            return
        if exact:
            current.exact.append((pieces[0], context, typ))
        elif not ends_with_dot:
            current.prefixes.append((pieces[0], context, typ))
        else:
            child = current.find_child(pieces[0])
            if child is None:
                child = current.add_child(pieces[0])
            child.context = context
            child.type = typ


class Arena:
    def __init__(self):
        self.buf = bytearray()

    def size(self):
        return len(self.buf)

    def alloc(self, data):
        off = len(self.buf)
        self.buf.extend(data)
        return off

    def alloc_u32(self, v):
        return self.alloc(struct.pack("<I", v))

    def alloc_u32_array(self, n):
        return self.alloc(b"\0" * (4 * n))

    def set_u32_array(self, off, values):
        for i, v in enumerate(values):
            struct.pack_into("<I", self.buf, off + 4 * i, v)

    def alloc_str(self, s):
        b = s.encode("utf-8") + b"\0"
        return self.alloc(b)

    def alloc_obj(self, data):
        while len(self.buf) % 4:
            self.buf.append(0)
        return self.alloc(data)


class TrieSerializer:
    def __init__(self, builder):
        self.b = builder
        self.arena = Arena()
        self.contexts = sorted(builder.contexts)
        self.types = sorted(builder.types)

    def serialize_strings(self, strings):
        self.arena.alloc_u32(len(strings))
        arr = self.arena.alloc_u32_array(len(strings))
        offs = []
        for s in strings:
            offs.append(self.arena.alloc_str(s))
        self.arena.set_u32_array(arr, offs)

    def write_property_entry(self, name, context, typ):
        off = self.arena.alloc_obj(b"\0" * PROPERTY_ENTRY_SIZE)
        name_off = self.arena.alloc_str(name)
        ci = self.contexts.index(context) if context else 0xFFFFFFFF
        ti = self.types.index(typ) if typ else 0xFFFFFFFF
        struct.pack_into("<IIII", self.arena.buf, off,
                         name_off, len(name), ci, ti)
        return off

    def write_node(self, node):
        # reserve TrieNodeInternal
        off = self.arena.alloc_obj(b"\0" * TRIE_NODE_INTERNAL_SIZE)
        prop_entry = self.write_property_entry(node.name, node.context, node.type)

        prefixes = sorted(node.prefixes, key=lambda p: -len(p[0]))
        p_arr = self.arena.alloc_u32_array(len(prefixes))
        p_offs = [self.write_property_entry(n, c, t) for (n, c, t) in prefixes]
        self.arena.set_u32_array(p_arr, p_offs)

        exact = sorted(node.exact, key=lambda p: p[0])
        e_arr = self.arena.alloc_u32_array(len(exact))
        e_offs = [self.write_property_entry(n, c, t) for (n, c, t) in exact]
        self.arena.set_u32_array(e_arr, e_offs)

        children = sorted(node.children, key=lambda c: c.name)
        c_arr = self.arena.alloc_u32_array(len(children))
        c_offs = [self.write_node(c) for c in children]
        self.arena.set_u32_array(c_arr, c_offs)

        struct.pack_into("<IIIIIII", self.arena.buf, off,
                         prop_entry, len(children), c_arr,
                         len(prefixes), p_arr,
                         len(exact), e_arr)
        return off

    def serialize(self):
        # header placeholder
        self.arena.alloc_obj(b"\0" * PROP_INFO_AREA_HEADER_SIZE)
        contexts_offset = self.arena.size()
        self.serialize_strings(self.contexts)
        types_offset = self.arena.size()
        self.serialize_strings(self.types)
        root_offset = self.write_node(self.b.root)
        size = self.arena.size()
        struct.pack_into("<IIIIII", self.arena.buf, 0,
                         1, 1, size, contexts_offset, types_offset, root_offset)
        return bytes(self.arena.buf)


def lookup_context(info, name):
    """Python mirror of PropertyInfoArea::GetPropertyInfoIndexes -> context idx."""
    cur_version, min_version, size, ctx_off, type_off, root_off = struct.unpack_from(
        "<IIIIII", info, 0)
    n_ctx = struct.unpack_from("<I", info, ctx_off)[0]
    ctx_arr = ctx_off + 4
    n_types = struct.unpack_from("<I", info, type_off)[0]
    type_arr = type_off + 4

    def read_str(off):
        end = info.find(b"\0", off)
        return info[off:end].decode()

    def read_node(off):
        pe, nchild, child_arr, npref, pref_arr, nexact, exact_arr = struct.unpack_from(
            "<IIIIIII", info, off)
        name_off, namelen, cidx, tidx = struct.unpack_from("<IIII", info, pe)
        return dict(name=read_str(name_off), cidx=cidx, tidx=tidx,
                    children=[
                        read_node(struct.unpack_from("<I", info, child_arr + 4 * i)[0])
                        for i in range(nchild)],
                    prefixes=[
                        struct.unpack_from("<IIII", info, struct.unpack_from("<I", info, pref_arr + 4 * i)[0])
                        for i in range(npref)],
                    exact=[
                        struct.unpack_from("<IIII", info, struct.unpack_from("<I", info, exact_arr + 4 * i)[0])
                        for i in range(nexact)])

    tree = read_node(root_off)
    ctx_idx = 0xFFFFFFFF

    def prefix_match(rem, node, ctx_idx):
        for (p_off, p_len, p_cidx, p_tidx) in node["prefixes"]:
            if p_len <= len(rem) and read_str(p_off).startswith(rem[:p_len]):
                if p_cidx != 0xFFFFFFFF:
                    ctx_idx = p_cidx
                return ctx_idx
        return ctx_idx

    rem = name
    node = tree
    while True:
        if node["cidx"] != 0xFFFFFFFF:
            ctx_idx = node["cidx"]
        ctx_idx = prefix_match(rem, node, ctx_idx)
        sep = rem.find(".")
        if sep < 0:
            break
        piece = rem[:sep]
        child = None
        for c in node["children"]:
            if c["name"] == piece:
                child = c
                break
        if child is None:
            break
        node = child
        rem = rem[sep + 1:]
    for (e_off, e_len, e_cidx, e_tidx) in node["exact"]:
        if read_str(e_off) == rem:
            return e_cidx if e_cidx != 0xFFFFFFFF else ctx_idx
    ctx_idx = prefix_match(rem, node, ctx_idx)
    return ctx_idx


# --------------------------------------------------------------------------
# prop_area serialization (hybrid trie / binary tree)
# --------------------------------------------------------------------------
class PropArea:
    def __init__(self):
        self.data = bytearray()
        # root prop_trie_node (zeroed) + dirty backup area
        self.data.extend(b"\0" * TRIE_NODE_SIZE)
        self.data.extend(b"\0" * PROP_VALUE_MAX)
        self.data = bytearray(self.data.ljust(align4(len(self.data)), b"\0"))
        self.nodes = []  # list of dict(off, namelen, prop, left, right, children)

    def alloc(self, data):
        while len(self.data) % 4:
            self.data.append(0)
        off = len(self.data)
        self.data.extend(data)
        return off

    def new_node(self, name):
        b = name.encode("utf-8")
        off = self.alloc(b"\0" * (TRIE_NODE_SIZE + len(b) + 1))
        struct.pack_into("<I", self.data, off, len(b))
        self.data[off + TRIE_NODE_SIZE:off + TRIE_NODE_SIZE + len(b)] = b
        self.data[off + TRIE_NODE_SIZE + len(b)] = 0
        return off

    def new_prop_info(self, name, value):
        nb = name.encode("utf-8")
        vb = value.encode("utf-8")[:PROP_VALUE_MAX - 1]
        # zeroed serial + value[92] + name + NUL
        off = self.alloc(b"\0" * (PROP_INFO_SIZE + len(nb) + 1))
        struct.pack_into("<I", self.data, off, len(vb) << 24)
        self.data[off + 4:off + 4 + len(vb)] = vb
        self.data[off + 4 + len(vb)] = 0
        self.data[off + PROP_INFO_SIZE:off + PROP_INFO_SIZE + len(nb)] = nb
        self.data[off + PROP_INFO_SIZE + len(nb)] = 0
        return off

    def get_field(self, off, field):
        # field: 1=prop, 2=left, 3=right, 4=children
        return struct.unpack_from("<I", self.data, off + 4 * field)[0]

    def set_field(self, off, field, val):
        struct.pack_into("<I", self.data, off + 4 * field, val)

    def cmp_name(self, a, b, cur_off):
        ab = a.encode("utf-8") if isinstance(a, str) else a
        cur_len = struct.unpack_from("<I", self.data, cur_off)[0]
        if len(ab) != cur_len:
            return -1 if len(ab) < cur_len else 1
        cur = bytes(self.data[cur_off + TRIE_NODE_SIZE:cur_off + TRIE_NODE_SIZE + cur_len])
        return -1 if ab < cur else (1 if ab > cur else 0)

    def find_or_add_node(self, root, name, alloc):
        cur = root
        while True:
            c = self.cmp_name(name, name, cur)
            if c == 0:
                return cur
            fld = 2 if c < 0 else 3
            nxt = self.get_field(cur, fld)
            if nxt != 0:
                cur = nxt
            elif not alloc:
                return None
            else:
                new_off = self.new_node(name)
                self.set_field(cur, fld, new_off)
                return new_off

    def find_or_add_prop(self, root, full_name, value, alloc):
        remaining = full_name
        cur = root
        while True:
            sep = remaining.find(".")
            want_sub = sep >= 0
            piece = remaining if not want_sub else remaining[:sep]
            children = self.get_field(cur, 4)
            if children == 0:
                if not alloc:
                    return None
                children = self.new_node(piece)
                self.set_field(cur, 4, children)
            cur = self.find_or_add_node(children, piece, alloc)
            if cur is None:
                return None
            if not want_sub:
                break
            remaining = remaining[sep + 1:]
        prop = self.get_field(cur, 1)
        if prop != 0:
            return prop
        if not alloc:
            return None
        p = self.new_prop_info(full_name, value)
        self.set_field(cur, 1, p)
        return p

    def add(self, name, value):
        self.find_or_add_prop(0, name, value, True)

    def find(self, name):
        return self.find_or_add_prop(0, name, "", False)

    def serialize(self):
        size = max(PA_SIZE, HEADER_SIZE + len(self.data))
        out = bytearray(size)
        struct.pack_into("<IIII", out, 0,
                         len(self.data), 0, PROP_AREA_MAGIC, PROP_AREA_VERSION)
        out[HEADER_SIZE:HEADER_SIZE + len(self.data)] = self.data
        return bytes(out)


def parse_prop_file(data):
    props = {}
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k:
            props[k] = v
    return props


def load_contexts(path):
    entries = []
    if not os.path.exists(path):
        return entries
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name, ctx = parts[0], parts[1]
        exact = len(parts) >= 3 and parts[2] == "exact"
        typ = " ".join(parts[3:]) if len(parts) >= 4 else DEFAULT_TYPE
        entries.append((name, ctx, typ, exact))
    return entries


def build_property_info(contexts):
    b = TrieBuilder(DEFAULT_CONTEXT, DEFAULT_TYPE)
    for (name, ctx, typ, exact) in contexts:
        b.add(name, ctx, typ, exact)
    return TrieSerializer(b).serialize()


def generate(rootfs, android_dir, extra_props=None):
    sysdir = os.path.join(android_dir, "sysroot", "system", "system")
    props = {}
    for f in ["build.prop", "default.prop", "etc/build.prop"]:
        p = os.path.join(sysdir, f)
        if os.path.exists(p):
            props.update(parse_prop_file(open(p, errors="replace").read()))
    # Minimal set every Android process expects.
    props.setdefault("ro.build.version.sdk", "35")
    props.setdefault("ro.build.version.release", "15")
    props.setdefault("ro.product.first_api_level", "35")
    props.setdefault("ro.property_service.version", "2")
    props.setdefault("ro.debuggable", "1")
    props.setdefault("ro.secure", "0")
    props.setdefault("ro.hardware", "ranchu")
    props.setdefault("ro.product.device", "generic_x86_64")
    props.setdefault("ro.product.name", "sdk_gphone64_x86_64")
    props.setdefault("ro.product.model", "sdk_gphone64_x86_64")
    props.setdefault("ro.product.manufacturer", "Google")
    props.setdefault("ro.product.brand", "google")
    props.setdefault("ro.build.type", "userdebug")
    props.setdefault("ro.build.tags", "test-keys")
    props.setdefault("ro.zygote", "zygote64")
    props.setdefault("ro.arch", "x86_64")
    props.setdefault("ro.product.cpu.abi", "x86_64")
    props.setdefault("ro.product.cpu.abilist", "x86_64")
    props.setdefault("ro.product.cpu.abilist64", "x86_64")
    props.setdefault("ro.product.cpu.abilist32", "")
    # The prebuilt boot image in the Android 15 x86_64 system image was
    # generated for the userfaultfd mark-compact GC (boot.oat header:
    # concurrent-copying=false == gUseReadBarrier=false).  ART selects CMC only
    # when this property is set (see mark_compact.cc SysPropSaysUffdGc);
    # otherwise it picks CC, rejects the boot image ("ValidateOatFile found
    # read barrier state mismatch") and falls back to slow imageless running.
    props.setdefault("ro.dalvik.vm.enable_uffd_gc", "true")
    props.setdefault("ro.zygote", "zygote64")
    props.setdefault("ro.kernel.qemu", "1")
    props.setdefault("sys.powerctl", "")
    if extra_props:
        props.update(extra_props)

    contexts = load_contexts(os.path.join(sysdir, "etc/selinux/plat_property_contexts"))
    info = build_property_info(contexts)

    outdir = os.path.join(rootfs, "dev/__properties__")
    os.makedirs(outdir, exist_ok=True)
    open(os.path.join(outdir, "property_info"), "wb").write(info)

    # Global serial area (empty, serial only).
    serial = PropArea()
    open(os.path.join(outdir, "properties_serial"), "wb").write(serial.serialize())

    # Assign each property to the context found in the serialized trie.
    ctx_list = []
    # context strings are read from the info blob via the builder's sorted set
    # (rebuild deterministically)
    ctx_set = set()
    for (name, ctx, typ, exact) in contexts:
        ctx_set.add(ctx)
    ctx_set.add(DEFAULT_CONTEXT)
    ctx_sorted = sorted(ctx_set)

    areas = {}
    for k, v in sorted(props.items()):
        ci = lookup_context(info, k)
        if ci == 0xFFFFFFFF:
            ctx = DEFAULT_CONTEXT
        else:
            # read context string from the trie header
            size, ctx_off = struct.unpack_from("<I", info, 8)[0], struct.unpack_from("<I", info, 12)[0]
            arr = ctx_off + 4
            n = struct.unpack_from("<I", info, ctx_off)[0]
            if ci >= n:
                ctx = DEFAULT_CONTEXT
            else:
                soff = struct.unpack_from("<I", info, arr + 4 * ci)[0]
                end = info.find(b"\0", soff)
                ctx = info[soff:end].decode()
        if ctx not in areas:
            areas[ctx] = PropArea()
        areas[ctx].add(k, v)

    size_ctx, ctx_off = struct.unpack_from("<I", info, 8)[0], struct.unpack_from("<I", info, 12)[0]
    n_ctx = struct.unpack_from("<I", info, ctx_off)[0]
    all_contexts = set()
    for i in range(n_ctx):
        soff = struct.unpack_from("<I", info, ctx_off + 4 + 4 * i)[0]
        end = info.find(b"\0", soff)
        all_contexts.add(info[soff:end].decode())
    for ctx in all_contexts:
        if ctx not in areas:
            areas[ctx] = PropArea()
    for ctx, area in areas.items():
        fn = ctx.replace("/", "_")
        open(os.path.join(outdir, fn), "wb").write(area.serialize())
    print("android_props: %d props in %d context areas, property_info %d bytes"
          % (len(props), len(areas), len(info)))

    # linker namespace config
    ld_dir = os.path.join(rootfs, "linkerconfig")
    os.makedirs(ld_dir, exist_ok=True)
    open(os.path.join(ld_dir, "ld.config.txt"), "w").write("""
[default]
additional.namespaces = default
namespace.default.isolated = true
namespace.default.search.paths = /system/lib64
namespace.default.search.paths = /apex/com.android.runtime/lib64/bionic
namespace.default.search.paths = /apex/com.android.art/lib64
namespace.default.search.paths = /apex/com.android.i18n/lib64
namespace.default.permitted.paths = /system/lib64
namespace.default.permitted.paths = /apex/com.android.runtime/lib64/bionic
namespace.default.permitted.paths = /apex/com.android.art/lib64
namespace.default.permitted.paths = /apex/com.android.i18n/lib64
namespace.default.permitted.paths = /system/bin
namespace.default.permitted.paths = /data
namespace.default.permitted.paths = /linkerconfig
""".lstrip())
    print("android_props: wrote linkerconfig/ld.config.txt")


if __name__ == "__main__":
    rootfs = sys.argv[1]
    android_dir = sys.argv[2]
    extra = {}
    if os.environ.get("ANDROID_PROPS"):
        for item in os.environ["ANDROID_PROPS"].split(";"):
            if "=" in item:
                k, v = item.split("=", 1)
                extra[k.strip()] = v.strip()
    if os.environ.get("PROPS_FILE") and os.path.exists(os.environ["PROPS_FILE"]):
        extra.update(parse_prop_file(open(os.environ["PROPS_FILE"]).read()))
    generate(rootfs, android_dir, extra)
