# unixulator/service.ncl — declarative manifest for linuxserver (seL4 ABI).
#
# Startup capability slots (order = requires list, see src/service.rs):
#   0 own request endpoint
#   1 own Reply object
#   2 IF_FS_OPEN (imagefsd/vfsd session endpoint)
#   3 RAM untyped (29 bits = 512 MiB)
#   4 IF_DISPLAY_MGR (displayd: framebuffer arena Frame + present)
#   5 IF_INPUT (virtio-inputd: evdev events)
#   6 IF_NET_REQ (netd: TCP sockets)
#   7 RAM untyped #2 (28 bits = 256 MiB)
#   8 RAM untyped #3 (28 bits = 256 MiB, page-table untyped for easy-alloc)
#   9 IF_MEMMGR (memd: heap growth child untypeds)
let lib = import "/home/easy-os-userland/src/easy-os-coreland/easy-nickel/service-lib.ncl" in
lib.mkService {
  name = "linuxserver",
  version = "0.1.0",
  kind = "server",
  # P0-2: IF_RECONFIG endpoint publishes the evaluated per-zone service plan
  # (served by linuxserver from reconfigured's RECONF_PLAN_SET) so zone
  # managers can reconcile their dynamic instances.
  provides = [ { kind = 27, name = "reconfig" } ],
  requires_of = fun _opts => [
    { kind = "own_ep" },
    { kind = "own_reply" },
    { kind = "interface", kind_id = 2 },
    { kind = "untyped", bits = 29 },
    { kind = "interface", kind_id = 14 },
    { kind = "interface", kind_id = 9 },
    { kind = "interface", kind_id = 4 },
    { kind = "untyped", bits = 28 },
    { kind = "untyped", bits = 28 },
    { kind = "interface", kind_id = 21 },
    { kind = "interface", kind_id = 12 }, # IF_INIT_CTL (initctl bridge)
  ],
}
