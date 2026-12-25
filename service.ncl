# unixulator/service.ncl — declarative manifest for linuxserver (seL4 ABI).
#
# Startup capability slots (order = requires list, see src/service.rs):
#   0 own request endpoint
#   1 own Reply object
#   2 IF_FS_OPEN (fs-image / vfsd session endpoint)
#   3 RAM untyped (29 bits = 512 MiB)
#   4 IF_DISPLAY_MGR (displayd: framebuffer arena Frame + present)
#   5 IF_INPUT (virtio-input: evdev events)
#   6 IF_NET_REQ (netstack: TCP sockets)
#   7 RAM untyped #2 (28 bits = 256 MiB)
let base = {
  name = "linuxserver",
  version = "0.1.0",
  kind = "server",
  provides = [],
  requires = [
    { kind = "own_ep" },
    { kind = "own_reply" },
    { kind = "interface", kind_id = 2 },
    { kind = "untyped", bits = 29 },
    { kind = "interface", kind_id = 14 },
    { kind = "interface", kind_id = 9 },
    { kind = "interface", kind_id = 4 },
    { kind = "untyped", bits = 28 },
  ],
  deps = [],
  flags = [],
  env = [],
  argv = [],
  restart = "on_fault",
  sc_budget = 0,
  sc_period = 0,
  priority = 0,
  enabled = true,
  options = {},
} in
base & { apply = fun ov => base & ov }
