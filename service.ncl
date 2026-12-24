# unixulator/service.ncl — declarative manifest for linuxserver (seL4 ABI).
#
# Startup capability slots (order = requires list, see src/service.rs):
#   0 own request endpoint
#   1 own Reply object
#   2 IF_FS_OPEN (fs-image / vfsd session endpoint)
#   3 RAM untyped (phase A: frame/object self-allocation; 25 bits = 64 MiB)
let base = {
  name = "linuxserver",
  version = "0.1.0",
  kind = "server",
  provides = [],
  requires = [
    { kind = "own_ep" },
    { kind = "own_reply" },
    { kind = "interface", kind_id = 2 },
    { kind = "untyped", bits = 25 },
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
