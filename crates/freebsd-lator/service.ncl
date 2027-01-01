# freebsdserver/service.ncl — declarative manifest for the second lator (P3-5).
let lib = import "/home/easy-os-kernel/easy-os-coreland/easy-nickel/service-lib.ncl" in
lib.mkService {
  name = "freebsdserver",
  version = "0.1.0",
  kind = "server",
  provides = [],
  requires = [ { kind = "own_ep" }, { kind = "own_reply" } ],
}
