//! Declarative manifest for linuxserver (seL4 ABI).
use easy_svc::proto::{IF_DISPLAY_MGR, IF_FS_OPEN, IF_INIT_CTL, IF_INPUT, IF_MEMMGR, IF_NET_REQ};
use easy_svc::service::{CapDecl, InterfaceDecl, ServiceDecl};

pub const PROVIDES: &[InterfaceDecl] = &[
    // P0-2: the evaluated per-zone service plan is published on this endpoint
    // for zone managers (zoned OP_RECONFIG); optional for consumers.
    InterfaceDecl { kind: easy_svc::reconfig::IF_RECONFIG, name: b"reconfig" },
];
pub const REQUIRES: &[CapDecl] = &[
    CapDecl::OwnEndpoint,
    CapDecl::OwnReply,
    CapDecl::Interface(IF_FS_OPEN),
    CapDecl::Untyped(29),
    CapDecl::Interface(IF_DISPLAY_MGR),
    CapDecl::Interface(IF_INPUT),
    CapDecl::Interface(IF_NET_REQ),
    // Second 512 MiB untyped: a full Xfce session's file-page cache + guest
    // mappings outgrow a single 512 MiB (max boot untyped on this kernel).
    CapDecl::Untyped(28),
    // Third untyped: the dedicated page-table untyped adopted by easy-alloc
    // (requires[8] = startup slot 24).
    CapDecl::Untyped(28),
    // IF_MEMMGR: heap growth via memmgr child untypeds.
    CapDecl::Interface(IF_MEMMGR),
    // IF_INIT_CTL: init control endpoint, used by the /dev/easyos-reconfig
    // bridge so a guest's reconfigured can request runtime overrides without
    // holding the init control capability itself (P0-reconfig).
    CapDecl::Interface(IF_INIT_CTL),
];
pub const SERVICE: ServiceDecl = ServiceDecl::new(b"linuxserver", PROVIDES, REQUIRES);

easy_svc::embed_service!(SERVICE);
