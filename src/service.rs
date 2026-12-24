//! Declarative manifest for linuxserver (seL4 ABI, phase A).
use easy_svc::proto::IF_FS_OPEN;
use easy_svc::service::{CapDecl, InterfaceDecl, ServiceDecl};

pub const PROVIDES: &[InterfaceDecl] = &[];
pub const REQUIRES: &[CapDecl] = &[
    CapDecl::OwnEndpoint,
    CapDecl::OwnReply,
    CapDecl::Interface(IF_FS_OPEN),
    CapDecl::Untyped(24),
];
pub const SERVICE: ServiceDecl = ServiceDecl::new(b"linuxserver", PROVIDES, REQUIRES);

easy_svc::embed_service!(SERVICE);
