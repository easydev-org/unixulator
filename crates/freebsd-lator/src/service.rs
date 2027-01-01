//! Declarative manifest record for freebsdserver (embedded `.easy_svc_meta`).
use easy_svc::service::{CapDecl, InterfaceDecl, ServiceDecl};
pub const PROVIDES: &[InterfaceDecl] = &[];
pub const REQUIRES: &[CapDecl] = &[CapDecl::OwnEndpoint, CapDecl::OwnReply];
pub const SERVICE: ServiceDecl = ServiceDecl::new(b"freebsdserver", PROVIDES, REQUIRES);
easy_svc::embed_service!(SERVICE);
