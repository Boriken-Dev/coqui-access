//! The platform's acceptor, behind one small surface.

use crate::engine::Acceptor;

mod unsupported;
pub(crate) use unsupported::open;

/// Whether this build can accept Kerberos tokens.
pub(crate) const SUPPORTED: bool = false;
/// Whether the platform names accounts as `DOMAIN\user` and by SID.
pub(crate) const HAS_WINDOWS_NAMES: bool = false;

/// An acceptor, and the service names the platform derives when the configuration names none.
pub(crate) struct Opened {
    pub(crate) acceptor: Box<dyn Acceptor>,
    pub(crate) derived_service_names: Vec<String>,
}
