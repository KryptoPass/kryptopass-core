//! The GnuPG engine: GPGME, and the `gpg` binary for what GPGME cannot do.

pub(crate) mod backend;
pub(crate) mod crypto;
pub(crate) mod files;
pub(crate) mod gpg_cli;
pub(crate) mod keyring;
pub(crate) mod model;
pub(crate) mod operation;
pub(crate) mod recipients;
pub(crate) mod revocation;
pub(crate) mod signature;
