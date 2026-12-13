//! The GnuPG engine: GPGME, the `gpg` binary for what GPGME cannot do, and
//! gpg-agent's passphrase cache.

pub(crate) mod agent;
pub(crate) mod backend;
pub(crate) mod crypto;
pub(crate) mod files;
pub(crate) mod gpg_cli;
pub(crate) mod keyring;
pub(crate) mod model;
pub(crate) mod operation;
pub(crate) mod revocation;
