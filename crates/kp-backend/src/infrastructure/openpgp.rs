//! OpenPGP operations backed by the user's GnuPG keyring.
//!
//! [`engine`] holds the GPGME adapter, [`bounded`] its size-checked
//! encryption/decryption and output sinks, [`transfer`] the protected private
//! key export for the phone, [`wrapper`] the approval-nonce engine wrapper,
//! and the debug-only [`synthetic`] and [`isolated`] fixture.

mod bounded;
mod engine;
mod transfer;
mod wrapper;

#[cfg(debug_assertions)]
mod isolated;
#[cfg(debug_assertions)]
mod synthetic;

#[cfg(test)]
use engine::is_user_dismissal;
pub use engine::{AccessProven, GnuPgOpenPgp, PromptDismissed};
pub use transfer::{SyntheticTransferMaterial, prepare_private_key_transfer};

#[cfg(debug_assertions)]
pub use isolated::IsolatedGnuPgOpenPgp;
#[cfg(debug_assertions)]
pub use synthetic::{SyntheticFixture, prepare_synthetic_transfer, synthetic_transfer_fingerprint};

/// Receiving the vault identity from a paired phone (key transfer).
pub mod inbound_key;

#[cfg(test)]
#[path = "../../tests/unit/infrastructure/openpgp.rs"]
mod tests;
