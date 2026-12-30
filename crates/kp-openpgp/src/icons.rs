//! The encryption port of `kp-icons` on this keyring.
//!
//! Only compiled with the `icons` feature, so the keyring manager does not
//! depend on the icons.

use kp_icons::{KeyId, Seal, SealError};

use crate::crypto::Unlock;
use crate::error::{Error, Result};
use crate::keyring::Keyring;
use crate::types::Fingerprint;

/// Larger than any pack `kp-icons` makes.
const MAX_BYTES: usize = 128 * 1024 * 1024 + 64 * 1024;

/// Encrypts the icons with this keyring. It only opens a key whose passphrase
/// gpg-agent has: icons never make pinentry appear.
#[derive(Clone, Debug)]
pub struct KeyringSeal {
    keyring: Keyring,
}

impl KeyringSeal {
    pub fn new(keyring: Keyring) -> Self {
        Self { keyring }
    }

    fn encrypt(&self, content: &[u8], key: &KeyId) -> Result<Vec<u8>> {
        let key = Fingerprint::parse(&key.0)?;
        self.keyring.encrypt(content, &[key], MAX_BYTES)
    }
}

impl Seal for KeyringSeal {
    fn seal(&self, content: &[u8], key: &KeyId) -> std::result::Result<Vec<u8>, SealError> {
        self.encrypt(content, key).map_err(|error| {
            tracing::warn!(%error, "the icons were not encrypted");
            SealError::Unreadable
        })
    }

    fn open(&self, message: &[u8]) -> std::result::Result<Vec<u8>, SealError> {
        self.keyring
            .decrypt(message, Unlock::Cached, MAX_BYTES)
            .map(|content| content.as_slice().to_vec())
            .map_err(|error| match error {
                Error::Locked | Error::BadPassphrase | Error::NoSecretKey => SealError::Locked,
                Error::Canceled => SealError::Canceled,
                _ => SealError::Unreadable,
            })
    }
}
