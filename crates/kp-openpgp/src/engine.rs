//! What every OpenPGP engine offers, whichever library runs it.
//!
//! Phase 1 defines only encryption, the part the vault port
//! (`kryptopass_core::vault::Cipher`) needs. Key management, engine
//! capabilities and key custody are designed in phase 2, with a second
//! engine to compare against, so they do not copy GnuPG's shape.

use kryptopass_secure_memory::SensitiveBytes;

use crate::{Fingerprint, Keyring, Result, Unlock};

/// The library behind an engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineKind {
    /// GnuPG through GPGME, with gpg-agent holding the secret keys.
    Gpgme,
}

/// Encrypting and decrypting: the minimum every engine implements.
///
/// Calls block and may wait for the person in a passphrase prompt; run them
/// from a worker thread, never from a UI thread.
pub trait OpenPgpCrypto: Send + Sync {
    /// The library behind this engine.
    fn kind(&self) -> EngineKind;

    /// Fails unless every recipient has a usable encryption key.
    fn check_recipients(&self, recipients: &[Fingerprint]) -> Result<()>;

    /// Encrypts to every recipient; the result never exceeds `max_ciphertext`.
    fn encrypt(
        &self,
        plaintext: &[u8],
        recipients: &[Fingerprint],
        max_ciphertext: usize,
    ) -> Result<Vec<u8>>;

    /// Decrypts with a local secret key; the result never exceeds `max_plaintext`.
    fn decrypt(
        &self,
        ciphertext: &[u8],
        unlock: Unlock,
        max_plaintext: usize,
    ) -> Result<SensitiveBytes>;

    /// Fingerprints of the keys whose secret part this engine can use.
    fn secret_keys(&self) -> Result<Vec<Fingerprint>>;
}

impl OpenPgpCrypto for Keyring {
    fn kind(&self) -> EngineKind {
        EngineKind::Gpgme
    }

    fn check_recipients(&self, recipients: &[Fingerprint]) -> Result<()> {
        recipients
            .iter()
            .try_for_each(|recipient| self.check_recipient(recipient))
    }

    fn encrypt(
        &self,
        plaintext: &[u8],
        recipients: &[Fingerprint],
        max_ciphertext: usize,
    ) -> Result<Vec<u8>> {
        Keyring::encrypt(self, plaintext, recipients, max_ciphertext)
    }

    fn decrypt(
        &self,
        ciphertext: &[u8],
        unlock: Unlock,
        max_plaintext: usize,
    ) -> Result<SensitiveBytes> {
        Keyring::decrypt(self, ciphertext, unlock, max_plaintext)
    }

    fn secret_keys(&self) -> Result<Vec<Fingerprint>> {
        Ok(self
            .list_secret_keys()?
            .into_iter()
            .map(|key| key.fingerprint)
            .collect())
    }
}
