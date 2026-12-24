//! Which devices write in the name of which OpenPGP key.
//!
//! `kp-sync` decides who may change what; this module gives it the keyring's
//! answers, and signs certificates and revocations with the person's key. Each
//! device certifies itself only, so a certificate also proves that the device
//! holds the key.

use anyhow::{Context, Result, ensure};
use kryptopass_core::util::unix_millis;
use kryptopass_identity::{DeviceId, DeviceIdentity};
use kryptopass_keystate::KeyCache;
use kryptopass_openpgp::Keyring;
use kryptopass_store::SqliteStore;
use kryptopass_sync::{
    Certificate, Fingerprint, KeyTrust, Revocation, Statements, SyncError, SyncStore,
};

/// The local keyring as Sync sees it.
pub struct KeyringTrust {
    keyring: Keyring,
    /// Keys of other people the user accepted new items from.
    accepted: Vec<Fingerprint>,
}

impl KeyringTrust {
    /// Keys with their secret part here are always accepted; `accepted` adds
    /// those of the people the user chose.
    pub fn new(keyring: Keyring, accepted: Vec<Fingerprint>) -> Self {
        Self { keyring, accepted }
    }

    /// Whether the secret part of `key` is here.
    pub fn has_secret(&self, key: &Fingerprint) -> Result<bool, SyncError> {
        Ok(self
            .keyring
            .key(&openpgp(key)?)
            .map_err(|error| failed(&error))?
            .is_some_and(|info| info.has_secret))
    }
}

impl KeyTrust for KeyringTrust {
    fn verify(
        &self,
        key: &Fingerprint,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, SyncError> {
        self.keyring
            .verify_detached(&openpgp(key)?, message, signature)
            .map_err(|error| failed(&error))
    }

    fn is_revoked(&self, key: &Fingerprint) -> Result<bool, SyncError> {
        self.keyring
            .is_revoked(&openpgp(key)?)
            .map_err(|error| failed(&error))
    }

    fn is_accepted(&self, key: &Fingerprint) -> Result<bool, SyncError> {
        Ok(self.accepted.contains(key) || self.has_secret(key)?)
    }
}

/// Certifies this device with `key`, so its changes to what is encrypted to
/// that key are accepted elsewhere. Always asks for the passphrase, even when
/// gpg-agent has it. Does nothing if the key certified it before.
pub fn certify_device(
    keyring: &Keyring,
    store: &mut SqliteStore,
    identity: &DeviceIdentity,
    key: &Fingerprint,
) -> Result<()> {
    let device = identity.public_identity();
    let known = store.statements()?;
    let revoked = known
        .revocations
        .iter()
        .any(|revocation| revocation.device == device.device_id && revocation.key == *key);
    ensure!(!revoked, "the key revoked this device; pair it again");
    if known
        .certificates
        .iter()
        .any(|certificate| certificate.device == device && certificate.key == *key)
    {
        return Ok(());
    }
    let created_at_millis = unix_millis();
    let certificate = Certificate {
        device,
        key: key.clone(),
        created_at_millis,
        signature: sign(
            keyring,
            key,
            &Certificate::message(&device, key, created_at_millis),
        )?,
    };
    store.add_statements(&Statements {
        certificates: vec![certificate],
        ..Statements::default()
    })?;
    tracing::info!("this device was certified for a key");
    Ok(())
}

/// Takes back, for good, what `key` certified about `device`. What this vault
/// already has from it stays, signed again by this device. Always asks for the
/// passphrase.
pub fn revoke_device(
    keyring: &Keyring,
    store: &mut SqliteStore,
    device: DeviceId,
    key: &Fingerprint,
) -> Result<()> {
    let created_at_millis = unix_millis();
    let revocation = Revocation {
        device,
        key: key.clone(),
        created_at_millis,
        signature: sign(
            keyring,
            key,
            &Revocation::message(&device, key, created_at_millis),
        )?,
    };
    store.revoke_device(&revocation)?;
    Ok(())
}

/// Signs with the passphrase typed for this, and checks the result as the
/// other devices will.
fn sign(keyring: &Keyring, key: &Fingerprint, message: &[u8]) -> Result<Vec<u8>> {
    let signer = openpgp(key)?;
    let keygrips = keyring.keygrips(&signer)?;
    KeyCache::open(keyring.home())
        .context("could not reach gpg-agent")?
        .forget(&keygrips)
        .context("could not make gpg-agent forget the passphrase")?;
    let signature = keyring.sign_detached(&signer, message)?;
    ensure!(
        keyring.verify_detached(&signer, message, &signature)?,
        "the new signature does not verify"
    );
    Ok(signature)
}

fn openpgp(key: &Fingerprint) -> Result<kryptopass_openpgp::Fingerprint, SyncError> {
    let hex: String = key
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    kryptopass_openpgp::Fingerprint::parse(&hex).map_err(|_| SyncError::InvalidObject)
}

fn failed(error: &kryptopass_openpgp::Error) -> SyncError {
    tracing::warn!(%error, "the keyring could not answer Sync");
    SyncError::Storage
}
