//! This device's pairing identity: Ed25519 signing key and X25519 Noise key.
//!
//! The private keys stay in Rust. Kotlin only stores the KPID record
//! (`export_record`) inside its encrypted storage and hands it back on start.

use std::sync::Mutex;

use kryptopass_identity::{
    DeviceId, DeviceIdentity, SecureKeyStore, SecureStoreError, SensitiveBytes, StoreIfAbsent,
};
use zeroize::Zeroizing;

use super::types::{FfiPairingError, FfiPublicIdentity};

/// The device identity, with its KPID record (the same format Desktop uses).
#[derive(uniffi::Object)]
pub struct FfiDeviceIdentity {
    pub(crate) inner: DeviceIdentity,
    record: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for FfiDeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FfiDeviceIdentity([redacted])")
    }
}

#[uniffi::export]
impl FfiDeviceIdentity {
    /// A new random identity. Nothing is persisted: the caller stores
    /// [`Self::export_record`] in encrypted storage.
    #[uniffi::constructor]
    pub fn generate() -> Result<Self, FfiPairingError> {
        let store = MemoryKeyStore::default();
        let inner = DeviceIdentity::create_new(&store).map_err(|_| FfiPairingError::Crypto)?;
        let record = store.take().ok_or(FfiPairingError::Crypto)?;
        Ok(Self { inner, record })
    }

    /// The identity in a KPID record; a corrupt or foreign record fails.
    #[uniffi::constructor]
    pub fn decode_record(record: Vec<u8>) -> Result<Self, FfiPairingError> {
        let record = Zeroizing::new(record);
        let store = MemoryKeyStore::with(&record);
        let inner =
            DeviceIdentity::load_existing(&store).map_err(|_| FfiPairingError::InvalidInput)?;
        Ok(Self { inner, record })
    }

    /// The KPID record; the caller keeps it only in encrypted storage.
    pub fn export_record(&self) -> Vec<u8> {
        self.record.to_vec()
    }

    pub fn public_identity(&self) -> FfiPublicIdentity {
        self.inner.public_identity().into()
    }

    /// Ed25519 signature of `message` with this device's signing key.
    pub fn sign(&self, message: Vec<u8>) -> Vec<u8> {
        self.inner.sign(&message).to_vec()
    }
}

/// The device id that belongs to an Ed25519 signing public key.
#[uniffi::export]
pub fn device_id_for_signing_key(signing_public_key: Vec<u8>) -> Result<Vec<u8>, FfiPairingError> {
    let key: [u8; 32] = signing_public_key
        .as_slice()
        .try_into()
        .map_err(|_| FfiPairingError::InvalidInput)?;
    Ok(DeviceId::from_signing_key(&key).as_bytes().to_vec())
}

/// Whether the keys are well formed and the device id belongs to them.
#[uniffi::export]
pub fn is_valid_public_identity(identity: FfiPublicIdentity) -> bool {
    identity.to_core().is_some()
}

/// Holds one KPID record in memory so `kp-identity` can create or load the
/// identity through its usual store interface.
#[derive(Default)]
struct MemoryKeyStore(Mutex<Option<Zeroizing<Vec<u8>>>>);

impl MemoryKeyStore {
    fn with(record: &[u8]) -> Self {
        Self(Mutex::new(Some(Zeroizing::new(record.to_vec()))))
    }

    fn take(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.0.lock().ok()?.take()
    }
}

impl SecureKeyStore for MemoryKeyStore {
    fn load(&self) -> Result<Option<SensitiveBytes>, SecureStoreError> {
        let slot = self
            .0
            .lock()
            .map_err(|_| SecureStoreError::BackendFailure)?;
        Ok(slot
            .as_ref()
            .map(|record| SensitiveBytes::from(record.as_slice())))
    }

    fn store_if_absent(&self, secret: &[u8]) -> Result<StoreIfAbsent, SecureStoreError> {
        let mut slot = self
            .0
            .lock()
            .map_err(|_| SecureStoreError::BackendFailure)?;
        if slot.is_some() {
            return Ok(StoreIfAbsent::AlreadyExists);
        }
        *slot = Some(Zeroizing::new(secret.to_vec()));
        Ok(StoreIfAbsent::Stored)
    }
}
