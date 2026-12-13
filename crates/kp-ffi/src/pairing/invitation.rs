//! Pairing invitations and the in-memory single-use ledger.
//!
//! Desktop keeps its invitation ledger in SQLite. On the phone an invitation
//! lives only in this process: it is registered here when issued and spent
//! here when a peer answers it, so after a restart nobody can answer it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use kryptopass_identity::{
    DeviceId, InvitationTokenHash, PublicIdentity, TrustStore, TrustStoreError,
};
use kryptopass_pairing::PairingInvitation;

use super::types::FfiPairingError;

/// Invitations held at once; expired ones are pruned first.
const MAX_LEDGER_ENTRIES: usize = 64;

/// A pairing invitation: issued here (host) or read from a QR code (guest).
#[derive(uniffi::Object)]
pub struct FfiInvitation {
    pub(crate) inner: PairingInvitation,
}

impl std::fmt::Debug for FfiInvitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FfiInvitation([redacted])")
    }
}

#[uniffi::export]
impl FfiInvitation {
    /// A fresh invitation this device hosts, valid for `lifetime_ms` (at most
    /// ten minutes). It can be answered once.
    #[uniffi::constructor]
    pub fn issue(lifetime_ms: u64, now_ms: i64) -> Result<Self, FfiPairingError> {
        let inner =
            PairingInvitation::create(&mut LedgerStore, now_ms, Duration::from_millis(lifetime_ms))
                .map_err(|_| FfiPairingError::InvalidInput)?;
        Ok(Self { inner })
    }

    /// The invitation in a scanned QR code or pasted bootstrap.
    #[uniffi::constructor]
    pub fn from_qr_bytes(bytes: Vec<u8>) -> Result<Self, FfiPairingError> {
        PairingInvitation::from_qr(&bytes)
            .map(|inner| Self { inner })
            .map_err(|_| FfiPairingError::InvalidInput)
    }

    /// The bytes for the QR code. They carry the bearer token.
    pub fn to_qr_bytes(&self) -> Result<Vec<u8>, FfiPairingError> {
        self.inner
            .to_qr_bytes()
            .map(|qr| qr.as_bytes().to_vec())
            .map_err(|_| FfiPairingError::InvalidInput)
    }

    pub fn expires_at_ms(&self) -> i64 {
        self.inner.expires_at_ms()
    }
}

struct Entry {
    token_hash: InvitationTokenHash,
    expires_at_ms: i64,
    consumed: bool,
}

static LEDGER: Mutex<Option<HashMap<[u8; 16], Entry>>> = Mutex::new(None);

pub(crate) fn register(
    invite_id: [u8; 16],
    raw_token: &[u8; 32],
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<InvitationTokenHash, TrustStoreError> {
    if now_ms < 0 || expires_at_ms <= now_ms {
        return Err(TrustStoreError::InvalidTimestamp);
    }
    let mut guard = LEDGER.lock().map_err(|_| TrustStoreError::InvalidProfile)?;
    let ledger = guard.get_or_insert_with(HashMap::new);
    ledger.retain(|_, entry| entry.expires_at_ms > now_ms);
    if ledger.contains_key(&invite_id) {
        return Err(TrustStoreError::InvitationAlreadyRegistered);
    }
    if ledger.len() >= MAX_LEDGER_ENTRIES {
        return Err(TrustStoreError::InvitationLimitReached);
    }
    let token_hash = InvitationTokenHash::from_token(raw_token);
    ledger.insert(
        invite_id,
        Entry {
            token_hash,
            expires_at_ms,
            consumed: false,
        },
    );
    Ok(token_hash)
}

pub(crate) fn consume(
    invite_id: &[u8; 16],
    token_hash: &InvitationTokenHash,
    now_ms: i64,
) -> Result<(), TrustStoreError> {
    if now_ms < 0 {
        return Err(TrustStoreError::InvalidTimestamp);
    }
    let mut guard = LEDGER.lock().map_err(|_| TrustStoreError::InvalidProfile)?;
    let entry = guard
        .as_mut()
        .and_then(|ledger| ledger.get_mut(invite_id))
        .filter(|entry| {
            !entry.consumed && entry.expires_at_ms > now_ms && entry.token_hash == *token_hash
        })
        .ok_or(TrustStoreError::InvitationUnavailable)?;
    entry.consumed = true;
    Ok(())
}

/// The ledger alone, for issuing an invitation outside any pairing run.
struct LedgerStore;

impl TrustStore for LedgerStore {
    fn local_device_id(&self) -> DeviceId {
        DeviceId::from_bytes([0; 32])
    }

    fn authorize_peer(&mut self, _: &PublicIdentity, _: i64) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::UnsupportedPlatform)
    }

    fn lookup_trusted_peer(&self, _: &DeviceId) -> Result<PublicIdentity, TrustStoreError> {
        Err(TrustStoreError::UnknownOrRevokedPeer)
    }

    fn list_trusted_peers(&self) -> Result<Vec<PublicIdentity>, TrustStoreError> {
        Err(TrustStoreError::UnsupportedPlatform)
    }

    fn revoke_peer(&mut self, _: &DeviceId, _: i64) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::UnsupportedPlatform)
    }

    fn forget_authorized_peer(&mut self, _: &DeviceId) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::UnsupportedPlatform)
    }

    fn register_invitation(
        &mut self,
        invite_id: [u8; 16],
        raw_token: &[u8; 32],
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<InvitationTokenHash, TrustStoreError> {
        register(invite_id, raw_token, expires_at_ms, now_ms)
    }

    fn consume_invitation(
        &mut self,
        invite_id: &[u8; 16],
        token_hash: &InvitationTokenHash,
        now_ms: i64,
    ) -> Result<(), TrustStoreError> {
        consume(invite_id, token_hash, now_ms)
    }
}
