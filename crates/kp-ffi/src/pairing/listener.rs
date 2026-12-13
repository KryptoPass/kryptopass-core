//! What Kotlin implements besides the carrier: progress for the screen, the
//! SAS decision and the trust repository, plus cancellation from the app.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use kryptopass_identity::{
    DeviceId, InvitationTokenHash, PublicIdentity, TrustStore, TrustStoreError,
};
use kryptopass_pairing::{LocalApproval, LocalDecision, SasDisplay};
use tokio::sync::watch;

use super::invitation;
use super::transport::FfiTransport;
use super::types::{FfiDecision, FfiPairingState, FfiPublicIdentity, FfiSasEmoji, FfiTrustError};

/// Progress of one attempt for the screen. Must return quickly.
#[uniffi::export(with_foreign)]
pub trait FfiPairingListener: Send + Sync {
    fn on_state(&self, state: FfiPairingState);
}

/// Shows the seven emoji and returns the person's decision. Blocks until the
/// person decides or the attempt ends (then it returns `Cancel`).
#[uniffi::export(with_foreign)]
pub trait FfiApproval: Send + Sync {
    fn confirm_sas(&self, sas: Vec<FfiSasEmoji>) -> FfiDecision;
}

/// The app's trust repository. Calls are short (SQLite).
#[uniffi::export(with_foreign)]
pub trait FfiTrustStore: Send + Sync {
    fn local_device_id(&self) -> Vec<u8>;
    /// The exact trusted identity, or `None` for unknown or revoked peers.
    fn lookup_trusted_peer(&self, device_id: Vec<u8>) -> Option<FfiPublicIdentity>;
    /// Atomically records a newly paired peer.
    fn commit_trusted_peer(&self, peer: FfiPublicIdentity) -> Result<(), FfiTrustError>;
}

/// Sends each progress state at most once, in the order first reached.
#[derive(Clone)]
pub(crate) struct Progress {
    listener: Option<Arc<dyn FfiPairingListener>>,
    sent: Arc<Mutex<Vec<FfiPairingState>>>,
}

impl Progress {
    pub(crate) fn new(listener: Option<Arc<dyn FfiPairingListener>>) -> Self {
        Self {
            listener,
            sent: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn once(&self, state: FfiPairingState) {
        let Some(listener) = &self.listener else {
            return;
        };
        let Ok(mut sent) = self.sent.lock() else {
            return;
        };
        if sent.contains(&state) {
            return;
        }
        sent.push(state);
        drop(sent);
        listener.on_state(state);
    }
}

/// The SAS question, asked through Kotlin on the blocking pool so the engine
/// keeps reading the peer's abort while the person decides.
pub(crate) struct Approval {
    pub(crate) inner: Option<Arc<dyn FfiApproval>>,
    pub(crate) progress: Progress,
}

#[async_trait]
impl LocalApproval for Approval {
    async fn confirm_sas(&mut self, sas: &SasDisplay) -> LocalDecision {
        let Some(inner) = self.inner.clone() else {
            tracing::warn!(
                reason = "no_approval",
                "Pairing: SAS asked without an approval"
            );
            return LocalDecision::Cancel;
        };
        self.progress.once(FfiPairingState::AwaitingLocalApproval);
        let emojis: Vec<FfiSasEmoji> = sas.emojis.iter().copied().map(Into::into).collect();
        let decision = tokio::task::spawn_blocking(move || inner.confirm_sas(emojis))
            .await
            .unwrap_or(FfiDecision::Cancel);
        tracing::info!(?decision, "Pairing: local SAS decision");
        match decision {
            FfiDecision::Accept => {
                self.progress.once(FfiPairingState::ConfirmationExchange);
                LocalDecision::Approve
            }
            FfiDecision::Reject => LocalDecision::Reject,
            FfiDecision::Cancel => LocalDecision::Cancel,
        }
    }
}

/// Kotlin's trust repository plus the in-memory invitation ledger.
pub(crate) struct Trust {
    inner: Arc<dyn FfiTrustStore>,
    local: DeviceId,
    progress: Progress,
}

impl Trust {
    /// `None` when Kotlin's local device id is not 32 bytes.
    pub(crate) fn new(inner: Arc<dyn FfiTrustStore>, progress: Progress) -> Option<Self> {
        let local: [u8; 32] = inner.local_device_id().as_slice().try_into().ok()?;
        Some(Self {
            inner,
            local: DeviceId::from_bytes(local),
            progress,
        })
    }
}

impl TrustStore for Trust {
    fn local_device_id(&self) -> DeviceId {
        self.local
    }

    fn authorize_peer(&mut self, peer: &PublicIdentity, _: i64) -> Result<(), TrustStoreError> {
        self.progress.once(FfiPairingState::PersistingTrust);
        self.inner
            .commit_trusted_peer((*peer).into())
            .map_err(|error| {
                tracing::warn!(?error, "Pairing: trust commit failed");
                match error {
                    FfiTrustError::KeyConflict => TrustStoreError::KeyConflict,
                    FfiTrustError::Revoked => TrustStoreError::PeerRevoked,
                    FfiTrustError::Storage => TrustStoreError::InvalidProfile,
                }
            })
    }

    fn lookup_trusted_peer(&self, device_id: &DeviceId) -> Result<PublicIdentity, TrustStoreError> {
        let found = self
            .inner
            .lookup_trusted_peer(device_id.as_bytes().to_vec())
            .ok_or(TrustStoreError::UnknownOrRevokedPeer)?;
        found
            .to_core()
            .filter(|identity| identity.device_id == *device_id)
            .ok_or(TrustStoreError::IdentityMismatch)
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
        invitation::register(invite_id, raw_token, expires_at_ms, now_ms)
    }

    fn consume_invitation(
        &mut self,
        invite_id: &[u8; 16],
        token_hash: &InvitationTokenHash,
        now_ms: i64,
    ) -> Result<(), TrustStoreError> {
        invitation::consume(invite_id, token_hash, now_ms)
    }
}

/// Cancels one attempt from the app: the run stops and the carrier is
/// cancelled so blocked Kotlin calls wake up.
#[derive(uniffi::Object)]
pub struct FfiCancellation {
    cancelled: AtomicBool,
    signal: watch::Sender<bool>,
    carrier: Mutex<Option<Arc<dyn FfiTransport>>>,
}

impl std::fmt::Debug for FfiCancellation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FfiCancellation(cancelled={})", self.is_cancelled())
    }
}

#[uniffi::export]
impl FfiCancellation {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            signal: watch::channel(false).0,
            carrier: Mutex::new(None),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.signal.send_replace(true);
        let carrier = self.carrier.lock().ok().and_then(|carrier| carrier.clone());
        if let Some(carrier) = carrier {
            carrier.cancel();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

impl Default for FfiCancellation {
    fn default() -> Self {
        Self::new()
    }
}

impl FfiCancellation {
    /// Ties the carrier to this cancellation; cancels it at once when the
    /// attempt was already cancelled.
    pub(crate) fn attach(&self, carrier: Arc<dyn FfiTransport>) {
        if let Ok(mut slot) = self.carrier.lock() {
            *slot = Some(Arc::clone(&carrier));
        }
        if self.is_cancelled() {
            carrier.cancel();
        }
    }

    pub(crate) fn detach(&self) {
        if let Ok(mut slot) = self.carrier.lock() {
            *slot = None;
        }
    }

    /// Resolves when [`Self::cancel`] is called.
    pub(crate) async fn cancelled(&self) {
        let mut signal = self.signal.subscribe();
        let _ = signal.wait_for(|cancelled| *cancelled).await;
    }
}
