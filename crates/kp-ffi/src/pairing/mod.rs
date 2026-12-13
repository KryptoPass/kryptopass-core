//! Pairing and reconnect (Noise XX + SAS) and the authenticated session, for
//! the phone. The engine is `kp-pairing`, the same as on Desktop; Kotlin
//! supplies the carrier, the trust repository and the SAS screen.
//!
//! The calls are blocking, for the app's worker threads, as the Kotlin
//! implementation they replace was. They run on this crate's tokio runtime.

mod identity;
mod invitation;
mod listener;
mod offer;
mod session;
mod transport;
mod types;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use kryptopass_pairing::{PairingConfig, PairingEngine, PairingRole, sas_emoji_catalog};

pub use identity::{FfiDeviceIdentity, device_id_for_signing_key, is_valid_public_identity};
pub use invitation::FfiInvitation;
pub use listener::{FfiApproval, FfiCancellation, FfiPairingListener, FfiTrustStore};
pub use offer::{FfiLanEndpoint, FfiPairingOffer, decode_pairing_offer, encode_pairing_offer};
pub use session::FfiSession;
pub use transport::FfiTransport;
pub use types::{
    FfiChannel, FfiConnectionFamily, FfiConnectionInfo, FfiConnectionRoute, FfiDecision,
    FfiDecodedMessage, FfiFrame, FfiPairingError, FfiPairingMode, FfiPairingRole, FfiPairingState,
    FfiPublicIdentity, FfiSasEmoji, FfiTransportError, FfiTrustError,
};

use listener::{Approval, Progress, Trust};
use transport::{Carrier, CarrierTransport};

/// The longest attempt accepted, as before (24 h).
const MAX_PAIRING_TIMEOUT_MS: u64 = 86_400_000;

/// Runtime for the blocking calls. Pairing waits on the blocking pool for
/// Kotlin's carrier and SAS screen, so it needs worker threads of its own.
pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("kp-pairing")
            .enable_all()
            .build()
            .unwrap_or_else(|error| panic!("the pairing runtime cannot start: {error}"))
    })
}

/// The 64 SAS symbols in index order (Matrix v1.16 catalog).
#[uniffi::export]
pub fn sas_catalog() -> Vec<FfiSasEmoji> {
    sas_emoji_catalog().into_iter().map(Into::into).collect()
}

/// Runs one pairing (with `invitation`) or reconnect (with `expected_peer`)
/// over Kotlin's carrier and returns the authenticated session.
///
/// Pairing as responder spends a hosted invitation once. Trust is committed
/// through `trust` only after both people approved the SAS and the
/// readiness exchange finished. Cancelling `cancellation` stops the attempt
/// and cancels the carrier.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn run_pairing(
    identity: Arc<FfiDeviceIdentity>,
    mode: FfiPairingMode,
    role: FfiPairingRole,
    invitation: Option<Arc<FfiInvitation>>,
    expected_peer: Option<FfiPublicIdentity>,
    session_id: Vec<u8>,
    now_ms: i64,
    transport: Arc<dyn FfiTransport>,
    trust: Arc<dyn FfiTrustStore>,
    approval: Option<Arc<dyn FfiApproval>>,
    cancellation: Arc<FfiCancellation>,
    timeout_ms: u64,
    listener: Option<Arc<dyn FfiPairingListener>>,
) -> Result<Arc<FfiSession>, FfiPairingError> {
    let session_id: [u8; 16] = session_id
        .as_slice()
        .try_into()
        .map_err(|_| FfiPairingError::InvalidInput)?;
    if !(1..=MAX_PAIRING_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(FfiPairingError::InvalidInput);
    }
    let engine_role = match role {
        FfiPairingRole::Initiator => PairingRole::Initiator,
        FfiPairingRole::Responder => PairingRole::Responder,
    };
    let mut config = match (mode, &invitation, &expected_peer) {
        (FfiPairingMode::Pairing, Some(_), None) => {
            PairingConfig::pairing(session_id, engine_role, now_ms)
        }
        (FfiPairingMode::Reconnect, None, Some(peer)) => {
            let peer = peer.to_core().ok_or(FfiPairingError::IdentityMismatch)?;
            PairingConfig::reconnect(session_id, engine_role, now_ms, peer)
        }
        _ => return Err(FfiPairingError::InvalidInput),
    };
    config.timeout = Duration::from_millis(timeout_ms);

    let progress = Progress::new(listener);
    progress.once(FfiPairingState::Connecting);
    let trust = Trust::new(trust, progress.clone()).ok_or(FfiPairingError::InvalidInput)?;
    let carrier = Carrier::new(Arc::clone(&transport));
    cancellation.attach(Arc::clone(&transport));
    tracing::info!(?mode, ?role, "Pairing: started");

    let result = runtime().block_on(async {
        let engine = PairingEngine::new(
            CarrierTransport::new(Arc::clone(&carrier), progress.clone()),
            &identity.inner,
            Box::new(trust),
            config,
        )?;
        let mut approval = Approval {
            inner: approval,
            progress,
        };
        let invitation = invitation.as_ref().map(|invitation| &invitation.inner);
        tokio::select! {
            outcome = engine.run(invitation, &mut approval) => outcome,
            () = cancellation.cancelled() => Err(kryptopass_pairing::PairingError::Cancelled),
        }
    });
    cancellation.detach();

    match result {
        Ok(outcome) => {
            tracing::info!(?mode, "Pairing: authenticated session ready");
            let sas = outcome
                .sas
                .map(|sas| sas.emojis.iter().copied().map(Into::into).collect());
            Ok(Arc::new(FfiSession::new(
                outcome.session,
                carrier,
                outcome.peer.into(),
                mode,
                sas,
                identity.inner.device_id().as_bytes().to_vec(),
            )))
        }
        Err(error) => {
            let mapped = FfiPairingError::from(error);
            tracing::warn!(?mode, error = ?mapped, "Pairing: failed");
            transport.cancel();
            Err(mapped)
        }
    }
}
