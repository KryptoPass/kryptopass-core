//! The authenticated Noise session after pairing or reconnect.
//!
//! Kotlin reads on one thread and writes on others. A receive waits for the
//! carrier without holding the session, so writes are never stuck behind a
//! read; the session is held only to decrypt and decode the frame.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kryptopass_pairing::EstablishedSession;
use kryptopass_protocol::proto::MessageType;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::runtime;
use super::transport::{Carrier, CarrierTransport};
use super::types::{
    FfiConnectionInfo, FfiDecodedMessage, FfiPairingError, FfiPairingMode, FfiPublicIdentity,
    FfiSasEmoji,
};

/// Upper bound for one session send or receive wait, as before (24 h).
const MAX_IO_TIMEOUT_MS: u64 = 86_400_000;

#[derive(uniffi::Object)]
pub struct FfiSession {
    session: Mutex<Option<EstablishedSession<CarrierTransport>>>,
    carrier: Arc<Carrier>,
    peer: FfiPublicIdentity,
    mode: FfiPairingMode,
    sas: Option<Vec<FfiSasEmoji>>,
    local_device_id: Vec<u8>,
    closed: AtomicBool,
}

impl std::fmt::Debug for FfiSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FfiSession(mode={:?}, closed={})",
            self.mode,
            self.is_closed()
        )
    }
}

impl FfiSession {
    pub(crate) fn new(
        session: EstablishedSession<CarrierTransport>,
        carrier: Arc<Carrier>,
        peer: FfiPublicIdentity,
        mode: FfiPairingMode,
        sas: Option<Vec<FfiSasEmoji>>,
        local_device_id: Vec<u8>,
    ) -> Self {
        Self {
            session: Mutex::new(Some(session)),
            carrier,
            peer,
            mode,
            sas,
            local_device_id,
            closed: AtomicBool::new(false),
        }
    }

    fn ensure_open(&self) -> Result<(), FfiPairingError> {
        if self.is_closed() {
            Err(FfiPairingError::Closed)
        } else {
            Ok(())
        }
    }

    /// Marks the session closed and cancels the carrier after a failure.
    fn poison(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.carrier.inner.cancel();
        }
    }
}

#[uniffi::export]
impl FfiSession {
    pub fn peer(&self) -> FfiPublicIdentity {
        self.peer.clone()
    }

    pub fn mode(&self) -> FfiPairingMode {
        self.mode
    }

    /// The SAS shown during pairing; `None` for a reconnect.
    pub fn sas(&self) -> Option<Vec<FfiSasEmoji>> {
        self.sas.clone()
    }

    pub fn local_device_id(&self) -> Result<Vec<u8>, FfiPairingError> {
        self.ensure_open()?;
        Ok(self.local_device_id.clone())
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Route metadata; never blocks. `None` when closed or unknown.
    pub fn connection_info(&self) -> Option<FfiConnectionInfo> {
        if self.is_closed() {
            return None;
        }
        self.carrier.inner.connection_info()
    }

    /// Encrypts and sends one message. `payload` is the protobuf encoding of
    /// the message for `message_type`; the codec checks it like Desktop does.
    /// Any failure closes the session.
    pub fn send_message(
        &self,
        message_type: i32,
        payload: Vec<u8>,
        timeout_ms: u64,
    ) -> Result<(), FfiPairingError> {
        if !(1..=MAX_IO_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(FfiPairingError::InvalidInput);
        }
        self.ensure_open()?;
        let message_type =
            MessageType::try_from(message_type).map_err(|_| FfiPairingError::Protocol)?;
        let result = runtime().block_on(async {
            let mut guard = self.session.lock().await;
            let session = guard.as_mut().ok_or(FfiPairingError::Closed)?;
            self.carrier
                .set_send_timeout(Duration::from_millis(timeout_ms));
            session
                .send_payload_bytes(message_type, payload)
                .await
                .map_err(FfiPairingError::from)
        });
        if result.is_err() {
            self.poison();
        }
        result
    }

    /// The next authenticated message, or `None` when `timeout_ms` passes
    /// without one. Any failure closes the session.
    pub fn receive_message(
        &self,
        timeout_ms: u64,
    ) -> Result<Option<FfiDecodedMessage>, FfiPairingError> {
        if timeout_ms > MAX_IO_TIMEOUT_MS {
            return Err(FfiPairingError::InvalidInput);
        }
        self.ensure_open()?;
        let result = runtime().block_on(async {
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let Some(frame) = self
                .carrier
                .next_frame(Some(deadline))
                .await
                .map_err(|kind| FfiPairingError::Transport { kind })?
            else {
                return Ok(None);
            };
            let mut guard = self.session.lock().await;
            let session = guard.as_mut().ok_or(FfiPairingError::Closed)?;
            self.carrier.hand(frame);
            let decoded = session.receive_message().await?;
            Ok(Some(FfiDecodedMessage {
                message_id: decoded.message_id,
                message_type: decoded.message_type as i32,
                channel: decoded.channel.into(),
                payload: decoded.payload.encode_to_vec(),
            }))
        });
        if result.is_err() {
            self.poison();
        }
        result
    }

    /// Closes the session, letting a queued close frame leave first.
    /// (`close` is taken by the generated `AutoCloseable` that frees the object.)
    pub fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        runtime().block_on(async {
            if let Some(mut session) = self.session.lock().await.take() {
                let _ = session.close().await;
            }
        });
    }

    /// Ends the session at once, waking blocked calls.
    pub fn cancel(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.carrier.inner.cancel();
    }
}
