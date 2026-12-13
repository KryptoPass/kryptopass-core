//! Kotlin's carrier (the WebRTC DataChannel, or TCP in the emulator) seen as
//! a `PeerTransport` by the pairing engine and the session.
//!
//! Kotlin's calls block, so they run on tokio's blocking pool. A receive in
//! flight is kept in [`Carrier`] when the future waiting for it is dropped
//! (a select in the engine, a session receive that timed out): the next
//! receive collects it, so a frame is never lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use kryptopass_protocol::Channel;
use kryptopass_transport::{ConnectionInfo, PeerTransport, TransportError, TransportFrame};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::listener::Progress;
use super::types::{FfiChannel, FfiConnectionInfo, FfiFrame, FfiPairingState, FfiTransportError};

/// How long one blocking receive waits in Kotlin before it is polled again.
const RECEIVE_POLL: Duration = Duration::from_millis(250);
/// Send deadline during pairing; sessions pass their own per call.
pub(crate) const PAIRING_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// The carrier Kotlin implements. Every call may block up to its timeout.
#[uniffi::export(with_foreign)]
pub trait FfiTransport: Send + Sync {
    /// Sends one complete frame within `timeout_ms`.
    fn send(
        &self,
        channel: FfiChannel,
        frame: Vec<u8>,
        timeout_ms: u64,
    ) -> Result<(), FfiTransportError>;
    /// The next frame, or `None` when `timeout_ms` passes without one.
    fn receive(&self, timeout_ms: u64) -> Result<Option<FfiFrame>, FfiTransportError>;
    /// Route metadata; `None` when unknown or closed. Must not block.
    fn connection_info(&self) -> Option<FfiConnectionInfo>;
    /// Ends the link at once and wakes blocked calls.
    fn cancel(&self);
    /// Closes the link, letting queued frames go first.
    /// (`close` is taken by the generated `AutoCloseable`.)
    fn close_link(&self);
}

type PendingReceive = JoinHandle<Result<Option<FfiFrame>, FfiTransportError>>;

/// State shared by the engine's adapter and the session that outlives it.
pub(crate) struct Carrier {
    pub(crate) inner: Arc<dyn FfiTransport>,
    pending: Mutex<Option<PendingReceive>>,
    /// A frame the session already took from Kotlin, for the codec to read.
    handed: std::sync::Mutex<Option<TransportFrame>>,
    send_timeout_ms: AtomicU64,
}

impl Carrier {
    pub(crate) fn new(inner: Arc<dyn FfiTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            pending: Mutex::new(None),
            handed: std::sync::Mutex::new(None),
            send_timeout_ms: AtomicU64::new(millis(PAIRING_SEND_TIMEOUT)),
        })
    }

    pub(crate) fn set_send_timeout(&self, timeout: Duration) {
        self.send_timeout_ms
            .store(millis(timeout), Ordering::Relaxed);
    }

    /// The next frame from Kotlin, or `None` once `deadline` passes.
    /// Cancel-safe: a receive still running in Kotlin is kept for later.
    pub(crate) async fn next_frame(
        &self,
        deadline: Option<Instant>,
    ) -> Result<Option<TransportFrame>, FfiTransportError> {
        let mut pending = self.pending.lock().await;
        loop {
            let handle = pending.get_or_insert_with(|| {
                let inner = Arc::clone(&self.inner);
                tokio::task::spawn_blocking(move || inner.receive(millis(RECEIVE_POLL)))
            });
            let joined = match deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, handle).await {
                    Ok(joined) => joined,
                    Err(_) => return Ok(None),
                },
                None => handle.await,
            };
            *pending = None;
            match joined.map_err(|_| FfiTransportError::Io)? {
                Ok(Some(frame)) => {
                    return Ok(Some(TransportFrame {
                        channel: frame.channel.into(),
                        data: frame.data,
                    }));
                }
                Ok(None) => {
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        return Ok(None);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Leaves a frame for the session's codec to read next.
    pub(crate) fn hand(&self, frame: TransportFrame) {
        if let Ok(mut handed) = self.handed.lock() {
            *handed = Some(frame);
        }
    }

    fn take_handed(&self) -> Option<TransportFrame> {
        self.handed.lock().ok()?.take()
    }
}

/// The engine's and the session's view of the carrier.
pub(crate) struct CarrierTransport {
    carrier: Arc<Carrier>,
    progress: Progress,
}

impl CarrierTransport {
    pub(crate) fn new(carrier: Arc<Carrier>, progress: Progress) -> Self {
        Self { carrier, progress }
    }
}

#[async_trait]
impl PeerTransport for CarrierTransport {
    async fn connection_info(&mut self) -> ConnectionInfo {
        self.carrier
            .inner
            .connection_info()
            .map(Into::into)
            .unwrap_or_default()
    }

    async fn send(&mut self, channel: Channel, data: &[u8]) -> Result<(), TransportError> {
        self.progress.once(FfiPairingState::NoiseHandshake);
        let inner = Arc::clone(&self.carrier.inner);
        let frame = data.to_vec();
        let timeout_ms = self.carrier.send_timeout_ms.load(Ordering::Relaxed);
        tokio::task::spawn_blocking(move || inner.send(channel.into(), frame, timeout_ms))
            .await
            .map_err(|_| TransportError::Closed)?
            .map_err(|error| match error {
                FfiTransportError::Timeout => TransportError::SendTimedOut,
                other => other.into(),
            })
    }

    async fn receive(&mut self) -> Result<TransportFrame, TransportError> {
        if let Some(frame) = self.carrier.take_handed() {
            return Ok(frame);
        }
        self.progress.once(FfiPairingState::NoiseHandshake);
        match self.carrier.next_frame(None).await {
            Ok(Some(frame)) => Ok(frame),
            Ok(None) => Err(TransportError::Closed),
            Err(error) => Err(error.into()),
        }
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        let inner = Arc::clone(&self.carrier.inner);
        tokio::task::spawn_blocking(move || inner.close_link())
            .await
            .map_err(|_| TransportError::Closed)
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
