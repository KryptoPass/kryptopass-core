//! Values that cross the UniFFI boundary for pairing and sessions.
//!
//! Byte fields are plain `Vec<u8>`: Kotlin owns its copies and wipes them.
//! No type here carries a private key or a token in its `Debug` output.

use kryptopass_identity::{DeviceId, PublicIdentity};
use kryptopass_pairing::{PairingError, SasEmoji};
use kryptopass_protocol::Channel;
use kryptopass_transport::{ConnectionFamily, ConnectionInfo, ConnectionRoute, TransportError};

/// A peer's public identity; every field is 32 bytes.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPublicIdentity {
    pub device_id: Vec<u8>,
    pub signing_public_key: Vec<u8>,
    pub static_public_key: Vec<u8>,
}

impl std::fmt::Debug for FfiPublicIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FfiPublicIdentity([redacted])")
    }
}

impl From<PublicIdentity> for FfiPublicIdentity {
    fn from(identity: PublicIdentity) -> Self {
        Self {
            device_id: identity.device_id.as_bytes().to_vec(),
            signing_public_key: identity.signing_public_key.to_vec(),
            static_public_key: identity.static_public_key.to_vec(),
        }
    }
}

impl FfiPublicIdentity {
    /// The validated identity, or `None` when a key is malformed or the
    /// device id does not belong to the signing key.
    pub(crate) fn to_core(&self) -> Option<PublicIdentity> {
        let signing: [u8; 32] = self.signing_public_key.as_slice().try_into().ok()?;
        let static_key: [u8; 32] = self.static_public_key.as_slice().try_into().ok()?;
        let device_id: [u8; 32] = self.device_id.as_slice().try_into().ok()?;
        let identity = PublicIdentity::new(signing, static_key).ok()?;
        (identity.device_id == DeviceId::from_bytes(device_id)).then_some(identity)
    }
}

/// One of the seven SAS symbols, from the Matrix v1.16 catalog.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSasEmoji {
    pub index: u8,
    pub emoji: String,
    pub name: String,
}

impl From<SasEmoji> for FfiSasEmoji {
    fn from(emoji: SasEmoji) -> Self {
        Self {
            index: emoji.index,
            emoji: emoji.emoji.to_owned(),
            name: emoji.name.to_owned(),
        }
    }
}

/// Logical channel of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiChannel {
    Control,
    Data,
}

impl From<Channel> for FfiChannel {
    fn from(channel: Channel) -> Self {
        match channel {
            Channel::Control => Self::Control,
            Channel::Data => Self::Data,
        }
    }
}

impl From<FfiChannel> for Channel {
    fn from(channel: FfiChannel) -> Self {
        match channel {
            FfiChannel::Control => Self::Control,
            FfiChannel::Data => Self::Data,
        }
    }
}

/// One frame from the carrier.
#[derive(uniffi::Record)]
pub struct FfiFrame {
    pub channel: FfiChannel,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for FfiFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FfiFrame({:?}, {} bytes)", self.channel, self.data.len())
    }
}

/// Observed route of the carrier; never an authorization decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConnectionRoute {
    Local,
    Direct,
    Turn,
}

/// Address family of the selected path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConnectionFamily {
    Unknown,
    Ipv4,
    Ipv6,
    Mixed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiConnectionInfo {
    pub route: FfiConnectionRoute,
    pub family: FfiConnectionFamily,
}

impl From<FfiConnectionInfo> for ConnectionInfo {
    fn from(info: FfiConnectionInfo) -> Self {
        Self {
            route: match info.route {
                FfiConnectionRoute::Local => ConnectionRoute::Local,
                FfiConnectionRoute::Direct => ConnectionRoute::Direct,
                FfiConnectionRoute::Turn => ConnectionRoute::Turn,
            },
            family: match info.family {
                FfiConnectionFamily::Unknown => ConnectionFamily::Unknown,
                FfiConnectionFamily::Ipv4 => ConnectionFamily::Ipv4,
                FfiConnectionFamily::Ipv6 => ConnectionFamily::Ipv6,
                FfiConnectionFamily::Mixed => ConnectionFamily::Mixed,
            },
        }
    }
}

/// The local person's decision on the SAS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDecision {
    Accept,
    Reject,
    Cancel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPairingMode {
    Pairing,
    Reconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPairingRole {
    Initiator,
    Responder,
}

/// Progress of one attempt, for the screen. Terminal states are reported by
/// the result of the call, not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPairingState {
    Connecting,
    NoiseHandshake,
    AwaitingLocalApproval,
    ConfirmationExchange,
    PersistingTrust,
}

/// One authenticated message: the payload is its protobuf encoding, already
/// checked by the codec.
#[derive(uniffi::Record)]
pub struct FfiDecodedMessage {
    pub message_id: u64,
    pub message_type: i32,
    pub channel: FfiChannel,
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for FfiDecodedMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FfiDecodedMessage(id={}, type={}, payload=[redacted])",
            self.message_id, self.message_type
        )
    }
}

/// Carrier failures. Kotlin throws them from its transport; they come back
/// inside [`FfiPairingError::Transport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiTransportError {
    #[error("the carrier is closed")]
    Closed,
    #[error("the carrier failed")]
    Io,
    #[error("the frame is too large")]
    FrameTooLarge,
    #[error("the carrier timed out")]
    Timeout,
    #[error("the carrier was cancelled")]
    Cancelled,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiTransportError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Io
    }
}

impl From<FfiTransportError> for TransportError {
    fn from(error: FfiTransportError) -> Self {
        match error {
            FfiTransportError::Closed | FfiTransportError::Cancelled => Self::Closed,
            FfiTransportError::Io => Self::Closed,
            FfiTransportError::FrameTooLarge => Self::FrameTooLarge {
                actual: 0,
                maximum: kryptopass_transport::MAX_TRANSPORT_FRAME_SIZE,
            },
            FfiTransportError::Timeout => Self::ReceiveTimedOut,
        }
    }
}

/// Trust persistence failures thrown by Kotlin's trust repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiTrustError {
    /// The device id is already bound to other keys.
    #[error("the peer's keys conflict with the stored ones")]
    KeyConflict,
    /// The peer was revoked.
    #[error("the peer is revoked")]
    Revoked,
    /// Storage failed.
    #[error("trust storage failed")]
    Storage,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiTrustError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Storage
    }
}

/// Why a pairing or a session operation failed. Same categories as the app's
/// former Kotlin implementation; no secrets, no peer text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiPairingError {
    #[error("invalid input")]
    InvalidInput,
    #[error("expired")]
    Expired,
    #[error("cancelled")]
    Cancelled,
    #[error("rejected")]
    Rejected,
    #[error("timed out")]
    Timeout,
    #[error("transport failure")]
    Transport { kind: FfiTransportError },
    #[error("protocol failure")]
    Protocol,
    #[error("cryptographic failure")]
    Crypto,
    #[error("peer identity mismatch")]
    IdentityMismatch,
    #[error("trust failure")]
    TrustFailure,
    #[error("peer aborted")]
    RemoteAborted,
    #[error("closed")]
    Closed,
}

impl From<PairingError> for FfiPairingError {
    fn from(error: PairingError) -> Self {
        use kryptopass_pairing::PairingError as E;
        match error {
            E::InvalidConfiguration | E::TimestampOverflow => Self::InvalidInput,
            E::InvalidInvitation | E::Expired => Self::Expired,
            E::InvalidPeerIdentity => Self::IdentityMismatch,
            E::RemoteRejected | E::LocalRejected => Self::Rejected,
            E::Cancelled => Self::Cancelled,
            E::RemoteAborted => Self::RemoteAborted,
            E::CryptoFailure
            | E::InvalidProof
            | E::IncompleteNoiseHandshake
            | E::UnsupportedNoiseSuite
            | E::Randomness => Self::Crypto,
            E::UnexpectedMessage | E::NoiseMessageTooLarge | E::Protocol(_) => Self::Protocol,
            E::Transport(TransportError::ReceiveTimedOut | TransportError::SendTimedOut) => {
                Self::Timeout
            }
            E::Transport(TransportError::FrameTooLarge { .. }) => Self::Transport {
                kind: FfiTransportError::FrameTooLarge,
            },
            E::Transport(_) => Self::Transport {
                kind: FfiTransportError::Closed,
            },
            E::TrustStore(_) => Self::TrustFailure,
            E::SessionClosed => Self::Closed,
        }
    }
}
