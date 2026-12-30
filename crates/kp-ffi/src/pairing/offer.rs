//! The `kp1:` QR code, decoded and encoded by the same codec Desktop uses.
//!
//! The invitation inside carries a bearer token: the app keeps these values
//! only while it pairs, wipes them afterwards, and never logs them.

use std::net::IpAddr;

use kryptopass_protocol::{self as protocol, proto};
use zeroize::Zeroize;

use super::FfiPairingError;

/// One address the offering device listens on: 4 or 16 raw bytes.
#[derive(Clone, uniffi::Record)]
pub struct FfiLanEndpoint {
    pub address: Vec<u8>,
    pub port: u16,
}

/// A decoded offer. Exactly one of `invitation` and `reconnect_device_id` is
/// set; `relay_origin` and `room` are set together.
#[derive(uniffi::Record)]
pub struct FfiPairingOffer {
    pub session_id: Vec<u8>,
    /// The invitation as `FfiInvitation::from_qr_bytes` reads it.
    pub invitation: Option<Vec<u8>>,
    pub reconnect_device_id: Option<Vec<u8>>,
    /// In the order the offering device wants them tried.
    pub lan: Vec<FfiLanEndpoint>,
    pub relay_origin: Option<String>,
    pub room: Option<Vec<u8>>,
}

/// Decode and validate QR text. Anything but a valid `kp1:` offer is
/// `InvalidInput`; the reason is logged without the text.
#[uniffi::export]
pub fn decode_pairing_offer(code: String) -> Result<FfiPairingOffer, FfiPairingError> {
    let mut offer = protocol::decode_pairing_offer(&code).map_err(|error| {
        tracing::warn!(%error, chars = code.len(), "Pairing offer rejected");
        FfiPairingError::InvalidInput
    })?;
    let (invitation, reconnect_device_id) = match offer.purpose.take() {
        Some(proto::pairing_offer::Purpose::Invite(mut wire)) => {
            let encoded = protocol::encode_pairing_invite(&wire);
            wire.single_use_token.zeroize();
            (
                Some(encoded.map_err(|_| FfiPairingError::InvalidInput)?),
                None,
            )
        }
        Some(proto::pairing_offer::Purpose::ReconnectDeviceId(device_id)) => {
            (None, Some(device_id))
        }
        // Not offered to the apps yet: it must never end among trusted devices.
        Some(proto::pairing_offer::Purpose::BrowserInvite(mut wire)) => {
            wire.single_use_token.zeroize();
            return Err(FfiPairingError::InvalidInput);
        }
        None => return Err(FfiPairingError::InvalidInput),
    };
    let lan: Vec<FfiLanEndpoint> = offer
        .lan
        .iter()
        .filter_map(|endpoint| {
            Some(FfiLanEndpoint {
                address: endpoint.address.clone(),
                port: u16::try_from(endpoint.port).ok()?,
            })
        })
        .collect();
    tracing::info!(
        reconnect = reconnect_device_id.is_some(),
        lan_endpoints = lan.len(),
        internet = !offer.relay_origin.is_empty(),
        "Pairing offer decoded"
    );
    Ok(FfiPairingOffer {
        session_id: offer.session_id,
        invitation,
        reconnect_device_id,
        lan,
        relay_origin: (!offer.relay_origin.is_empty()).then_some(offer.relay_origin),
        room: (!offer.room.is_empty()).then_some(offer.room),
    })
}

/// Validate and encode an offer this device shows as its QR code.
#[uniffi::export]
pub fn encode_pairing_offer(offer: FfiPairingOffer) -> Result<String, FfiPairingError> {
    let purpose = match (offer.invitation, offer.reconnect_device_id) {
        (Some(mut bytes), None) => {
            let wire = protocol::decode_pairing_invite(&bytes);
            bytes.zeroize();
            proto::pairing_offer::Purpose::Invite(wire.map_err(|_| FfiPairingError::InvalidInput)?)
        }
        (None, Some(device_id)) => proto::pairing_offer::Purpose::ReconnectDeviceId(device_id),
        _ => return Err(FfiPairingError::InvalidInput),
    };
    let lan = offer
        .lan
        .into_iter()
        .map(|endpoint| {
            let valid = match endpoint.address.len() {
                4 => <[u8; 4]>::try_from(endpoint.address.as_slice())
                    .is_ok_and(|bytes| kryptopass_net::is_supported_address(IpAddr::from(bytes))),
                16 => <[u8; 16]>::try_from(endpoint.address.as_slice())
                    .is_ok_and(|bytes| kryptopass_net::is_supported_address(IpAddr::from(bytes))),
                _ => false,
            };
            valid
                .then(|| proto::LanEndpoint {
                    address: endpoint.address,
                    port: u32::from(endpoint.port),
                })
                .ok_or(FfiPairingError::InvalidInput)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut wire = proto::PairingOffer {
        version: protocol::OFFER_VERSION,
        session_id: offer.session_id,
        purpose: Some(purpose),
        lan,
        relay_origin: offer.relay_origin.unwrap_or_default(),
        room: offer.room.unwrap_or_default(),
    };
    let code = protocol::encode_pairing_offer(&wire);
    if let Some(proto::pairing_offer::Purpose::Invite(invite)) = wire.purpose.as_mut() {
        invite.single_use_token.zeroize();
    }
    code.map_err(|error| {
        tracing::warn!(%error, "Pairing offer could not be encoded");
        FfiPairingError::InvalidInput
    })
}
