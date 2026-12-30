//! The one QR format: `kp1:` followed by a [`proto::PairingOffer`] in
//! unpadded base64url.
//!
//! An offer only says where the offering device listens and, for a first
//! pairing, carries its bearer invitation. It never grants trust: the peer
//! that answers is still authenticated by Noise and the confirmation code.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use prost::Message;
use zeroize::Zeroizing;

use crate::{ProtocolError, proto, require_id, validate_pairing_invite, validate_relay_origin};

/// Text in front of every offer.
pub const OFFER_PREFIX: &str = "kp1:";
/// Version carried inside the offer.
pub const OFFER_VERSION: u32 = 1;
/// Longest accepted offer, prefix included. A full offer is about 700.
pub const MAX_OFFER_CHARS: usize = 2048;
/// Most LAN endpoints in one offer.
pub const MAX_OFFER_ENDPOINTS: usize = 16;

/// Validates `offer` and returns its QR text.
///
/// The text carries the invitation's bearer token when there is one; show it
/// only as the QR code and never log it.
pub fn encode_pairing_offer(offer: &proto::PairingOffer) -> Result<String, ProtocolError> {
    validate_pairing_offer(offer)?;
    let bytes = Zeroizing::new(offer.encode_to_vec());
    let code = format!("{OFFER_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes.as_slice()));
    if code.len() > MAX_OFFER_CHARS {
        return Err(ProtocolError::PayloadTooLarge);
    }
    Ok(code)
}

/// Decodes and validates QR text. Any other format, padding, or a
/// non-canonical encoding is rejected.
pub fn decode_pairing_offer(code: &str) -> Result<proto::PairingOffer, ProtocolError> {
    if code.len() > MAX_OFFER_CHARS {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let encoded = code
        .strip_prefix(OFFER_PREFIX)
        .ok_or(ProtocolError::InvalidField { field: "prefix" })?;
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| ProtocolError::InvalidField { field: "encoding" })?,
    );
    let offer =
        proto::PairingOffer::decode(bytes.as_slice()).map_err(|_| ProtocolError::InvalidField {
            field: "pairing_offer",
        })?;
    validate_pairing_offer(&offer)?;
    Ok(offer)
}

fn validate_pairing_offer(offer: &proto::PairingOffer) -> Result<(), ProtocolError> {
    if offer.version != OFFER_VERSION {
        return Err(ProtocolError::UnsupportedVersion {
            actual: offer.version,
        });
    }
    require_id(&offer.session_id, 16, "session_id")?;
    match &offer.purpose {
        Some(
            proto::pairing_offer::Purpose::Invite(invite)
            | proto::pairing_offer::Purpose::BrowserInvite(invite),
        ) => validate_pairing_invite(invite)?,
        Some(proto::pairing_offer::Purpose::ReconnectDeviceId(device_id)) => {
            require_id(device_id, 32, "reconnect_device_id")?;
        }
        None => return Err(ProtocolError::InvalidField { field: "purpose" }),
    }
    if offer.lan.len() > MAX_OFFER_ENDPOINTS {
        return Err(ProtocolError::InvalidField { field: "lan" });
    }
    for endpoint in &offer.lan {
        if !matches!(endpoint.address.len(), 4 | 16)
            || !(1..=u32::from(u16::MAX)).contains(&endpoint.port)
        {
            return Err(ProtocolError::InvalidField { field: "lan" });
        }
    }
    match (offer.relay_origin.is_empty(), offer.room.is_empty()) {
        (true, true) if offer.lan.is_empty() => {
            return Err(ProtocolError::InvalidField { field: "route" });
        }
        (true, true) => {}
        (false, false) => {
            validate_relay_origin(&offer.relay_origin)?;
            require_id(&offer.room, 32, "room")?;
        }
        _ => return Err(ProtocolError::InvalidField { field: "room" }),
    }
    Ok(())
}
