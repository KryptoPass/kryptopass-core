//! What a linked browser asks a device, and what it is told.

use crate::{ProtocolError, proto, require_id, require_max};

/// Version of the Fill messages, as announced in `SessionHello`.
pub const FILL_VERSION: u32 = 1;
/// Longest a request may wait for the person.
pub const MAX_FILL_WAIT_MILLIS: u32 = 300_000;

/// Outcomes of [`proto::FillResponse`]. Only this one carries values.
pub const FILL_FILLED: u32 = 1;
pub const FILL_DENIED: u32 = 2;
pub const FILL_NO_ACCOUNTS: u32 = 3;
/// The vault cannot answer now, for example because it stays locked.
pub const FILL_UNAVAILABLE: u32 = 4;
/// Nobody answered in time, or the ticket is no longer valid.
pub const FILL_EXPIRED: u32 = 5;

const MAX_ORIGIN: usize = 512;
const MAX_USERNAME: usize = 1024;
const MAX_PASSWORD: usize = 16 * 1024;
const MAX_ONE_TIME_CODE: usize = 16;

pub(crate) fn validate_fill_request(value: &proto::FillRequest) -> Result<(), ProtocolError> {
    require_id(&value.request_id, 16, "request_id")?;
    if value.origin.is_empty() {
        return Err(ProtocolError::InvalidField { field: "origin" });
    }
    require_max(&value.origin, MAX_ORIGIN, "origin")?;
    if !(value.username || value.password || value.one_time_code) {
        return Err(ProtocolError::InvalidField { field: "fields" });
    }
    require_max(&value.shown, MAX_USERNAME, "shown")?;
    if !value.ticket.is_empty() {
        require_id(&value.ticket, 16, "ticket")?;
    }
    if !(1..=MAX_FILL_WAIT_MILLIS).contains(&value.expires_in_millis) {
        return Err(ProtocolError::InvalidField {
            field: "expires_in_millis",
        });
    }
    Ok(())
}

pub(crate) fn validate_fill_response(value: &proto::FillResponse) -> Result<(), ProtocolError> {
    require_id(&value.request_id, 16, "request_id")?;
    require_max(&value.username, MAX_USERNAME, "username")?;
    require_max(&value.password, MAX_PASSWORD, "password")?;
    require_max(&value.one_time_code, MAX_ONE_TIME_CODE, "one_time_code")?;
    let empty =
        value.username.is_empty() && value.password.is_empty() && value.one_time_code.is_empty();
    match value.outcome {
        FILL_FILLED if !empty => require_id(&value.ticket, 16, "ticket"),
        FILL_DENIED..=FILL_EXPIRED if empty && value.ticket.is_empty() => Ok(()),
        _ => Err(ProtocolError::InvalidField { field: "outcome" }),
    }
}

pub(crate) fn validate_fill_cancel(value: &proto::FillCancel) -> Result<(), ProtocolError> {
    require_id(&value.request_id, 16, "request_id")
}
