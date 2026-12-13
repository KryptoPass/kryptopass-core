//! Proof that WebRTC gathered a candidate on the VPN interface.
//!
//! With a VPN in force WebRTC is told to ignore every other adapter. Each local
//! candidate is still checked: a host candidate must carry a VPN address, and a
//! server-reflexive one must have been gathered from one.

use std::net::IpAddr;

/// What to do with one local ICE candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateVerdict {
    /// No VPN is in force, or the candidate was gathered on the VPN interface.
    Ok,
    /// The candidate cannot be tied to an interface: drop it alone.
    Unverifiable,
    /// The candidate was gathered on another interface: refuse the whole offer.
    OffVpnInterface,
}

/// Classify an SDP `a=candidate:` line (the prefix is optional) against the
/// VPN interface addresses. `None` means no VPN is in force. Only IP literals
/// are parsed; names (mDNS) are never resolved.
#[must_use]
pub fn classify_candidate(line: &str, vpn_addresses: Option<&[IpAddr]>) -> CandidateVerdict {
    let Some(vpn_addresses) = vpn_addresses else {
        return CandidateVerdict::Ok;
    };
    let line = line.strip_prefix("a=candidate:").unwrap_or(line);
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();
    if fields.len() < 8 {
        return CandidateVerdict::Unverifiable;
    }
    match fields[7].to_ascii_lowercase().as_str() {
        "host" => against(Some(fields[4]), vpn_addresses),
        "srflx" | "prflx" => against(related_address(&fields), vpn_addresses),
        // A relay candidate's socket is the TURN allocation; its base is
        // checked through the host candidates gathered on the same interfaces.
        "relay" => CandidateVerdict::Ok,
        _ => CandidateVerdict::Unverifiable,
    }
}

fn related_address<'a>(fields: &[&'a str]) -> Option<&'a str> {
    fields[8..]
        .chunks_exact(2)
        .find(|pair| pair[0].eq_ignore_ascii_case("raddr"))
        .map(|pair| pair[1])
}

fn against(address: Option<&str>, vpn_addresses: &[IpAddr]) -> CandidateVerdict {
    let Some(address) = address.and_then(|address| address.parse::<IpAddr>().ok()) else {
        return CandidateVerdict::Unverifiable;
    };
    if address.is_unspecified() {
        return CandidateVerdict::Unverifiable;
    }
    if vpn_addresses.contains(&address) {
        CandidateVerdict::Ok
    } else {
        CandidateVerdict::OffVpnInterface
    }
}
