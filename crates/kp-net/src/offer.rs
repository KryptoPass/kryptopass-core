//! The local addresses a device offers in its QR code and listens on.
//!
//! Every usable interface is offered at once, VPN tunnels included: an
//! address on a mesh VPN (WireGuard or Tailscale back home) reaches this
//! device from outside, and one that does not simply fails while the peer
//! tries the others. Identity never depends on the address: Noise rejects any
//! device other than the paired one.

use std::net::IpAddr;

use crate::NetError;
use crate::address::is_supported_address;
use crate::policy::is_tunnel_interface;

/// Most addresses offered at once; the QR format accepts up to 16.
pub const MAX_OFFER_ADDRESSES: usize = 8;

/// What the kernel says an interface is. Names are never trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OfferInterfaceKind {
    /// Backed by a hardware device: Wi‑Fi or Ethernet.
    Hardware,
    /// A layer-3 tunnel: a VPN.
    Tunnel,
    /// Anything else (bridge, veth, dummy). Offered only when chosen.
    Virtual,
}

/// One interface with the addresses it could offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferInterface {
    pub name: String,
    pub kind: OfferInterfaceKind,
    pub addresses: Vec<IpAddr>,
}

/// Interfaces that are up and hold at least one offerable address, hardware
/// first, then tunnels, then the rest. Loopback and IPv6 link-local are never
/// listed: the second needs a zone index a QR code cannot carry.
pub fn offer_interfaces() -> Result<Vec<OfferInterface>, NetError> {
    let mut interfaces: Vec<OfferInterface> = Vec::new();
    for interface in if_addrs::get_if_addrs().map_err(|_| NetError::AddressDiscovery)? {
        let address = interface.ip();
        if address.is_loopback() || !is_supported_address(address) || !is_up(&interface.name) {
            continue;
        }
        match interfaces
            .iter_mut()
            .find(|known| known.name == interface.name)
        {
            Some(known) => {
                if !known.addresses.contains(&address) {
                    known.addresses.push(address);
                }
            }
            None => interfaces.push(OfferInterface {
                kind: interface_kind(&interface.name),
                name: interface.name,
                addresses: vec![address],
            }),
        }
    }
    for interface in &mut interfaces {
        interface
            .addresses
            .sort_by_key(|address| (address.is_ipv6(), *address));
    }
    interfaces.sort_by(|left, right| (left.kind, &left.name).cmp(&(right.kind, &right.name)));
    Ok(interfaces)
}

/// The addresses to put in the QR code and listen on, in the order a peer
/// should try them: every hardware and tunnel interface, or only `chosen`
/// when the user picked one (any kind, a bridge included). Empty when no
/// interface qualifies; the offer then relies on the signaling server.
pub fn offer_addresses(chosen: Option<&str>) -> Result<Vec<IpAddr>, NetError> {
    let interfaces = offer_interfaces()?;
    let mut addresses = Vec::new();
    for interface in &interfaces {
        let included = match chosen {
            Some(name) => interface.name == name,
            None => interface.kind != OfferInterfaceKind::Virtual,
        };
        tracing::debug!(
            interface = %interface.name,
            kind = ?interface.kind,
            addresses = interface.addresses.len(),
            included,
            "LAN offer interface"
        );
        if included {
            addresses.extend(interface.addresses.iter().copied());
        }
    }
    addresses.dedup();
    addresses.truncate(MAX_OFFER_ADDRESSES);
    if chosen.is_some() && addresses.is_empty() {
        tracing::warn!("The chosen LAN interface has no usable address");
    }
    // Polled every few seconds by the resume listener: callers log decisions.
    tracing::debug!(
        addresses = addresses.len(),
        ipv4 = addresses.iter().filter(|address| address.is_ipv4()).count(),
        chosen = chosen.is_some(),
        "LAN offer addresses selected"
    );
    Ok(addresses)
}

#[cfg(target_os = "linux")]
fn interface_kind(name: &str) -> OfferInterfaceKind {
    if !valid_sysfs_name(name) {
        return OfferInterfaceKind::Virtual;
    }
    let base = std::path::Path::new("/sys/class/net").join(name);
    if matches!(is_tunnel_interface(name), Ok(true)) {
        OfferInterfaceKind::Tunnel
    } else if base.join("device").exists()
        && !base.join("bridge").exists()
        && !base.join("brport").exists()
    {
        OfferInterfaceKind::Hardware
    } else {
        OfferInterfaceKind::Virtual
    }
}

/// Without a kernel classifier every interface counts as hardware, so none is
/// hidden; the user can still pick one.
#[cfg(not(target_os = "linux"))]
fn interface_kind(name: &str) -> OfferInterfaceKind {
    if matches!(is_tunnel_interface(name), Ok(true)) {
        OfferInterfaceKind::Tunnel
    } else {
        OfferInterfaceKind::Hardware
    }
}

#[cfg(target_os = "linux")]
fn is_up(name: &str) -> bool {
    if !valid_sysfs_name(name) {
        return false;
    }
    // Tunnels report "unknown"; only an explicit "down" or "dormant" excludes.
    std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
        .map(|state| !matches!(state.trim(), "down" | "dormant" | "lowerlayerdown"))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn is_up(_name: &str) -> bool {
    true
}

#[cfg(target_os = "linux")]
fn valid_sysfs_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\0']) && name != "." && name != ".."
}

/// The addresses to listen on and offer: only `configured` while it is
/// assigned to this device (an explicit choice the user saved), otherwise
/// every address [`offer_addresses`] selects.
#[must_use]
pub fn listen_addresses(configured: Option<IpAddr>) -> Vec<IpAddr> {
    if let Some(address) = configured {
        let assigned = offer_interfaces()
            .unwrap_or_default()
            .iter()
            .any(|interface| interface.addresses.contains(&address));
        if assigned {
            tracing::debug!(
                family = if address.is_ipv4() { "ipv4" } else { "ipv6" },
                "LAN limited to the saved address"
            );
            return vec![address];
        }
        tracing::debug!("Saved LAN address is not assigned now; offering every interface");
    }
    offer_addresses(None).unwrap_or_else(|error| {
        tracing::warn!(%error, "LAN addresses unavailable");
        Vec::new()
    })
}
