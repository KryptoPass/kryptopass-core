//! Network facts and rules shared by every KryptoPass device.
//!
//! - [`address`]: local interfaces and the address ranges used for LAN and
//!   Internet paths.
//! - [`policy`]: the route guard that pins a session to the route it started on
//!   and the VPN check by kernel link type, never by interface name.
//! - [`rule`]: the pure decision from the two user settings and the current
//!   network facts. It reads no system state and is shared through `kp-ffi`.
//! - [`candidate`]: the check that a WebRTC candidate was gathered on the VPN.

mod address;
mod candidate;
mod offer;
mod policy;
mod rule;

use thiserror::Error;

pub use address::{
    InterfaceKind, LanInterface, internet_udp_bind_addresses, is_supported_address,
    is_supported_internet_address, local_addresses, local_interfaces, os_selected_local_address,
    select_local_bind_address,
};
pub use candidate::{CandidateVerdict, classify_candidate};
pub use offer::{
    MAX_OFFER_ADDRESSES, OfferInterface, OfferInterfaceKind, listen_addresses, offer_addresses,
    offer_interfaces,
};
pub use policy::{
    NetworkPolicyError, NetworkPolicyGuard, NetworkPrivacyPolicy, NetworkRouteSnapshot, NetworkUse,
    RouteSnapshotSource, RouteStatus, VpnMode, VpnStatus, is_tunnel_interface,
    route_source_address,
};
pub use rule::{
    BlockReason, InternetDecision, LanDecision, NetworkFacts, NetworkSettings, RouteDecision,
    RouteKind, decide,
};

/// Failures reading local interfaces. Messages carry no addresses.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum NetError {
    /// The address is outside the ranges accepted for this use.
    #[error("address is outside the supported ranges")]
    InvalidAddress,
    /// No supported local address was found.
    #[error("no supported LAN address is available")]
    NoLanAddress,
    /// Interface enumeration failed.
    #[error("local interface enumeration failed")]
    AddressDiscovery,
}
