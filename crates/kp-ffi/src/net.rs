//! The network rule and the VPN candidate check from `kp-net`. The app reads
//! its own network facts from the system and applies the decision.

use std::net::IpAddr;

use kryptopass_net as net;

/// The user's two network settings.
#[derive(Clone, Copy, Debug, uniffi::Record)]
pub struct NetworkSettings {
    /// Use the Internet only through a VPN. Off by default.
    pub vpn_only: bool,
    /// Use the local network while a VPN is on, if the VPN allows it. On by default.
    pub lan_with_vpn: bool,
}

/// Kind of network that carries the default route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RouteKind {
    Wifi,
    Cellular,
    Ethernet,
    Vpn,
    Other,
}

/// Network facts the app reads before deciding. They carry no addresses.
#[derive(Clone, Copy, Debug, uniffi::Record)]
pub struct NetworkFacts {
    pub route: Option<RouteKind>,
    pub has_internet: bool,
    pub vpn: bool,
    pub same_kind_networks: u32,
    pub unknown_network_present: bool,
    pub inventory_known: bool,
    pub addresses_known: bool,
}

/// Why a route is blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum BlockReason {
    VpnRequired,
    VpnUnverifiable,
    LanOffWithVpn,
    NoRoute,
    NoInternet,
    AmbiguousRoute,
    InventoryUnavailable,
}

/// The decision for both routes. A `None` reason means the route is allowed.
#[derive(Clone, Copy, Debug, uniffi::Record)]
pub struct RouteDecision {
    pub lan_blocked: Option<BlockReason>,
    /// The only adapter kind the Internet may use, when allowed.
    pub internet_route: Option<RouteKind>,
    pub internet_blocked: Option<BlockReason>,
}

/// What to do with one local ICE candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CandidateVerdict {
    Ok,
    Unverifiable,
    OffVpnInterface,
}

/// The default settings: Internet by any route, LAN also with a VPN.
#[uniffi::export]
#[must_use]
pub fn default_network_settings() -> NetworkSettings {
    let defaults = net::NetworkSettings::default();
    NetworkSettings {
        vpn_only: defaults.vpn_only,
        lan_with_vpn: defaults.lan_with_vpn,
    }
}

/// Decide whether LAN and the Internet may be used, and through what.
#[uniffi::export]
#[must_use]
pub fn decide_routes(settings: NetworkSettings, facts: NetworkFacts) -> RouteDecision {
    let decision = net::decide(
        net::NetworkSettings {
            vpn_only: settings.vpn_only,
            lan_with_vpn: settings.lan_with_vpn,
        },
        net::NetworkFacts {
            route: facts.route.map(Into::into),
            has_internet: facts.has_internet,
            vpn: facts.vpn,
            same_kind_networks: facts.same_kind_networks,
            unknown_network_present: facts.unknown_network_present,
            inventory_known: facts.inventory_known,
            addresses_known: facts.addresses_known,
        },
    );
    let (internet_route, internet_blocked) = match decision.internet {
        net::InternetDecision::Allowed(route) => (Some(route.into()), None),
        net::InternetDecision::Blocked(reason) => (None, Some(reason.into())),
    };
    RouteDecision {
        lan_blocked: match decision.lan {
            net::LanDecision::Allowed => None,
            net::LanDecision::Blocked(reason) => Some(reason.into()),
        },
        internet_route,
        internet_blocked,
    }
}

/// Classify an SDP candidate line against the VPN interface addresses, given
/// as raw 4- or 16-byte addresses. `None` means no VPN is in force.
#[uniffi::export]
#[must_use]
pub fn classify_candidate(line: String, vpn_addresses: Option<Vec<Vec<u8>>>) -> CandidateVerdict {
    let addresses: Option<Vec<IpAddr>> = vpn_addresses.map(|addresses| {
        addresses
            .into_iter()
            .filter_map(|bytes| match bytes.len() {
                4 => <[u8; 4]>::try_from(bytes.as_slice()).ok().map(IpAddr::from),
                16 => <[u8; 16]>::try_from(bytes.as_slice())
                    .ok()
                    .map(IpAddr::from),
                _ => None,
            })
            .collect()
    });
    match net::classify_candidate(&line, addresses.as_deref()) {
        net::CandidateVerdict::Ok => CandidateVerdict::Ok,
        net::CandidateVerdict::Unverifiable => CandidateVerdict::Unverifiable,
        net::CandidateVerdict::OffVpnInterface => CandidateVerdict::OffVpnInterface,
    }
}

impl From<RouteKind> for net::RouteKind {
    fn from(kind: RouteKind) -> Self {
        match kind {
            RouteKind::Wifi => Self::Wifi,
            RouteKind::Cellular => Self::Cellular,
            RouteKind::Ethernet => Self::Ethernet,
            RouteKind::Vpn => Self::Vpn,
            RouteKind::Other => Self::Other,
        }
    }
}

impl From<net::RouteKind> for RouteKind {
    fn from(kind: net::RouteKind) -> Self {
        match kind {
            net::RouteKind::Wifi => Self::Wifi,
            net::RouteKind::Cellular => Self::Cellular,
            net::RouteKind::Ethernet => Self::Ethernet,
            net::RouteKind::Vpn => Self::Vpn,
            net::RouteKind::Other => Self::Other,
        }
    }
}

impl From<net::BlockReason> for BlockReason {
    fn from(reason: net::BlockReason) -> Self {
        match reason {
            net::BlockReason::VpnRequired => Self::VpnRequired,
            net::BlockReason::VpnUnverifiable => Self::VpnUnverifiable,
            net::BlockReason::LanOffWithVpn => Self::LanOffWithVpn,
            net::BlockReason::NoRoute => Self::NoRoute,
            net::BlockReason::NoInternet => Self::NoInternet,
            net::BlockReason::AmbiguousRoute => Self::AmbiguousRoute,
            net::BlockReason::InventoryUnavailable => Self::InventoryUnavailable,
        }
    }
}
