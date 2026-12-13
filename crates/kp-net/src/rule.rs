//! The route rule: two user settings and the current network facts decide
//! whether the local network and the Internet may be used, and how.
//!
//! The rule is pure. Each platform reads its own facts (Linux from the kernel,
//! Android from `ConnectivityManager`) and applies the decision to its sockets.

use serde::{Deserialize, Serialize};

/// The user's two network settings. Peer invitations cannot change them.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSettings {
    /// Use the Internet only through a VPN. Off by default.
    pub vpn_only: bool,
    /// Use the local network while a VPN is on, if the VPN allows it. On by default.
    pub lan_with_vpn: bool,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            vpn_only: false,
            lan_with_vpn: true,
        }
    }
}

/// Kind of network that carries the default route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Wifi,
    Cellular,
    Ethernet,
    Vpn,
    Other,
}

/// Network facts a platform reads before deciding. They carry no addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkFacts {
    /// Kind of the default route, or `None` without one.
    pub route: Option<RouteKind>,
    /// Whether the default route reaches the Internet.
    pub has_internet: bool,
    /// Whether a VPN carries the default route.
    pub vpn: bool,
    /// Internet-capable networks of the default route's kind.
    pub same_kind_networks: u32,
    /// Whether an Internet-capable network of unknown kind is present.
    pub unknown_network_present: bool,
    /// Whether the list of networks could be read.
    pub inventory_known: bool,
    /// Whether the addresses of the default route's network could be read.
    pub addresses_known: bool,
}

/// Why a route is blocked. The UI shows one message per reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// "Internet only through a VPN" is on and no VPN is connected.
    VpnRequired,
    /// The VPN's addresses or networks cannot be read, so its use cannot be proved.
    VpnUnverifiable,
    /// The local network is off while the VPN is on.
    LanOffWithVpn,
    /// There is no default route.
    NoRoute,
    /// The default route does not reach the Internet.
    NoInternet,
    /// Several networks could carry the traffic and none is clearly chosen.
    AmbiguousRoute,
    /// The list of networks could not be read.
    InventoryUnavailable,
}

/// How the Internet may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternetDecision {
    /// Only through `RouteKind`: WebRTC ignores every other adapter, and with
    /// a VPN each local candidate must be on the VPN interface.
    Allowed(RouteKind),
    Blocked(BlockReason),
}

/// Whether the local network may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LanDecision {
    Allowed,
    Blocked(BlockReason),
}

/// The decision for both routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    pub lan: LanDecision,
    pub internet: InternetDecision,
}

/// Decide both routes from the settings and the facts. LAN is preferred by
/// callers whenever it is allowed; the Internet is the fallback.
#[must_use]
pub fn decide(settings: NetworkSettings, facts: NetworkFacts) -> RouteDecision {
    let vpn = facts.vpn || facts.route == Some(RouteKind::Vpn);
    let lan = if vpn && !settings.lan_with_vpn {
        LanDecision::Blocked(BlockReason::LanOffWithVpn)
    } else {
        LanDecision::Allowed
    };
    RouteDecision {
        lan,
        internet: internet(settings, facts, vpn),
    }
}

fn internet(settings: NetworkSettings, facts: NetworkFacts, vpn: bool) -> InternetDecision {
    use BlockReason::{
        AmbiguousRoute, InventoryUnavailable, NoInternet, NoRoute, VpnRequired, VpnUnverifiable,
    };
    if settings.vpn_only && !vpn {
        return InternetDecision::Blocked(VpnRequired);
    }
    let Some(route) = facts.route else {
        return InternetDecision::Blocked(NoRoute);
    };
    if !facts.has_internet {
        return InternetDecision::Blocked(NoInternet);
    }
    if vpn {
        // One VPN network with known addresses is needed to check candidates.
        if facts.same_kind_networks != 1 || !facts.addresses_known {
            return InternetDecision::Blocked(VpnUnverifiable);
        }
        return InternetDecision::Allowed(RouteKind::Vpn);
    }
    if !facts.inventory_known {
        return InternetDecision::Blocked(InventoryUnavailable);
    }
    let physical = matches!(
        route,
        RouteKind::Wifi | RouteKind::Cellular | RouteKind::Ethernet
    );
    if !physical
        || facts.same_kind_networks != 1
        || facts.unknown_network_present
        || !facts.addresses_known
    {
        return InternetDecision::Blocked(AmbiguousRoute);
    }
    InternetDecision::Allowed(route)
}
