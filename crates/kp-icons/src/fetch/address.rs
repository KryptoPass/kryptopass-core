//! Which addresses a download may reach: public ones, checked by name and by IP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use super::FetchError;
use crate::config::FetchConfig;
use crate::icon::Host;

/// Checked for the first address and for each redirect.
pub(super) fn check(url: &Url, config: &FetchConfig) -> Result<(), FetchError> {
    let allowed = match url.scheme() {
        "https" => true,
        "http" => config.allow_http,
        _ => false,
    };
    let plain = url.port().is_none() && url.username().is_empty() && url.password().is_none();
    let public = url.host_str().is_some_and(|host| Host::parse(host).is_ok());
    if allowed && plain && public {
        Ok(())
    } else {
        Err(FetchError::Refused)
    }
}

/// Checked on the IP the connection will use, not on another lookup of the name.
pub(super) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        // Shared by the customers of an operator.
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        // For measuring networks.
        || (a == 198 && (18..20).contains(&b)))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let parts = ip.segments();
    // The ones that carry an IPv4 inside are as public as it is.
    let inside = ip.to_ipv4_mapped().or_else(|| {
        let v4 = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
        match parts {
            [0x64, 0xff9b, 0, 0, 0, 0, high, low] => Some(v4(high, low)),
            [0x2002, high, low, ..] => Some(v4(high, low)),
            _ => None,
        }
    });
    if let Some(ip) = inside {
        return is_public_v4(ip);
    }
    // What is given out for the Internet, without documentation nor Teredo.
    (0x2000..0x4000).contains(&parts[0])
        && !(parts[0] == 0x2001 && (parts[1] == 0xdb8 || parts[1] < 0x200))
        && !(parts[0] == 0x3fff && parts[1] < 0x1000)
}
