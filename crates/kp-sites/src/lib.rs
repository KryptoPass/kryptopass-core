//! Which saved addresses belong to the page that asks for a login.
//!
//! A mistake here hands a password to someone else, so the rule is small and
//! has no options:
//!
//! - [`Closeness::Exact`]: same scheme, host and port. It may be remembered.
//!   An address saved with plain HTTP counts for the same host over HTTPS,
//!   which only protects it better; one saved without a scheme is HTTPS, or
//!   either of them on this machine.
//! - [`Closeness::Related`]: another host of the same registrable domain, or
//!   another port, or another domain of the few owners in [`OWNERS`] that sign
//!   in through several. The user must see the saved address and choose, every
//!   time.
//! - Anything else does not match, and neither does plain HTTP outside this
//!   machine.
//!
//! The registrable domain comes from the Public Suffix List with its private
//! part, so two users of `github.io` are different sites.

#![forbid(unsafe_code)]

use url::{Host, Url};

/// How close a saved address is to a page. `Exact` is the greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Closeness {
    Related,
    Exact,
}

/// The origin of a page that may receive a login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    origin: String,
    place: Place,
}

impl Page {
    /// Reads an origin as browsers write it (`https://example.org`). `None`
    /// if it is anything more than an origin, or is not safe to fill:
    /// HTTPS is required except on this machine.
    pub fn parse(origin: &str) -> Option<Self> {
        let url = Url::parse(origin).ok()?;
        if url.origin().ascii_serialization() != origin {
            return None;
        }
        let place = Place::of(&url)?;
        (place.secure || is_this_machine(&place.host)).then(|| Self {
            origin: origin.to_owned(),
            place,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Host to show to the user, with the port when it is not the usual one.
    pub fn address(&self) -> String {
        self.place.address()
    }

    /// Whether a saved address with this host could belong here. For lists
    /// that know hosts and not whole addresses; [`Page::compare`] decides.
    pub fn may_match(&self, saved_host: &str) -> bool {
        Host::parse(saved_host)
            .is_ok_and(|host| host == self.place.host || same_owner(&host, &self.place.host))
    }

    /// How close an address saved by the user is, or `None` if it is another
    /// site.
    pub fn compare(&self, saved: &str) -> Option<Closeness> {
        let page = &self.place;
        let (saved, has_scheme) = read_saved(saved)?;
        let local = is_this_machine(&page.host);
        if saved.secure && !page.secure && (has_scheme || !local) {
            return None;
        }
        if saved.host != page.host {
            return same_owner(&saved.host, &page.host).then_some(Closeness::Related);
        }
        let exact = if has_scheme {
            saved == *page || upgraded(&saved, page)
        } else {
            // Written without a scheme: only the port tells, if there is one.
            saved.port == page.port || (local && saved.usual_port() && page.usual_port())
        };
        Some(if exact {
            Closeness::Exact
        } else {
            Closeness::Related
        })
    }
}

/// The host of a saved address, without its port.
pub fn saved_host(saved: &str) -> Option<String> {
    read_saved(saved).map(|(place, _)| place.host.to_string())
}

/// The host of a saved address to show to the user, with its port when it is
/// not the usual one.
pub fn saved_address(saved: &str) -> Option<String> {
    read_saved(saved).map(|(place, _)| place.address())
}

/// Scheme, host and port of a saved address, always written the same way, to
/// tell later whether it is still the one the user approved.
pub fn saved_origin(saved: &str) -> Option<String> {
    read_saved(saved).map(|(place, _)| {
        let scheme = if place.secure { "https" } else { "http" };
        format!("{scheme}://{}:{}", place.host, place.port)
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    secure: bool,
    host: Host<String>,
    port: u16,
}

impl Place {
    fn of(url: &Url) -> Option<Self> {
        let secure = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        Some(Self {
            secure,
            host: url.host()?.to_owned(),
            port: url.port_or_known_default()?,
        })
    }

    fn usual_port(&self) -> bool {
        self.port == if self.secure { 443 } else { 80 }
    }

    fn address(&self) -> String {
        if self.usual_port() {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// People save addresses with a scheme or without; without one it is HTTPS.
/// `example.org:8443` parses as a URL whose scheme is `example.org`, so the
/// text decides, not the parser. The flag says whether it had a scheme.
fn read_saved(saved: &str) -> Option<(Place, bool)> {
    let saved = saved.trim();
    let has_scheme = saved.contains("://");
    let url = if has_scheme {
        Url::parse(saved)
    } else {
        Url::parse(&format!("https://{saved}"))
    };
    Place::of(&url.ok()?).map(|place| (place, has_scheme))
}

/// Saved as `http://example.org` and now served over HTTPS: the same site,
/// better protected. Never the other way around.
fn upgraded(saved: &Place, page: &Place) -> bool {
    !saved.secure && page.secure && saved.usual_port() && page.usual_port()
}

/// Domains of one owner that share its accounts and send the user from one to
/// another to sign in. Every domain here can ask for the passwords of the rest,
/// so it holds only sign-in domains that the owner documents as its own.
const OWNERS: &[&[&str]] = &[&[
    "microsoftonline.com",
    "live.com",
    "microsoft.com",
    "office.com",
]];

fn same_owner(one: &Host<String>, other: &Host<String>) -> bool {
    let (Host::Domain(one), Host::Domain(other)) = (one, other) else {
        return false;
    };
    let (Some(one), Some(other)) = (registrable(one), registrable(other)) else {
        return false;
    };
    one == other
        || OWNERS
            .iter()
            .any(|domains| domains.contains(&one) && domains.contains(&other))
}

/// `None` for a public suffix itself and for names outside the list, such as
/// those of a private network.
fn registrable(host: &str) -> Option<&str> {
    let domain = psl::domain(host.as_bytes())?;
    if !domain.suffix().is_known() {
        return None;
    }
    std::str::from_utf8(domain.as_bytes()).ok()
}

/// Loopback, where plain HTTP never leaves the machine. Browsers resolve
/// `*.localhost` here too.
fn is_this_machine(host: &Host<String>) -> bool {
    match host {
        Host::Domain(name) => name == "localhost" || name.ends_with(".localhost"),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
#[allow(clippy::panic)]
mod tests;
