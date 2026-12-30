//! Which addresses a download may reach: public ones, checked by name and by IP.

use std::net::IpAddr;

use url::Url;

use super::FetchError;
use crate::config::FetchConfig;

/// Checked for the first address and for each redirect.
pub(super) fn check(url: &Url, config: &FetchConfig) -> Result<(), FetchError> {
    unimplemented!()
}

/// Checked on the IP the connection will use, not on another lookup of the name.
pub(super) fn is_public(ip: IpAddr) -> bool {
    unimplemented!()
}
