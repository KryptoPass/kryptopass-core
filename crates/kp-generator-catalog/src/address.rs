//! Looking a site up by an address instead of a host.

use crate::sites::{Site, Sites};

impl Sites {
    /// Like [`Sites::find`], for an address as people save it, with or
    /// without a scheme.
    #[must_use]
    pub fn find_address(&self, address: &str) -> Option<Site<'_>> {
        self.find(&kryptopass_sites::saved_host(address)?)
    }
}
