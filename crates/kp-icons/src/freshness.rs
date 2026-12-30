//! When an icon expires and when to try again. Only decides: it asks nobody.

use std::time::Duration;

use crate::config::FreshnessConfig;
use crate::icon::{Icon, SiteIcon, Timestamp};

pub(crate) struct Freshness {
    config: FreshnessConfig,
}

impl Freshness {
    pub(crate) fn new(config: FreshnessConfig) -> Self {
        Self { config }
    }

    /// How long to keep what a site just answered.
    pub(crate) fn ttl(&self, has_icon: bool) -> Duration {
        unimplemented!()
    }

    pub(crate) fn has_expired(&self, icon: &SiteIcon, now: Timestamp) -> bool {
        unimplemented!()
    }

    /// When to ask again a site that failed `failures` times in a row.
    pub(crate) fn retry_at(&self, failures: u32, now: Timestamp) -> Timestamp {
        unimplemented!()
    }

    /// Whether an icon that no item uses may go.
    pub(crate) fn may_go(&self, icon: &Icon, now: Timestamp) -> bool {
        unimplemented!()
    }
}
