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
        if has_icon {
            self.config.icon
        } else {
            self.config.no_icon
        }
    }

    pub(crate) fn has_expired(&self, icon: &SiteIcon, now: Timestamp) -> bool {
        // Another device may have sent a longer one.
        let ttl = icon.ttl.min(self.ttl(icon.has_image()));
        now >= icon.fetched_at.after(ttl)
    }

    /// When to ask again a site that failed `failures` times in a row.
    pub(crate) fn retry_at(&self, failures: u32, now: Timestamp) -> Timestamp {
        let factor = 2_u32.saturating_pow(failures.saturating_sub(1));
        let wait = self.config.first_retry.saturating_mul(factor);
        now.after(wait.min(self.config.longest_retry))
    }

    /// When to ask again a site that was not allowed. What does not let it seldom
    /// changes in the same day.
    pub(crate) fn retry_refused_at(&self, now: Timestamp) -> Timestamp {
        now.after(self.config.longest_retry)
    }

    /// Whether an icon that no item uses may go.
    pub(crate) fn may_go(&self, icon: &Icon, now: Timestamp) -> bool {
        match icon {
            Icon::Site(icon) => self.has_expired(icon, now),
            Icon::Custom(icon) => icon
                .unused_since
                .is_some_and(|since| now >= since.after(self.config.unused_custom)),
        }
    }
}
