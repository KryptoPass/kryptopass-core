//! The icon of a site as the site gives it. Knows nothing of items, caches or disks.
//!
//! Shared between tasks: nothing in it changes.

mod address;
mod choose;
mod client;
mod page;

use std::time::Instant;

use thiserror::Error;
use url::Url;

use crate::config::FetchConfig;
use crate::icon::Host;

/// Clones share their connections.
#[derive(Clone)]
pub(crate) struct Fetcher {
    client: client::Client,
}

/// The icons a site offers, the best first. Empty: it answered and has none.
#[derive(Debug, Default)]
pub(crate) struct Offer {
    pub(crate) normal: Vec<Candidate>,
    pub(crate) touch: Vec<Candidate>,
}

#[derive(Debug)]
pub(crate) struct Candidate {
    url: Url,
    /// The time of the whole site, not of each download.
    deadline: Instant,
}

#[derive(Debug, Error)]
pub(crate) enum FetchError {
    /// Worth another try later.
    #[error("the site does not answer")]
    Unreachable,
    #[error("the address is not allowed")]
    Refused,
}

impl Fetcher {
    pub(crate) fn new(config: FetchConfig) -> Self {
        unimplemented!()
    }

    pub(crate) async fn find(&self, host: &Host) -> Result<Offer, FetchError> {
        unimplemented!()
    }

    /// The file as it came, or `None` if it is not there. If it turns out to be of no
    /// use, the next one is tried.
    pub(crate) async fn download(
        &self,
        candidate: &Candidate,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        unimplemented!()
    }
}
