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
use crate::icon::{Host, Kind};
use client::{Body, Client, Until};

/// Clones share their connections.
#[derive(Clone)]
pub(crate) struct Fetcher {
    client: Client,
    config: FetchConfig,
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
        Self {
            client: Client::new(config.clone()),
            config,
        }
    }

    pub(crate) async fn find(&self, host: &Host) -> Result<Offer, FetchError> {
        let deadline = Instant::now() + self.config.site_timeout;
        let (home, page) = self.home(host, deadline).await?;
        let mut offer = Offer::default();
        if let Some(page) = page {
            let declared = page::declared(&page.bytes, &page.url);
            let candidates = |kind| {
                choose::order(&declared, kind, &self.config)
                    .into_iter()
                    .filter(|icon| address::check(&icon.url, &self.config).is_ok())
                    .map(|icon| Candidate {
                        url: icon.url.clone(),
                        deadline,
                    })
                    .take(self.config.tries)
                    .collect::<Vec<_>>()
            };
            offer.normal = candidates(Kind::Normal);
            offer.touch = candidates(Kind::Touch);
        }
        if offer.normal.is_empty() {
            // Where a site leaves it without saying so.
            if let Ok(url) = home.join("/favicon.ico") {
                offer.normal.push(Candidate { url, deadline });
            }
        }
        Ok(offer)
    }

    /// The file as it came, or `None` if it is not there. If it turns out to be of no
    /// use, the next one is tried.
    pub(crate) async fn download(
        &self,
        candidate: &Candidate,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        let body = self
            .client
            .get(candidate.url.clone(), Until::End, candidate.deadline)
            .await?;
        Ok(body.map(|body| body.bytes))
    }

    /// The address that answered and its page, if there is one.
    async fn home(
        &self,
        host: &Host,
        deadline: Instant,
    ) -> Result<(Url, Option<Body>), FetchError> {
        let address = |scheme: &str| {
            Url::parse(&format!("{scheme}://{}/", host.as_str())).map_err(|_| FetchError::Refused)
        };
        // Half of the time, or a site without `https` would leave none for `http`.
        let first = if self.config.allow_http {
            Instant::now() + self.config.site_timeout / 2
        } else {
            deadline
        };
        let https = address("https")?;
        match self.client.get(https.clone(), Until::HeadEnds, first).await {
            Err(FetchError::Unreachable) if self.config.allow_http => {}
            answer => return answer.map(|page| (https, page)),
        }
        let http = address("http")?;
        let page = self
            .client
            .get(http.clone(), Until::HeadEnds, deadline)
            .await?;
        Ok((http, page))
    }
}
