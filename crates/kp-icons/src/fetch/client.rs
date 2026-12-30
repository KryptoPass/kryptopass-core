//! HTTP with a limit on everything, and nothing that tells who asks.

use std::error::Error;
use std::sync::Arc;
use std::time::Instant;

use reqwest::StatusCode;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use url::Url;

use super::{FetchError, address};
use crate::config::FetchConfig;

#[derive(Clone)]
pub(super) struct Client {
    config: FetchConfig,
    /// `None` if there is no way to connect safely on this system.
    http: Option<reqwest::Client>,
}

pub(super) struct Body {
    pub(super) bytes: Vec<u8>,
    /// Where it was in the end, after the redirects.
    pub(super) url: Url,
}

/// When to stop reading.
#[derive(Clone, Copy)]
pub(super) enum Until {
    /// The end of `<head>`, or the limit for a page.
    HeadEnds,
    /// The end. Longer than the limit for an icon is as good as nothing.
    End,
}

impl Client {
    pub(super) fn new(config: FetchConfig) -> Self {
        let rules = config.clone();
        let redirects = Policy::custom(move |attempt| {
            if attempt.previous().len() > rules.redirects {
                attempt.stop()
            } else if address::check(attempt.url(), &rules).is_err() {
                attempt.error(FetchError::Refused)
            } else {
                attempt.follow()
            }
        });
        let http = reqwest::Client::builder()
            .user_agent(&config.user_agent)
            .referer(false)
            .redirect(redirects)
            .dns_resolver(Arc::new(PublicOnly))
            .build()
            .inspect_err(|_| tracing::error!("no HTTP client: site icons are not downloaded"))
            .ok();
        Self { config, http }
    }

    /// `None` if the site answered that it is not there.
    pub(super) async fn get(
        &self,
        url: Url,
        until: Until,
        deadline: Instant,
    ) -> Result<Option<Body>, FetchError> {
        address::check(&url, &self.config)?;
        let http = self.http.as_ref().ok_or(FetchError::Unreachable)?;
        tokio::time::timeout_at(deadline.into(), self.read(http, url, until))
            .await
            .unwrap_or(Err(FetchError::Unreachable))
    }

    async fn read(
        &self,
        http: &reqwest::Client,
        url: Url,
        until: Until,
    ) -> Result<Option<Body>, FetchError> {
        let mut response = http.get(url).send().await.map_err(|error| reason(&error))?;
        let status = response.status();
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            return Err(FetchError::Unreachable);
        }
        if !status.is_success() {
            return Ok(None);
        }
        let url = response.url().clone();
        let limit = match until {
            Until::HeadEnds => self.config.page_bytes,
            Until::End => self.config.icon_bytes,
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| reason(&error))? {
            let room = limit - bytes.len();
            let from = bytes.len();
            bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
            match until {
                // What was read of a long page is enough; half an icon is not.
                Until::HeadEnds if chunk.len() >= room || head_ends(&bytes, from) => break,
                Until::End if chunk.len() > room => return Ok(None),
                _ => {}
            }
        }
        Ok(Some(Body { bytes, url }))
    }
}

/// Whether `<head>` ends in what came after `from`.
fn head_ends(page: &[u8], from: usize) -> bool {
    const END: &[u8] = b"</head";
    page[from.saturating_sub(END.len())..]
        .windows(END.len())
        .any(|part| part.eq_ignore_ascii_case(END))
}

fn reason(error: &reqwest::Error) -> FetchError {
    let mut source = error.source();
    while let Some(error) = source {
        if let Some(FetchError::Refused) = error.downcast_ref() {
            return FetchError::Refused;
        }
        source = error.source();
    }
    FetchError::Unreachable
}

/// Gives the connection only the public addresses of a name.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let public: Vec<_> = found
                .iter()
                .copied()
                .filter(|address| address::is_public(address.ip()))
                .collect();
            if public.is_empty() && !found.is_empty() {
                return Err(FetchError::Refused.into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}
