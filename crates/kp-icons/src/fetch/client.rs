//! HTTP with a limit on everything, and nothing that tells who asks.

use std::time::Instant;

use url::Url;

use super::FetchError;
use crate::config::FetchConfig;

#[derive(Clone)]
pub(super) struct Client {
    config: FetchConfig,
}

pub(super) struct Body {
    pub(super) bytes: Vec<u8>,
    /// Where it was in the end, after the redirects.
    pub(super) url: Url,
}

/// When to stop reading.
pub(super) enum Until {
    /// The end of `<head>`, or the limit for a page.
    HeadEnds,
    /// The end. Longer than the limit for an icon is as good as nothing.
    End,
}

impl Client {
    pub(super) fn new(config: FetchConfig) -> Self {
        Self { config }
    }

    /// `None` if the site answered that it is not there.
    pub(super) async fn get(
        &self,
        url: Url,
        until: Until,
        deadline: Instant,
    ) -> Result<Option<Body>, FetchError> {
        unimplemented!()
    }
}
