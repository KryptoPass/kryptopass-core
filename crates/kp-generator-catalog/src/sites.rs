//! The password rules of the sites that are known to be picky.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use kryptopass_generator::SitePolicy;
use kryptopass_generator::apple::{RulesError, parse_rules};
use serde::Deserialize;
use thiserror::Error;

/// `quirks/password-rules.json` of Apple's Password Manager Resources.
pub(crate) const APPLE: &str = include_str!("../data/apple/password-rules.json");

/// Password rules by domain.
#[derive(Clone, Debug)]
pub struct Sites(BTreeMap<String, Entry>);

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Entry {
    password_rules: String,
    #[serde(default)]
    exact_domain_match_only: bool,
}

/// The rules that apply to a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site<'a> {
    /// The domain in the catalog, which can be a parent of the host.
    pub domain: &'a str,
    /// As they are written in the catalog. An exception made by a person is
    /// for these rules, and has to be reviewed if they change.
    pub rules: &'a str,
    pub policy: SitePolicy,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SitesError {
    #[error("not a list of sites: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{domain}: {error}")]
    Rules { domain: String, error: RulesError },
}

impl Sites {
    /// The catalog this version was compiled with.
    pub fn built_in() -> &'static Self {
        static BUILT_IN: LazyLock<Sites> = LazyLock::new(|| {
            #[allow(clippy::expect_used, reason = "build.rs has read the same text")]
            Sites::parse(APPLE).expect("a catalog checked while compiling")
        });
        &BUILT_IN
    }

    /// Reads a catalog in the format of Apple's file, such as a newer copy of
    /// it. One rule that is not understood refuses the whole catalog.
    pub fn parse(json: &str) -> Result<Self, SitesError> {
        let entries: BTreeMap<String, Entry> = serde_json::from_str(json)?;
        for (domain, entry) in &entries {
            parse_rules(&entry.password_rules).map_err(|error| SitesError::Rules {
                domain: domain.clone(),
                error,
            })?;
        }
        Ok(Self(entries))
    }

    /// The rules for a host such as `www.example.com`, without scheme or port
    /// and with international names in Punycode. They come from the closest
    /// domain, because a site's rules are also for its subdomains unless the
    /// catalog says otherwise.
    #[must_use]
    pub fn find(&self, host: &str) -> Option<Site<'_>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let parents = std::iter::successors(Some(host.as_str()), |domain| {
            domain.split_once('.').map(|(_, parent)| parent)
        });
        parents
            .filter_map(|domain| self.0.get_key_value(domain))
            .find(|(domain, entry)| !entry.exact_domain_match_only || **domain == host)
            .and_then(|(domain, entry)| {
                Some(Site {
                    domain,
                    rules: &entry.password_rules,
                    policy: parse_rules(&entry.password_rules).ok()?,
                })
            })
    }

    /// Every domain with rules, sorted.
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}
