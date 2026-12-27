//! What an app asks for: a profile, what the person changed and the page.

use std::num::NonZeroU32;

use kryptopass_generator::{AnalysisResult, CharacterClass, ComputeBudget, SitePolicy, analyze};
use thiserror::Error;

use crate::profiles::Profiles;
use crate::sites::Sites;

/// A profile with changes, for a page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    /// Id of the profile, such as `es/password`.
    pub profile: String,
    /// Characters, or words in a passphrase, instead of what the profile says.
    pub size: Option<NonZeroU32>,
    /// Classes of characters to leave out.
    pub without: Vec<CharacterClass>,
    /// More characters to leave out.
    pub excluded: String,
    /// Address or host of the page. Without rules for it, nothing changes.
    pub address: Option<String>,
    /// What the page itself declares. Those of the catalog win, because it is
    /// there to correct pages that declare theirs wrong.
    pub rules: Option<SitePolicy>,
    /// The letters of the profile go in even if the rules leave them out.
    pub own_letters: bool,
}

/// What can be generated for a [`Request`].
#[derive(Debug)]
pub struct Analysis<'a> {
    /// The domain in the catalog whose rules were applied.
    pub site: Option<&'a str>,
    pub result: AnalysisResult,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("there is no such profile")]
pub struct UnknownProfile;

impl Request {
    /// It may take a tenth of a second, so not in the thread of a UI.
    pub fn analyze<'a>(
        &self,
        profiles: &Profiles,
        sites: &'a Sites,
    ) -> Result<Analysis<'a>, UnknownProfile> {
        let entry = profiles.get(&self.profile).ok_or(UnknownProfile)?;
        let mut profile = entry.profile().clone();
        for class in &self.without {
            profile = profile.without(*class);
        }
        if !self.excluded.is_empty() {
            profile = profile.excluding(&self.excluded);
        }
        let site = self
            .address
            .as_deref()
            .and_then(|address| sites.find_address(address));
        let policy = site
            .as_ref()
            .map(|site| &site.policy)
            .or(self.rules.as_ref());
        let wider = policy
            .filter(|_| self.own_letters)
            .map(|policy| entry.with_letters(policy.clone()));
        let policy = wider.as_ref().or(policy);
        if let Some(policy) = policy {
            profile = profile.fitting(policy);
        }
        if let Some(size) = self.size {
            profile = profile.with_size(size);
        }
        Ok(Analysis {
            result: analyze(&profile, policy, &ComputeBudget::default()),
            site: site.map(|site| site.domain),
        })
    }
}
