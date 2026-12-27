//! What a site accepts.

use crate::charset::CharSet;
use crate::problem::{Quota, count_in, longest_run};

/// The rules of a site, apart from the person's profile. Nothing here is
/// checked until it is used: a policy that contradicts itself makes the
/// analysis blame the site.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SitePolicy {
    /// In characters (Unicode scalar values), like `max_length`.
    pub min_length: Option<u32>,
    pub max_length: Option<u32>,
    /// In UTF-8, once the text is in NFC.
    pub max_bytes: Option<u32>,
    /// Times in a row that the same character may appear.
    pub max_consecutive: Option<u32>,
    /// The only characters the site accepts, or `None` if it does not say.
    pub allowed: Option<String>,
    /// Characters the site refuses, even if `allowed` has them.
    pub forbidden: String,
    pub quotas: Vec<SiteQuota>,
}

/// How many characters of a set the site wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteQuota {
    /// Names the quota in conflicts and violations.
    pub id: String,
    pub characters: String,
    pub min: u32,
    pub max: Option<u32>,
}

/// A rule that a text breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SiteViolation {
    /// Shorter than [`SitePolicy::min_length`].
    TooShort,
    /// Longer than [`SitePolicy::max_length`].
    TooLong,
    /// Larger than [`SitePolicy::max_bytes`].
    TooManyBytes,
    /// Some character is forbidden or not among the allowed ones.
    ForbiddenCharacters,
    /// The quota with this `id` is not met.
    Quota { id: String },
    /// A character appears too many times in a row.
    MaxConsecutive,
}

/// A policy ready to be combined with a profile.
#[derive(Clone, Debug)]
pub(crate) struct SiteRules {
    pub(crate) min_length: Option<u32>,
    pub(crate) max_length: Option<u32>,
    pub(crate) max_bytes: Option<u32>,
    pub(crate) max_consecutive: Option<u32>,
    pub(crate) allowed: Option<CharSet>,
    pub(crate) forbidden: CharSet,
    pub(crate) quotas: Vec<Quota>,
}

impl From<&SitePolicy> for SiteRules {
    fn from(policy: &SitePolicy) -> Self {
        Self {
            min_length: policy.min_length,
            max_length: policy.max_length,
            max_bytes: policy.max_bytes,
            max_consecutive: policy.max_consecutive,
            allowed: policy.allowed.as_deref().map(CharSet::from),
            forbidden: CharSet::from(policy.forbidden.as_str()),
            quotas: policy
                .quotas
                .iter()
                .map(|quota| Quota {
                    name: quota.id.clone(),
                    characters: CharSet::from(quota.characters.as_str()),
                    min: quota.min,
                    max: quota.max,
                })
                .collect(),
        }
    }
}

impl SiteRules {
    pub(crate) fn accepts_character(&self, character: char) -> bool {
        self.allowed
            .as_ref()
            .is_none_or(|allowed| allowed.contains(character))
            && !self.forbidden.contains(character)
    }

    /// Every rule that `text` breaks. `bytes` is its size in NFC.
    pub(crate) fn violations(&self, text: &str, bytes: usize) -> Vec<SiteViolation> {
        let length = text.chars().count();
        let above = |value: usize, max: Option<u32>| max.is_some_and(|max| value > max as usize);
        let mut violations = Vec::new();
        if self.min_length.is_some_and(|min| length < min as usize) {
            violations.push(SiteViolation::TooShort);
        }
        if above(length, self.max_length) {
            violations.push(SiteViolation::TooLong);
        }
        if above(bytes, self.max_bytes) {
            violations.push(SiteViolation::TooManyBytes);
        }
        if !text
            .chars()
            .all(|character| self.accepts_character(character))
        {
            violations.push(SiteViolation::ForbiddenCharacters);
        }
        for quota in &self.quotas {
            let count = count_in(text, &quota.characters);
            if count < quota.min as usize || above(count, quota.max) {
                violations.push(SiteViolation::Quota {
                    id: quota.name.clone(),
                });
            }
        }
        if above(longest_run(text), self.max_consecutive) {
            violations.push(SiteViolation::MaxConsecutive);
        }
        violations
    }
}
