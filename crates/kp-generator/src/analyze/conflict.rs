//! Rules that cannot hold together, for the apps to explain.

use crate::count::PhraseLimits;
use crate::passphrase::{Mismatch, PassphraseProfile};
use crate::problem::Quota;
use crate::profile::ProfileKind;
use crate::site::SiteRules;

/// A rule that takes part in a problem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub origin: ConflictOrigin,
    pub kind: ConflictKind,
}

/// What has to be reviewed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictOrigin {
    /// The profile contradicts itself.
    Profile,
    /// The site's policy contradicts itself.
    SitePolicy,
    /// Each one is fine without the other.
    ProfileVsSite,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConflictKind {
    /// The site accepts lengths from `min` to `max`. The profile wants those
    /// from `wanted_min` to `wanted_max`, or needs them for its entropy;
    /// `None` when that is unknown or does not matter.
    LengthRange {
        wanted_min: Option<u32>,
        wanted_max: Option<u32>,
        min: Option<u32>,
        max: Option<u32>,
    },
    /// No length gives this entropy.
    EntropyOutOfReach {
        wanted_bits: u32,
    },
    /// The required characters do not fit.
    QuotasExceedLength {
        needed: u32,
        available: u32,
    },
    /// The quota on this set takes part in the problem.
    QuotaBounds {
        set: String,
        min: u32,
        max: Option<u32>,
    },
    /// This set is required, but none of its characters can be used.
    MissingCharacters {
        set: String,
    },
    /// The site leaves only this many characters to choose from.
    RestrictedCharacters {
        available: u32,
    },
    /// No character can be used.
    EmptyAlphabet,
    MaxBytes {
        limit: u32,
    },
    MaxConsecutive {
        limit: u32,
    },
    /// This kind of secret cannot follow the site's rules. A password can.
    ModeMismatch {
        kind: ProfileKind,
    },
}

impl ConflictKind {
    /// Stable, language-neutral code for the apps to translate.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::LengthRange { .. } => "length-range",
            Self::EntropyOutOfReach { .. } => "entropy-out-of-reach",
            Self::QuotasExceedLength { .. } => "quotas-exceed-length",
            Self::QuotaBounds { .. } => "quota-bounds",
            Self::MissingCharacters { .. } => "missing-characters",
            Self::RestrictedCharacters { .. } => "restricted-characters",
            Self::EmptyAlphabet => "empty-alphabet",
            Self::MaxBytes { .. } => "max-bytes",
            Self::MaxConsecutive { .. } => "max-consecutive",
            Self::ModeMismatch { .. } => "mode-mismatch",
        }
    }
}

impl Conflict {
    /// Without repetitions, in the same order.
    pub(super) fn all(origin: ConflictOrigin, kinds: Vec<ConflictKind>) -> Vec<Self> {
        let mut conflicts: Vec<Self> = Vec::new();
        for kind in kinds {
            if conflicts.iter().all(|conflict| conflict.kind != kind) {
                conflicts.push(Self { origin, kind });
            }
        }
        conflicts
    }
}

impl From<&Quota> for ConflictKind {
    fn from(quota: &Quota) -> Self {
        Self::QuotaBounds {
            set: quota.name.clone(),
            min: quota.min,
            max: quota.max,
        }
    }
}

/// What keeps every passphrase from fitting. `fits` tells whether one does
/// with other limits.
pub(super) fn of_sizes(
    profile: &PassphraseProfile,
    site: &SiteRules,
    limits: PhraseLimits,
    fits: impl Fn(PhraseLimits) -> bool,
) -> Vec<ConflictKind> {
    let [(shortest, longest), _] = profile.sizes();
    let by_length = ConflictKind::LengthRange {
        wanted_min: Some(shortest),
        wanted_max: Some(longest),
        min: site.min_length,
        max: site.max_length,
    };
    let by_bytes = limits
        .max_bytes
        .map(|limit| ConflictKind::MaxBytes { limit });
    let only_length = PhraseLimits {
        max_bytes: None,
        ..limits
    };
    let only_bytes = PhraseLimits {
        max_bytes: limits.max_bytes,
        ..PhraseLimits::default()
    };
    match (fits(only_length), fits(only_bytes)) {
        (false, true) => vec![by_length],
        (true, false) => by_bytes.into_iter().collect(),
        _ => [by_length].into_iter().chain(by_bytes).collect(),
    }
}

/// What the site asks that the passphrases cannot give.
pub(super) fn of_mismatches(mismatches: Vec<Mismatch>, site: &SiteRules) -> Vec<ConflictKind> {
    mismatches
        .into_iter()
        .filter_map(|mismatch| {
            Some(match mismatch {
                Mismatch::Characters { available } => {
                    ConflictKind::RestrictedCharacters { available }
                }
                Mismatch::Quota { index } => site.quotas.get(index)?.into(),
                Mismatch::MaxConsecutive { limit } => ConflictKind::MaxConsecutive { limit },
            })
        })
        .collect()
}
