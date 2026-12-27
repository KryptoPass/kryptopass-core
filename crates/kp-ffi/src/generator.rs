//! The generator of passwords, passphrases and PINs from `kp-generator`, with
//! the profiles and the rules of the pages from `kp-generator-catalog`.
//!
//! The app shows [`generator_profiles`], calls [`analyze_generator`] when the
//! person changes something, and generates from the plan it returns.

use std::num::NonZeroU32;
use std::sync::Arc;

use kryptopass_generator as core;
use kryptopass_generator::rand_core::OsRng;
use kryptopass_generator_catalog as catalog;

/// What a profile generates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GeneratorKind {
    Password,
    Passphrase,
    Pin,
}

/// A way of generating secrets that a person can choose.
#[derive(Clone, Debug, uniffi::Record)]
pub struct GeneratorProfile {
    pub id: String,
    /// In its own language.
    pub name: String,
    /// Such as `es`; `None` if it is for any.
    pub language: Option<String>,
    pub kind: GeneratorKind,
}

/// Characters by what they are, in any alphabet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CharacterClass {
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
}

/// A profile, what the person changed in it and the page it is for.
#[derive(Clone, Debug, uniffi::Record)]
pub struct GeneratorRequest {
    /// Id of a [`GeneratorProfile`].
    pub profile: String,
    /// Characters, or words in a passphrase; 0 for what the profile says.
    #[uniffi(default = 0)]
    pub size: u32,
    /// Classes to leave out.
    #[uniffi(default = [])]
    pub without: Vec<CharacterClass>,
    /// More characters to leave out.
    #[uniffi(default = "")]
    pub excluded: String,
    /// Address or host of the page, to follow its rules if they are known.
    #[uniffi(default = None)]
    pub address: Option<String>,
}

/// What a request gives. `site` is the domain whose rules were followed.
#[derive(Clone, uniffi::Enum)]
pub enum GeneratorAnalysis {
    Ready {
        plan: Arc<GeneratorPlan>,
        site: Option<String>,
    },
    /// The page only allows something else, almost always weaker. Generate
    /// from this plan only after the person has seen why and accepts it.
    Reduced {
        plan: Arc<GeneratorPlan>,
        reasons: Vec<GeneratorConflict>,
        site: Option<String>,
    },
    /// Nothing follows every rule.
    Impossible {
        conflicts: Vec<GeneratorConflict>,
        site: Option<String>,
    },
    /// It was not worked out: too long, or too many rules at once.
    TooComplex,
}

/// Where a problem comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ConflictOrigin {
    /// The profile with its changes contradicts itself.
    Profile,
    /// The rules of the page contradict themselves.
    Site,
    /// Each one is fine without the other.
    ProfileVsSite,
}

/// A rule in the way, for the app to explain.
#[derive(Clone, Debug, uniffi::Record)]
pub struct GeneratorConflict {
    pub origin: ConflictOrigin,
    pub rule: ConflictRule,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ConflictRule {
    /// The page accepts lengths from `min` to `max`.
    LengthRange {
        min: Option<u32>,
        max: Option<u32>,
    },
    /// No length gives this entropy.
    EntropyOutOfReach {
        bits: u32,
    },
    /// The required characters do not fit.
    QuotasExceedLength {
        needed: u32,
        available: u32,
    },
    /// How many characters of a set are allowed.
    QuotaBounds {
        set: String,
        min: u32,
        max: Option<u32>,
    },
    /// A set is required, but none of its characters can be used.
    MissingCharacters {
        set: String,
    },
    /// The page leaves only this many characters to choose from.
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
    /// The page needs a password instead.
    KindMismatch {
        kind: GeneratorKind,
    },
    /// One this version of the bindings has no name for.
    Other {
        code: String,
    },
}

/// Why nothing was generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum GeneratorError {
    #[error("there is no such profile")]
    UnknownProfile,
    #[error("secure randomness is unavailable")]
    Randomness,
    #[error("the generator failed its own verification")]
    Internal,
}

/// Something that can be generated, as many times as needed.
#[derive(Debug, uniffi::Object)]
pub struct GeneratorPlan(core::Plan);

#[uniffi::export]
impl GeneratorPlan {
    /// Characters, or words in a passphrase.
    #[must_use]
    pub fn size(&self) -> u32 {
        match self.0.size() {
            core::PlanSize::Characters(size) | core::PlanSize::Words(size) => size,
        }
    }

    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        self.0.entropy_bits()
    }

    /// A new secret in UTF-8, as bytes so that the app can wipe its copy.
    pub fn generate(&self) -> Result<Vec<u8>, GeneratorError> {
        let secret = core::generate(&self.0, &mut OsRng)?;
        Ok(secret.as_str().as_bytes().to_vec())
    }
}

/// Every profile, sorted by id.
#[uniffi::export]
#[must_use]
pub fn generator_profiles() -> Vec<GeneratorProfile> {
    catalog::Profiles::built_in()
        .iter()
        .map(|entry| GeneratorProfile {
            id: entry.id().to_owned(),
            name: entry.profile().name().unwrap_or_default().to_owned(),
            language: entry.language().map(str::to_owned),
            kind: entry.profile().kind().into(),
        })
        .collect()
}

/// Finds out what a request gives. It may take a tenth of a second, so not in
/// the main thread.
#[uniffi::export]
pub fn analyze_generator(request: GeneratorRequest) -> Result<GeneratorAnalysis, GeneratorError> {
    let request = catalog::Request {
        profile: request.profile,
        size: NonZeroU32::new(request.size),
        without: request.without.into_iter().map(Into::into).collect(),
        excluded: request.excluded,
        address: request.address,
        rules: None,
        own_letters: false,
    };
    let analysis = request
        .analyze(catalog::Profiles::built_in(), catalog::Sites::built_in())
        .map_err(|_| GeneratorError::UnknownProfile)?;
    let site = analysis.site.map(str::to_owned);
    let plan = |plan| Arc::new(GeneratorPlan(plan));
    let all = |conflicts: Vec<core::Conflict>| conflicts.into_iter().map(Into::into).collect();
    Ok(match analysis.result {
        core::AnalysisResult::Ready(ready) => GeneratorAnalysis::Ready {
            plan: plan(ready),
            site,
        },
        core::AnalysisResult::Degraded {
            alternative,
            reasons,
            ..
        } => GeneratorAnalysis::Reduced {
            plan: plan(alternative),
            reasons: all(reasons),
            site,
        },
        core::AnalysisResult::Impossible(conflicts) => GeneratorAnalysis::Impossible {
            conflicts: all(conflicts),
            site,
        },
        core::AnalysisResult::BudgetExceeded(_) => GeneratorAnalysis::TooComplex,
    })
}

impl From<core::ProfileKind> for GeneratorKind {
    fn from(kind: core::ProfileKind) -> Self {
        match kind {
            core::ProfileKind::Password => Self::Password,
            core::ProfileKind::Passphrase => Self::Passphrase,
            core::ProfileKind::Pin => Self::Pin,
        }
    }
}

impl From<CharacterClass> for core::CharacterClass {
    fn from(class: CharacterClass) -> Self {
        match class {
            CharacterClass::Lowercase => Self::Lowercase,
            CharacterClass::Uppercase => Self::Uppercase,
            CharacterClass::Digits => Self::Digits,
            CharacterClass::Symbols => Self::Symbols,
        }
    }
}

impl From<core::Conflict> for GeneratorConflict {
    fn from(conflict: core::Conflict) -> Self {
        let origin = match conflict.origin {
            core::ConflictOrigin::Profile => ConflictOrigin::Profile,
            core::ConflictOrigin::SitePolicy => ConflictOrigin::Site,
            core::ConflictOrigin::ProfileVsSite => ConflictOrigin::ProfileVsSite,
        };
        Self {
            origin,
            rule: conflict.kind.into(),
        }
    }
}

impl From<core::ConflictKind> for ConflictRule {
    fn from(kind: core::ConflictKind) -> Self {
        use core::ConflictKind as Kind;
        match kind {
            Kind::LengthRange { min, max, .. } => Self::LengthRange { min, max },
            Kind::EntropyOutOfReach { wanted_bits } => {
                Self::EntropyOutOfReach { bits: wanted_bits }
            }
            Kind::QuotasExceedLength { needed, available } => {
                Self::QuotasExceedLength { needed, available }
            }
            Kind::QuotaBounds { set, min, max } => Self::QuotaBounds { set, min, max },
            Kind::MissingCharacters { set } => Self::MissingCharacters { set },
            Kind::RestrictedCharacters { available } => Self::RestrictedCharacters { available },
            Kind::EmptyAlphabet => Self::EmptyAlphabet,
            Kind::MaxBytes { limit } => Self::MaxBytes { limit },
            Kind::MaxConsecutive { limit } => Self::MaxConsecutive { limit },
            Kind::ModeMismatch { kind } => Self::KindMismatch { kind: kind.into() },
            other => Self::Other {
                code: other.code().to_owned(),
            },
        }
    }
}

impl From<core::GenerateError> for GeneratorError {
    fn from(error: core::GenerateError) -> Self {
        match error {
            core::GenerateError::Randomness => Self::Randomness,
            _ => Self::Internal,
        }
    }
}
