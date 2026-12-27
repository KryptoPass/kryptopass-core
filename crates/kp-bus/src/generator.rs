//! `Generator` (level 0): passwords, passphrases and PINs for any program.
//!
//! Nothing here comes from the vault, so it also works while it is locked.

use std::num::NonZeroU32;

use kryptopass_generator::rand_core::OsRng;
use kryptopass_generator::{
    AnalysisResult, CharacterClass, Conflict, Plan, PlanSize, ProfileKind, generate,
};
use kryptopass_generator_catalog::{Analysis, ProfileEntry, Profiles, Request, Sites};
use zbus::zvariant::{DeserializeDict, OwnedFd, SerializeDict, Type, as_value};
use zeroize::Zeroizing;

use crate::Error;
use crate::fill::pipe;

const MAX_ADDRESS_BYTES: usize = 2048;
const MAX_EXCLUDED_CHARS: usize = 256;

pub(crate) struct Generator;

#[zbus::interface(name = "org.kryptopass.Vault.Generator")]
impl Generator {
    /// Level 0. The profiles to choose from.
    fn profiles(&self) -> Vec<GeneratorProfile> {
        Profiles::built_in()
            .iter()
            .map(GeneratorProfile::from)
            .collect()
    }

    /// Level 0. What `Generate` would do with the same arguments.
    async fn analyze(
        &self,
        profile: String,
        options: GeneratorOptions,
    ) -> Result<GeneratorAnalysis, Error> {
        Ok((&analyze(profile, options).await?).into())
    }

    /// Level 0. The value comes through a pipe, never inside the message.
    /// `InvalidArgument` with the outcome of the analysis unless it is
    /// `ready`, or `reduced` and the caller accepts it.
    async fn generate(&self, profile: String, options: GeneratorOptions) -> Result<OwnedFd, Error> {
        let accept_reduced = options.accept_reduced;
        let analysis = analyze(profile, options).await?;
        let plan = match &analysis.result {
            AnalysisResult::Ready(plan) => plan,
            AnalysisResult::Degraded { alternative, .. } if accept_reduced => alternative,
            other => return Err(Error::InvalidArgument(outcome(other).into())),
        };
        let secret = generate(plan, &mut OsRng).map_err(|error| {
            tracing::warn!(phase = "bus", %error, "nothing generated");
            Error::Busy("generator".into())
        })?;
        let bytes = Zeroizing::new(secret.as_str().as_bytes().to_vec());
        Ok(pipe(bytes)?.into())
    }
}

/// How to use a profile, as `a{sv}`: a missing key changes nothing and an
/// unknown one is ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, Type)]
#[zvariant(signature = "a{sv}")]
#[serde(default)]
pub struct GeneratorOptions {
    /// Characters, or words in a passphrase; 0 for what the profile says.
    #[serde(with = "as_value")]
    pub size: u32,
    /// Classes to leave out: `lowercase`, `uppercase`, `digits`, `symbols`.
    #[serde(with = "as_value")]
    pub without: Vec<String>,
    /// More characters to leave out.
    #[serde(with = "as_value")]
    pub excluded: String,
    /// Address or host of the page, to follow its rules if they are known.
    #[serde(with = "as_value")]
    pub address: String,
    /// `Generate`: the user accepts something else than the profile asks for.
    #[serde(with = "as_value")]
    pub accept_reduced: bool,
}

/// A profile of the generator.
#[derive(Debug, Clone, Default, PartialEq, Eq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct GeneratorProfile {
    pub id: String,
    /// In its own language.
    pub name: String,
    /// Such as `es`; empty if it is for any.
    pub language: String,
    /// `password` | `passphrase` | `pin`.
    pub kind: String,
}

/// What a profile gives with some options.
#[derive(Debug, Clone, Default, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct GeneratorAnalysis {
    /// `ready` | `reduced`: the page only allows something else, almost always
    /// weaker | `impossible` | `too-complex`: it was not worked out.
    pub outcome: String,
    /// Characters, or words in a passphrase; 0 without a value.
    pub size: u32,
    /// Bits of entropy; 0 without a value.
    pub entropy: f64,
    /// Domain whose rules were followed; empty if none are known.
    pub site: String,
    /// Codes of the rules in the way, for `reduced` and `impossible`.
    pub reasons: Vec<String>,
}

impl From<&ProfileEntry> for GeneratorProfile {
    fn from(entry: &ProfileEntry) -> Self {
        let kind = match entry.profile().kind() {
            ProfileKind::Password => "password",
            ProfileKind::Passphrase => "passphrase",
            ProfileKind::Pin => "pin",
        };
        Self {
            id: entry.id().to_owned(),
            name: entry.profile().name().unwrap_or_default().to_owned(),
            language: entry.language().unwrap_or_default().to_owned(),
            kind: kind.to_owned(),
        }
    }
}

impl From<&Analysis<'_>> for GeneratorAnalysis {
    fn from(analysis: &Analysis<'_>) -> Self {
        let (plan, conflicts): (Option<&Plan>, &[Conflict]) = match &analysis.result {
            AnalysisResult::Ready(plan) => (Some(plan), &[]),
            AnalysisResult::Degraded {
                alternative,
                reasons,
                ..
            } => (Some(alternative), reasons),
            AnalysisResult::Impossible(conflicts) => (None, conflicts),
            AnalysisResult::BudgetExceeded(_) => (None, &[]),
        };
        Self {
            outcome: outcome(&analysis.result).to_owned(),
            size: plan.map_or(0, |plan| match plan.size() {
                PlanSize::Characters(size) | PlanSize::Words(size) => size,
            }),
            entropy: plan.map_or(0.0, Plan::entropy_bits),
            site: analysis.site.unwrap_or_default().to_owned(),
            reasons: conflicts
                .iter()
                .map(|conflict| conflict.kind.code().to_owned())
                .collect(),
        }
    }
}

fn outcome(result: &AnalysisResult) -> &'static str {
    match result {
        AnalysisResult::Ready(_) => "ready",
        AnalysisResult::Degraded { .. } => "reduced",
        AnalysisResult::Impossible(_) => "impossible",
        AnalysisResult::BudgetExceeded(_) => "too-complex",
    }
}

async fn analyze(profile: String, options: GeneratorOptions) -> Result<Analysis<'static>, Error> {
    let request = request(profile, options)?;
    blocking::unblock(move || request.analyze(Profiles::built_in(), Sites::built_in()))
        .await
        .map_err(|_| Error::NotFound("profile".into()))
}

fn request(profile: String, options: GeneratorOptions) -> Result<Request, Error> {
    if options.excluded.chars().count() > MAX_EXCLUDED_CHARS {
        return Err(Error::InvalidArgument("excluded".into()));
    }
    if options.address.len() > MAX_ADDRESS_BYTES {
        return Err(Error::InvalidArgument("address".into()));
    }
    let without = options.without.iter().map(|class| match class.as_str() {
        "lowercase" => Ok(CharacterClass::Lowercase),
        "uppercase" => Ok(CharacterClass::Uppercase),
        "digits" => Ok(CharacterClass::Digits),
        "symbols" => Ok(CharacterClass::Symbols),
        _ => Err(Error::InvalidArgument("without".into())),
    });
    Ok(Request {
        profile,
        size: NonZeroU32::new(options.size),
        without: without.collect::<Result<_, _>>()?,
        excluded: options.excluded,
        address: Some(options.address).filter(|address| !address.is_empty()),
    })
}
