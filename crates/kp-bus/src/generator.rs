//! `Generator` (level 0): passwords, passphrases and PINs for any program.
//!
//! Nothing here comes from the vault, so it also works while it is locked.

use std::num::NonZeroU32;
use std::sync::Arc;

use kryptopass_generator::apple::parse_rules;
use kryptopass_generator::rand_core::OsRng;
use kryptopass_generator::{
    AnalysisResult, CharacterClass, Conflict, Plan, PlanSize, ProfileKind, Strength, generate,
};
use kryptopass_generator_catalog::{Analysis, ProfileEntry, Profiles, Request, Sites};
use zbus::zvariant::{DeserializeDict, OwnedFd, SerializeDict, Type, as_value};
use zeroize::Zeroizing;

use crate::fill::pipe;
use crate::{Error, Shared};

const MAX_ADDRESS_BYTES: usize = 2048;
pub(crate) const MAX_EXCLUDED_CHARS: usize = 256;
/// The longest in the catalog has 204.
pub(crate) const MAX_RULES_BYTES: usize = 1024;
/// Without a choice of the user: any website accepts its letters.
const DEFAULT_PROFILE: &str = "password";

pub(crate) struct Generator {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Generator")]
impl Generator {
    /// Level 0. The profiles to choose from.
    fn profiles(&self) -> Vec<GeneratorProfile> {
        Profiles::built_in()
            .iter()
            .map(GeneratorProfile::from)
            .collect()
    }

    /// Level 0. What `Generate` would do with the same arguments. Without a
    /// profile, the one for passwords the user chose last.
    async fn analyze(
        &self,
        profile: String,
        options: GeneratorOptions,
    ) -> Result<GeneratorAnalysis, Error> {
        let profile = self.profile(profile);
        let analysis = analyze(profile.clone(), options).await?;
        Ok(GeneratorAnalysis::new(profile, &analysis))
    }

    /// Level 0. The value comes through a pipe, never inside the message.
    /// `InvalidArgument` with the outcome of the analysis unless it is
    /// `ready`, or `reduced` and the caller accepts it.
    async fn generate(&self, profile: String, options: GeneratorOptions) -> Result<OwnedFd, Error> {
        let accept_reduced = options.accept_reduced;
        let analysis = analyze(self.profile(profile), options).await?;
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

impl Generator {
    /// The one asked for, or the user's.
    fn profile(&self, asked: String) -> String {
        if !asked.is_empty() {
            return asked;
        }
        let chosen = self.shared.host.password_profile();
        if Profiles::built_in().get(&chosen).is_some() {
            chosen
        } else {
            DEFAULT_PROFILE.to_owned()
        }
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
    /// What the page declares, as in its `passwordrules` attribute. Those
    /// known for `address` win.
    #[serde(with = "as_value")]
    pub rules: String,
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
    /// Id of the profile used.
    pub profile: String,
    /// `ready` | `reduced`: the page only allows something else, almost always
    /// weaker | `impossible` | `too-complex`: it was not worked out.
    pub outcome: String,
    /// Characters, or words in a passphrase; 0 without a value.
    pub size: u32,
    /// Bits of entropy; 0 without a value.
    pub entropy: f64,
    /// `weak` | `fair` | `strong` | `very-strong`; empty for a PIN or without
    /// a value.
    pub strength: String,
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

impl GeneratorAnalysis {
    fn new(profile: String, analysis: &Analysis<'_>) -> Self {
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
            profile,
            outcome: outcome(&analysis.result).to_owned(),
            size: plan.map_or(0, |plan| match plan.size() {
                PlanSize::Characters(size) | PlanSize::Words(size) => size,
            }),
            entropy: plan.map_or(0.0, Plan::entropy_bits),
            strength: plan
                .and_then(Plan::strength)
                .map_or("", strength)
                .to_owned(),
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

fn strength(strength: Strength) -> &'static str {
    match strength {
        Strength::Weak => "weak",
        Strength::Fair => "fair",
        Strength::Strong => "strong",
        Strength::VeryStrong => "very-strong",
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
    let rules = match options.rules.as_str() {
        "" => None,
        rules if rules.len() > MAX_RULES_BYTES => {
            return Err(Error::InvalidArgument("rules".into()));
        }
        rules => Some(parse_rules(rules).map_err(|_| Error::InvalidArgument("rules".into()))?),
    };
    let without = options
        .without
        .iter()
        .map(|class| class_named(class).ok_or_else(|| Error::InvalidArgument("without".into())));
    Ok(Request {
        profile,
        size: NonZeroU32::new(options.size),
        without: without.collect::<Result<_, _>>()?,
        excluded: options.excluded,
        address: Some(options.address).filter(|address| !address.is_empty()),
        rules,
        own_letters: false,
    })
}

pub(crate) fn class_named(name: &str) -> Option<CharacterClass> {
    match name {
        "lowercase" => Some(CharacterClass::Lowercase),
        "uppercase" => Some(CharacterClass::Uppercase),
        "digits" => Some(CharacterClass::Digits),
        "symbols" => Some(CharacterClass::Symbols),
        _ => None,
    }
}
