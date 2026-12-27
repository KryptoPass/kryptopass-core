//! Shorthands for the tests of the public API.

#![allow(
    dead_code,
    clippy::unwrap_used,
    reason = "test fixtures, not all used by every file"
)]

use kryptopass_generator::{
    AnalysisResult, ComputeBudget, Conflict, ConflictKind, ConflictOrigin, Plan, PlanSize, Profile,
    SitePolicy, SiteQuota, analyze, parse_profile,
};

/// A password profile with these requirements and the tables after them.
pub fn password(requirements: &str) -> Profile {
    parse_profile(&format!(
        "version = '0.1.0'\ntype = 'password'\n[requirements]\n{requirements}"
    ))
    .unwrap()
}

pub fn passphrase(options: &str) -> Profile {
    parse_profile(&format!(
        "version = '0.1.0'\ntype = 'passphrase'\n{options}"
    ))
    .unwrap()
}

pub fn on(profile: &Profile, site: &SitePolicy) -> AnalysisResult {
    analyze(profile, Some(site), &ComputeBudget::default())
}

pub fn ready(result: AnalysisResult) -> Plan {
    match result {
        AnalysisResult::Ready(plan) => plan,
        other => panic!("{other:?}"),
    }
}

pub fn degraded(result: AnalysisResult) -> (Plan, Vec<Conflict>) {
    match result {
        AnalysisResult::Degraded {
            alternative,
            achieved_bits,
            reasons,
        } => {
            assert_eq!(
                achieved_bits.to_bits(),
                alternative.entropy_bits().to_bits()
            );
            (alternative, reasons)
        }
        other => panic!("{other:?}"),
    }
}

/// The conflicts of an impossible analysis, which all have this origin.
pub fn impossible(result: AnalysisResult, origin: ConflictOrigin) -> Vec<ConflictKind> {
    match result {
        AnalysisResult::Impossible(conflicts) => conflicts
            .into_iter()
            .map(|conflict| {
                assert_eq!(conflict.origin, origin, "{conflict:?}");
                conflict.kind
            })
            .collect(),
        other => panic!("{other:?}"),
    }
}

pub fn alone(profile: &Profile) -> AnalysisResult {
    analyze(profile, None, &ComputeBudget::default())
}

/// Rounded as the design shows them.
pub fn bits(plan: &Plan) -> String {
    format!("{:.2}", plan.entropy_bits())
}

pub fn length(plan: &Plan) -> u32 {
    match plan.size() {
        PlanSize::Characters(length) => length,
        PlanSize::Words(_) => panic!("not a password"),
    }
}

pub fn lengths(min: u32, max: u32) -> SitePolicy {
    SitePolicy {
        min_length: Some(min),
        max_length: Some(max),
        ..SitePolicy::default()
    }
}

pub fn quota(id: &str, characters: &str, min: u32, max: Option<u32>) -> SiteQuota {
    SiteQuota {
        id: id.to_owned(),
        characters: characters.to_owned(),
        min,
        max,
    }
}

pub const MULTILINGUAL: &str = r##"
entropy = 80
lowercase = { min = 0 }
uppercase = { min = 0 }
digits = { min = 2 }
signos = { min = 1 }
locales = { min = 1 }

[sets]
signos = ["!#$%&*"]
locales = ["lang:es", "U+30A2", "U+30AB-U+30AD"]

[rules]
include = ["¡"]
exclude = ["&"]
avoid-confusables = true
max-consecutive = 2
"##;
