//! Limits, contradictions and what must never happen.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

mod common;

use common::*;
use kryptopass_generator::rand_core::{CryptoRng, Error, RngCore, SeedableRng};
use kryptopass_generator::{
    AnalysisResult, BudgetLimit, ComputeBudget, ConflictKind, ConflictOrigin, GenerateError,
    Profile, SitePolicy, analyze, generate, inspect,
};
use rand_chacha::ChaCha20Rng;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";

fn limit(profile: &Profile, site: Option<&SitePolicy>, budget: &ComputeBudget) -> BudgetLimit {
    match analyze(profile, site, budget) {
        AnalysisResult::BudgetExceeded(limit) => limit,
        other => panic!("{other:?}"),
    }
}

#[test]
fn entropy_beyond_the_range_of_f64_is_finite() {
    let profile = password("length = 200\n[rules]\navoid-confusables = false");
    let plan = ready(alone(&profile));
    assert_eq!(bits(&plan), "1310.92");
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    assert_eq!(generate(&plan, &mut rng).unwrap().as_str().len(), 200);
}

#[test]
fn a_lookalike_stays_when_its_double_is_excluded() {
    let outputs = |rules: &str| -> String {
        let profile = password(&format!("length = 200\n[rules]\n{rules}"));
        let plan = ready(alone(&profile));
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        (0..20)
            .map(|_| generate(&plan, &mut rng).unwrap().as_str().to_owned())
            .collect()
    };
    let without = outputs("exclude = ['O']");
    assert!(without.contains('0') && !without.contains('O'));
    let both = outputs("avoid-confusables = true");
    assert!(!both.contains(['0', 'O', '1', 'I', 'l']));
    assert!(both.contains('|') && both.contains('S') && both.contains('5'));
}

#[test]
fn a_site_that_forbids_a_lookalike_makes_its_double_available() {
    let profile = password("length = 1");
    let plan = ready(alone(&profile));
    assert_eq!(plan.entropy_bits(), 89_f64.log2());
    let site = SitePolicy {
        forbidden: "O".to_owned(),
        ..SitePolicy::default()
    };
    // One less, but `0` comes back.
    assert_eq!(ready(on(&profile, &site)).entropy_bits(), 90_f64.log2());
}

#[test]
fn every_limit_of_the_budget_stops_the_analysis() {
    let default = ComputeBudget::default();
    assert_eq!(
        limit(&password("length = 257"), None, &default),
        BudgetLimit::Length
    );
    assert_eq!(
        limit(&password("entropy = 513"), None, &default),
        BudgetLimit::EntropyBits
    );
    // Needs more than 256 characters, so nothing is proved.
    let binary = password(
        "entropy = 300\nab = { min = 0 }\n[sets]\nab = ['ab']\n[rules]\navoid-confusables = false",
    );
    assert_eq!(limit(&binary, None, &default), BudgetLimit::Length);
    let letters = password(
        "length = 256\nall = { min = 0 }\n[sets]\n\
         all = ['U+4E00-U+9FFF', 'U+AC00-U+D7A3', 'U+20000-U+2A6DF']",
    );
    assert_eq!(limit(&letters, None, &default), BudgetLimit::BigintBits);

    let quotas = password(
        "length = 200\nlowercase = { min = 9 }\nuppercase = { min = 9 }\n\
         digits = { min = 9 }\nsymbols = { min = 9 }\n[rules]\nmax-consecutive = 2",
    );
    assert_eq!(limit(&quotas, None, &default), BudgetLimit::DpStates);
    let states = ComputeBudget {
        max_dp_transitions: 1_000,
        ..default
    };
    assert_eq!(limit(&quotas, None, &states), BudgetLimit::DpTransitions);
}

#[test]
fn the_budget_runs_out_at_the_same_point_every_time() {
    let profile = password(MULTILINGUAL);
    let site = lengths(8, 13);
    for max_dp_states in [1, 10, 100, 300, 500, 1_000, 5_000] {
        let budget = ComputeBudget {
            max_dp_states,
            ..ComputeBudget::default()
        };
        let analysis = || format!("{:?}", analyze(&profile, Some(&site), &budget));
        let first = analysis();
        assert!((0..3).all(|_| analysis() == first), "{max_dp_states}");
        assert_eq!(
            first.starts_with("BudgetExceeded"),
            max_dp_states < 1_000,
            "{first}"
        );
    }
}

#[test]
fn the_order_of_the_file_does_not_change_the_result() {
    let left = password("length = 12\ndigits = { min = 2 }\nlowercase = 3\nsymbols = { max = 4 }");
    let right = password("symbols = { max = 4 }\nlowercase = 3\ndigits = { min = 2 }\nlength = 12");
    let result = |profile| format!("{:?}", alone(profile));
    assert_eq!(result(&left), result(&right));
    let draw = |profile| {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let secret = generate(&ready(alone(profile)), &mut rng).unwrap();
        secret.as_str().to_owned()
    };
    assert_eq!(draw(&left), draw(&right));
}

#[test]
fn a_goal_that_no_length_reaches_is_impossible() {
    let two = |entropy| {
        password(&format!(
            "entropy = {entropy}\nab = {{ min = 0 }}\n[sets]\nab = ['ab']\n[rules]\nmax-consecutive = 1"
        ))
    };
    // Two characters that cannot repeat only alternate.
    assert_eq!(length(&ready(alone(&two(1)))), 1);
    assert_eq!(
        impossible(alone(&two(2)), ConflictOrigin::Profile),
        [
            ConflictKind::EntropyOutOfReach { wanted_bits: 2 },
            ConflictKind::MaxConsecutive { limit: 1 },
        ]
    );
}

#[test]
fn a_profile_that_contradicts_itself_is_to_blame_on_any_site() {
    let profile = password("length = 3\ndigits = { min = 2 }\nsymbols = { min = 2 }");
    for result in [alone(&profile), on(&profile, &lengths(1, 64))] {
        let conflicts = impossible(result, ConflictOrigin::Profile);
        assert_eq!(
            conflicts[0],
            ConflictKind::QuotasExceedLength {
                needed: 4,
                available: 3
            }
        );
        assert_eq!(conflicts.len(), 3, "{conflicts:?}");
    }
    let empty = password("length = 8\ndigits = { min = 1 }\n[rules]\nexclude = ['0-9']");
    let conflicts = impossible(alone(&empty), ConflictOrigin::Profile);
    assert!(conflicts.contains(&ConflictKind::EmptyAlphabet));
}

#[test]
fn a_site_that_contradicts_itself_is_to_blame() {
    let profile = password("length = 12");
    let conflicts = impossible(on(&profile, &lengths(10, 8)), ConflictOrigin::SitePolicy);
    assert_eq!(
        conflicts,
        [ConflictKind::LengthRange {
            wanted_min: None,
            wanted_max: None,
            min: Some(10),
            max: Some(8),
        }]
    );
    let site = SitePolicy {
        allowed: Some(LOWER.to_owned()),
        quotas: vec![quota("digit", "0123456789", 1, None)],
        ..SitePolicy::default()
    };
    assert_eq!(
        impossible(on(&profile, &site), ConflictOrigin::SitePolicy),
        [ConflictKind::MissingCharacters {
            set: "digit".to_owned()
        }]
    );
    for site in [
        SitePolicy {
            max_length: Some(0),
            ..SitePolicy::default()
        },
        SitePolicy {
            max_consecutive: Some(0),
            ..SitePolicy::default()
        },
        SitePolicy {
            quotas: vec![quota("x", LOWER, 3, Some(1))],
            ..SitePolicy::default()
        },
    ] {
        let conflicts = impossible(on(&profile, &site), ConflictOrigin::SitePolicy);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    }
}

#[test]
fn characters_are_never_added_for_a_site() {
    let lowercase = password("length = 12\nlowercase = { min = 0 }");
    let missing = |set: &str| {
        [ConflictKind::MissingCharacters {
            set: set.to_owned(),
        }]
    };
    let site = |quotas, allowed: Option<&str>| SitePolicy {
        quotas,
        allowed: allowed.map(str::to_owned),
        ..SitePolicy::default()
    };
    let digit = site(vec![quota("digit", "0123456789", 1, None)], None);
    let conflicts = impossible(on(&lowercase, &digit), ConflictOrigin::ProfileVsSite);
    assert_eq!(conflicts, missing("digit"));

    // Excluded by hand rather than not chosen.
    let excluded = password("length = 12\n[rules]\nexclude = ['-', '_']");
    let dash = site(vec![quota("dash", "-_", 1, None)], None);
    let conflicts = impossible(on(&excluded, &dash), ConflictOrigin::ProfileVsSite);
    assert_eq!(conflicts, missing("dash"));

    let digits = password("length = 12\nlowercase = { min = 0 }\ndigits = { min = 1 }");
    let letters = site(Vec::new(), Some(LOWER));
    let conflicts = impossible(on(&digits, &letters), ConflictOrigin::ProfileVsSite);
    assert_eq!(conflicts, missing("digits"));

    let conflicts = impossible(
        on(&lowercase, &site(Vec::new(), Some("ABC"))),
        ConflictOrigin::ProfileVsSite,
    );
    assert_eq!(conflicts, [ConflictKind::EmptyAlphabet]);
}

#[test]
fn quotas_of_both_sides_that_exclude_each_other_are_proved_impossible() {
    // Without a maximum length, only the rules themselves can prove it.
    let profile = password("entropy = 60\nlowercase = { min = 0 }\nuppercase = { min = 3 }");
    let site = SitePolicy {
        quotas: vec![quota("upper", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 0, Some(2))],
        ..SitePolicy::default()
    };
    assert_eq!(
        impossible(on(&profile, &site), ConflictOrigin::ProfileVsSite),
        [ConflictKind::QuotaBounds {
            set: "upper".to_owned(),
            min: 0,
            max: Some(2),
        }]
    );
}

#[test]
fn several_rules_of_a_site_can_share_the_blame() {
    let profile = password("entropy = 60\nlowercase = { min = 0 }\ndigits = { min = 0 }");
    let site = SitePolicy {
        allowed: Some("0123456789".to_owned()),
        ..lengths(4, 13)
    };
    let (plan, reasons) = degraded(on(&profile, &site));
    assert_eq!(length(&plan), 13);
    let kinds: Vec<_> = reasons.into_iter().map(|reason| reason.kind).collect();
    // 60 bits need 19 digits, or fewer characters with the letters.
    assert_eq!(
        kinds,
        [
            ConflictKind::LengthRange {
                wanted_min: Some(19),
                wanted_max: Some(19),
                min: Some(4),
                max: Some(13),
            },
            ConflictKind::RestrictedCharacters { available: 10 },
        ]
    );
}

#[test]
fn maximums_on_every_character_bound_the_search() {
    let profile = password("entropy = 60\nlowercase = { min = 0 }\ndigits = { min = 0 }");
    let site = SitePolicy {
        quotas: vec![
            quota("lower", LOWER, 0, Some(4)),
            quota("digit", "0123456789", 0, Some(4)),
        ],
        ..SitePolicy::default()
    };
    let (plan, _) = degraded(on(&profile, &site));
    assert_eq!(length(&plan), 8);
}

struct Failing;

impl RngCore for Failing {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::from(std::num::NonZeroU32::MIN))
    }
}
impl CryptoRng for Failing {}

#[test]
fn nothing_is_generated_without_randomness() {
    let plan = ready(alone(&password("length = 20")));
    let error = generate(&plan, &mut Failing).unwrap_err();
    assert_eq!(error, GenerateError::Randomness);
}

#[test]
fn diagnostics_never_show_the_secret() {
    let profile = password(MULTILINGUAL);
    let plan = ready(alone(&profile));
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let secret = generate(&plan, &mut rng).unwrap();
    let site = SitePolicy {
        max_length: Some(4),
        ..SitePolicy::default()
    };
    let inspection = inspect(secret.as_str(), Some(&site));
    for shown in [
        format!("{secret:?}"),
        format!("{plan:?}"),
        format!("{inspection:?}"),
        format!("{:?} {}", GenerateError::Internal, GenerateError::Internal),
    ] {
        let start: String = secret.as_str().chars().take(4).collect();
        assert!(!shown.contains(&start), "{shown}");
    }
}

#[test]
fn many_profiles_generate_what_they_promise() {
    let site = SitePolicy {
        max_bytes: Some(40),
        max_consecutive: Some(1),
        quotas: vec![quota("vowel", "aeiou", 1, Some(3))],
        ..lengths(6, 30)
    };
    let mut rng = ChaCha20Rng::seed_from_u64(13);
    for requirements in [
        MULTILINGUAL,
        "length = 30",
        "length = 25\nlowercase = { min = 2 }\nkana = { min = 1, max = 6 }\n[sets]\nkana = ['ぁ-ゖ']",
    ] {
        let plan = ready(on(&password(requirements), &site));
        for _ in 0..200 {
            let secret = generate(&plan, &mut rng).unwrap();
            let inspection = inspect(secret.as_str(), Some(&site));
            assert_eq!(inspection.characters, length(&plan));
            assert!(
                inspection.nfc && inspection.violations.is_empty(),
                "{inspection:?}"
            );
        }
    }
}
