//! Passphrases: spelling, separators and sites.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

mod common;

use common::*;
use kryptopass_generator::rand_core::SeedableRng;
use kryptopass_generator::{
    AnalysisResult, BudgetLimit, ComputeBudget, ConflictKind, ConflictOrigin, ParseErrorKind,
    PlanSize, Profile, ProfileKind, SitePolicy, analyze, generate, inspect, parse_profile,
};
use rand_chacha::ChaCha20Rng;

const SPANISH: &str = include_str!("../data/words/es.txt");

fn samples(profile: &Profile, site: &SitePolicy, count: usize) -> Vec<String> {
    let plan = ready(on(profile, site));
    let mut rng = ChaCha20Rng::seed_from_u64(17);
    (0..count)
        .map(|_| generate(&plan, &mut rng).unwrap().as_str().to_owned())
        .collect()
}

fn refused(options: &str) -> ParseErrorKind {
    let toml = format!("version = '0.1.0'\ntype = 'passphrase'\nwords = 4\n{options}");
    parse_profile(&toml).unwrap_err().kind
}

#[test]
fn removing_accents_keeps_enye() {
    let profile = passphrase("lang = ['es']\nwords = 200\naccents = false");
    let words: Vec<String> = samples(&profile, &SitePolicy::default(), 30)
        .iter()
        .flat_map(|phrase| phrase.split('-').map(str::to_owned).collect::<Vec<_>>())
        .collect();
    assert!(words.iter().any(|word| word.contains('ñ')));
    assert!(
        !words
            .iter()
            .any(|word| word.contains(['á', 'é', 'í', 'ó', 'ú', 'ü']))
    );
    // Every `ñ` of the list is still there: `año`, never `ano`.
    for word in SPANISH.lines().filter(|word| word.contains('ñ')) {
        assert!(!words.contains(&word.replace('ñ', "n")), "{word}");
    }
}

#[test]
fn the_style_is_applied_to_every_word() {
    let profile =
        passphrase("lang = ['es']\nwords = 5\nseparator = ' · '\ncapitalize = true\nnumber = true");
    for phrase in samples(&profile, &SitePolicy::default(), 100) {
        let words: Vec<&str> = phrase.split(" · ").collect();
        assert_eq!(words.len(), 5);
        assert!(
            words
                .iter()
                .all(|word| word.starts_with(char::is_uppercase)),
            "{phrase}"
        );
        let digits = phrase.chars().filter(char::is_ascii_digit).count();
        assert_eq!(digits, 1, "{phrase}");
        assert!(
            words
                .iter()
                .any(|word| word.ends_with(|it: char| it.is_ascii_digit()))
        );
    }
}

#[test]
fn lists_join_without_counting_a_word_twice() {
    let bits =
        |lang: &str| ready(alone(&passphrase(&format!("lang = {lang}\nwords = 1")))).entropy_bits();
    assert_eq!(bits("['es']"), 11.0);
    assert_eq!(bits("['es', 'es']"), 11.0);
    let both = bits("['en', 'fr']");
    assert!(both > 11.9 && both < 12.0, "{both}");
}

#[test]
fn separators_that_do_not_tell_words_apart_are_refused() {
    use ParseErrorKind::*;
    // `kk` is in no English word, yet win·know and wink·now would be the same.
    assert_eq!(
        refused("lang = ['en']\nseparator = 'kk'"),
        AmbiguousSeparator
    );
    assert_eq!(
        refused("lang = ['en']\nseparator = 'a'"),
        AmbiguousSeparator
    );
    for digit in ["1", "-1", "1-"] {
        let options = format!("lang = ['en']\nseparator = '{digit}'");
        assert_eq!(
            refused(&format!("{options}\nnumber = true")),
            AmbiguousSeparator
        );
        parse_profile(&format!(
            "version = '0.1.0'\ntype = 'passphrase'\nwords = 4\n{options}"
        ))
        .unwrap();
    }
    // `sea` + `1` + `a1a` has the separator before its end.
    assert_eq!(
        refused("lang = ['en']\nseparator = 'a1a'\nnumber = true"),
        AmbiguousSeparator
    );
    assert_eq!(refused("lang = ['en']\nseparator = ''"), EmptySeparator);
    assert_eq!(
        refused("lang = ['en']\nseparator = \"\\u0301\""),
        UnstableCharacter { code_point: 0x301 }
    );
    assert_eq!(
        refused("lang = ['en']\nseparator = \"\\t\""),
        ForbiddenCharacter { code_point: 9 }
    );
}

#[test]
fn languages_without_a_list_are_told_apart_from_unknown_ones() {
    assert_eq!(
        refused("lang = ['ja']"),
        ParseErrorKind::DictionaryUnavailable
    );
    assert_eq!(refused("lang = ['de']"), ParseErrorKind::UnknownLanguage);
    assert_eq!(refused("lang = []"), ParseErrorKind::EmptyList);
}

#[test]
fn only_passphrases_that_fit_are_counted() {
    let profile = passphrase("lang = ['es']\nwords = 6");
    // 83.1 % of them, by an independent count.
    let plan = ready(on(&profile, &lengths(1, 40)));
    let share = (plan.entropy_bits() - 66.0).exp2();
    assert!((share - 0.831).abs() < 0.0006, "{share}");
    assert_eq!(plan.size(), PlanSize::Words(6));
    let site = SitePolicy {
        max_bytes: Some(39),
        ..lengths(30, 40)
    };
    for phrase in samples(&profile, &site, 300) {
        assert!((30..=40).contains(&phrase.chars().count()) && phrase.len() <= 39);
        assert_eq!(phrase.split('-').count(), 6);
    }
}

/// The conflicts after the one that suggests another mode.
fn mismatch(profile: &Profile, site: &SitePolicy) -> Vec<ConflictKind> {
    let mut kinds = impossible(on(profile, site), ConflictOrigin::ProfileVsSite);
    let mode = ConflictKind::ModeMismatch {
        kind: ProfileKind::Passphrase,
    };
    assert_eq!(kinds.remove(0), mode);
    kinds
}

#[test]
fn a_site_no_passphrase_can_follow_suggests_another_mode() {
    let profile = passphrase("lang = ['en']\nwords = 6");
    assert_eq!(
        mismatch(&profile, &lengths(8, 16)),
        [ConflictKind::LengthRange {
            wanted_min: Some(23),
            wanted_max: Some(53),
            min: Some(8),
            max: Some(16),
        }]
    );
    let bytes = SitePolicy {
        max_bytes: Some(20),
        ..SitePolicy::default()
    };
    assert_eq!(
        mismatch(&profile, &bytes),
        [ConflictKind::MaxBytes { limit: 20 }]
    );

    let letters: String = ('a'..='z').collect();
    let no_hyphen = SitePolicy {
        allowed: Some(letters.clone()),
        ..SitePolicy::default()
    };
    assert!(matches!(
        mismatch(&profile, &no_hyphen)[..],
        [ConflictKind::RestrictedCharacters { available: 26 }]
    ));
    let needs = |quota| SitePolicy {
        quotas: vec![quota],
        ..SitePolicy::default()
    };
    let digit = quota("digit", "0123456789", 1, None);
    let bounds = ConflictKind::QuotaBounds {
        set: "digit".to_owned(),
        min: 1,
        max: None,
    };
    assert_eq!(mismatch(&profile, &needs(digit.clone())), [bounds]);
    // With its own options, the same site is fine.
    let numbered = passphrase("lang = ['en']\nwords = 6\nnumber = true");
    ready(on(&numbered, &needs(digit)));
    ready(on(&profile, &needs(quota("lower", &letters, 18, None))));
    ready(on(&profile, &needs(quota("dash", "-", 5, Some(5)))));
    assert_eq!(
        mismatch(&profile, &needs(quota("dash", "-", 0, Some(4)))).len(),
        1
    );
}

#[test]
fn repeated_characters_are_checked_across_words() {
    let consecutive = |limit| SitePolicy {
        max_consecutive: Some(limit),
        ..SitePolicy::default()
    };
    let hyphens = passphrase("lang = ['en']\nwords = 4");
    assert_eq!(
        mismatch(&hyphens, &consecutive(1)),
        [ConflictKind::MaxConsecutive { limit: 1 }]
    );
    for phrase in samples(&hyphens, &consecutive(2), 200) {
        assert!(
            inspect(&phrase, Some(&consecutive(2)))
                .violations
                .is_empty()
        );
    }
    let long = passphrase("lang = ['en']\nwords = 4\nseparator = '---'");
    assert_eq!(mismatch(&long, &consecutive(2)).len(), 1);
    ready(on(&long, &consecutive(3)));
}

#[test]
fn a_contradictory_site_is_not_a_reason_to_change_of_mode() {
    let profile = passphrase("lang = ['en']\nwords = 6");
    let conflicts = impossible(on(&profile, &lengths(10, 8)), ConflictOrigin::SitePolicy);
    assert!(matches!(conflicts[..], [ConflictKind::LengthRange { .. }]));
}

#[test]
fn too_many_words_exceed_the_budget() {
    let profile = passphrase("lang = ['en']\nwords = 257");
    let result = analyze(&profile, None, &ComputeBudget::default());
    assert!(matches!(
        result,
        AnalysisResult::BudgetExceeded(BudgetLimit::Length)
    ));
}
