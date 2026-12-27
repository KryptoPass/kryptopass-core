//! Describing texts, and the rules in Apple's format.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

mod common;

use common::*;
use kryptopass_generator::apple::{RulesError, parse_rules};
use kryptopass_generator::{Coverage, SitePolicy, SiteViolation, inspect};

#[test]
fn texts_are_described_as_in_the_design() {
    for (text, characters, bytes, coverage, scripts) in [
        ("aZ7!", 4, 4, Coverage::Ascii, &["Latin"][..]),
        ("aÑ7!", 4, 5, Coverage::Latin1, &["Latin"]),
        (
            "aア7!",
            4,
            6,
            Coverage::BeyondLatin1,
            &["Katakana", "Latin"],
        ),
        (
            "aÑア7!",
            5,
            8,
            Coverage::BeyondLatin1,
            &["Katakana", "Latin"],
        ),
        ("", 0, 0, Coverage::Ascii, &[]),
    ] {
        let found = inspect(text, None);
        assert_eq!(
            (found.characters, found.utf8_bytes),
            (characters, bytes),
            "{text}"
        );
        assert_eq!(
            (found.coverage, &found.scripts[..]),
            (
                coverage,
                &scripts
                    .iter()
                    .map(|it| (*it).to_owned())
                    .collect::<Vec<_>>()[..]
            ),
            "{text}"
        );
        assert!(found.nfc && found.violations.is_empty());
    }
}

#[test]
fn every_broken_rule_is_listed() {
    let site = SitePolicy {
        max_bytes: Some(3),
        max_consecutive: Some(1),
        forbidden: "b".to_owned(),
        quotas: vec![
            quota("digit", "0123456789", 1, None),
            quota("a", "a", 0, Some(1)),
        ],
        ..lengths(5, 8)
    };
    assert_eq!(
        inspect("aabb", Some(&site)).violations,
        [
            SiteViolation::TooShort,
            SiteViolation::TooManyBytes,
            SiteViolation::ForbiddenCharacters,
            SiteViolation::Quota {
                id: "digit".to_owned()
            },
            SiteViolation::Quota { id: "a".to_owned() },
            SiteViolation::MaxConsecutive,
        ]
    );
    assert_eq!(
        inspect("123456789", Some(&site)).violations[0],
        SiteViolation::TooLong
    );
}

#[test]
fn bytes_are_limited_after_normalizing() {
    let site = SitePolicy {
        max_bytes: Some(2),
        ..SitePolicy::default()
    };
    let decomposed = inspect("n\u{303}", Some(&site));
    assert_eq!((decomposed.nfc, decomposed.utf8_bytes), (false, 3));
    assert!(decomposed.violations.is_empty());
}

#[test]
fn apple_rules_become_a_policy() {
    let policy = parse_rules(
        "minlength: 8; maxlength: 16; max-consecutive: 2; required: lower; \
         required: digit, [-_]; required: digit; required: digit; allowed: upper;",
    )
    .unwrap();
    assert_eq!((policy.min_length, policy.max_length), (Some(8), Some(16)));
    assert_eq!((policy.max_consecutive, policy.max_bytes), (Some(2), None));
    let quotas: Vec<_> = policy
        .quotas
        .iter()
        .map(|quota| {
            (
                quota.id.as_str(),
                quota.characters.as_str(),
                quota.min,
                quota.max,
            )
        })
        .collect();
    assert_eq!(
        quotas,
        [
            ("lower", "abcdefghijklmnopqrstuvwxyz", 1, None),
            ("digit, [-_]", "-0123456789_", 1, None),
            ("digit", "0123456789", 2, None),
        ]
    );
    let allowed = policy.allowed.unwrap();
    assert_eq!(allowed.chars().count(), 26 + 26 + 10 + 2);
    assert!(!allowed.contains('!'));
}

#[test]
fn apple_rules_keep_the_details_of_their_format() {
    let allowed = |rules: &str| parse_rules(rules).unwrap().allowed;
    let some = |characters: &str| Some(characters.to_owned());
    assert_eq!(allowed("allowed: [-b]]"), some("-]b"));
    assert_eq!(allowed("allowed: []]"), some("]"));
    assert_eq!(allowed("allowed: [a-c£]"), some("ac"));
    let printable: String = (' '..='~').collect();
    assert_eq!(allowed("minlength: 8"), Some(printable.clone()));
    assert_eq!(allowed(""), Some(printable));
    assert_eq!(allowed("required: Digit; allowed: unicode"), None);
    let special = parse_rules("required: special").unwrap().quotas;
    assert_eq!(special[0].characters.chars().count(), 33);
    // The stricter of two limits, and values that say nothing.
    let policy =
        parse_rules("minlength: 6; minlength: 8; maxlength: 20; maxlength: 12; max-consecutive: 0")
            .unwrap();
    assert_eq!((policy.min_length, policy.max_length), (Some(8), Some(12)));
    assert_eq!(policy.max_consecutive, None);
}

#[test]
fn apple_rules_that_are_not_understood_are_errors() {
    let error = |rules: &str| parse_rules(rules).unwrap_err();
    let name = |name: &str| name.to_owned();
    assert_eq!(
        error("max-sequential: 3"),
        RulesError::UnsupportedRule {
            name: name("max-sequential")
        }
    );
    assert_eq!(
        error("ALLOWED: lower"),
        RulesError::UnknownRule {
            name: name("ALLOWED")
        }
    );
    assert_eq!(
        error("required: letters"),
        RulesError::UnknownClass {
            name: name("letters")
        }
    );
    for (rules, position) in [
        ("minlength 8", 9),
        ("minlength: 8 9", 13),
        ("maxlength: 99999999999", 11),
        ("allowed: [abc", 13),
        ("allowed: lower,", 15),
        ("allowed: [ab]c", 13),
        ("?", 0),
    ] {
        assert_eq!(error(rules), RulesError::Malformed { position }, "{rules}");
    }
}

#[test]
fn a_profile_can_follow_a_real_rule() {
    let policy = parse_rules(
        "minlength: 8; maxlength: 16; required: lower; required: upper; required: digit; required: [!#$%&*];",
    )
    .unwrap();
    let plan = ready(on(
        &password("length = 20"),
        &SitePolicy {
            max_length: Some(24),
            ..policy.clone()
        },
    ));
    assert_eq!(length(&plan), 20);
    let (plan, _) = degraded(on(&password("length = 20"), &policy));
    assert_eq!(length(&plan), 16);
}
