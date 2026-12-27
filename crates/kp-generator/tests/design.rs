//! The figures of `diseno-generador.md`.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

mod common;

use common::*;
use kryptopass_generator::rand_core::SeedableRng;
use kryptopass_generator::{
    AnalysisResult, ComputeBudget, ConflictKind, ConflictOrigin, SitePolicy, analyze, generate,
    parse_profile,
};
use rand_chacha::ChaCha20Rng;

#[test]
fn the_multilingual_profile_needs_fourteen_characters() {
    let profile = password(MULTILINGUAL);
    let plan = ready(alone(&profile));
    assert_eq!((length(&plan), bits(&plan).as_str()), (14, "86.55"));
    let plan = ready(on(&profile, &lengths(8, 16)));
    assert_eq!((length(&plan), bits(&plan).as_str()), (14, "86.55"));

    // 79.97 rounds to 80, but the exact count does not reach it.
    let (plan, reasons) = degraded(on(&profile, &lengths(8, 13)));
    assert_eq!((length(&plan), bits(&plan).as_str()), (13, "79.97"));
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0].origin, ConflictOrigin::ProfileVsSite);
    assert_eq!(
        reasons[0].kind,
        ConflictKind::LengthRange {
            wanted_min: Some(14),
            wanted_max: Some(14),
            min: Some(8),
            max: Some(13),
        }
    );
}

#[test]
fn quotas_that_do_not_fit_blame_the_site_that_sets_them() {
    let site = SitePolicy {
        max_length: Some(6),
        quotas: vec![
            quota("lower", "abcdefghijklmnopqrstuvwxyz", 2, None),
            quota("upper", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 2, None),
            quota("digit", "0123456789", 2, None),
            quota("special", "-_.!", 2, None),
        ],
        ..SitePolicy::default()
    };
    let conflicts = impossible(
        on(&password(MULTILINGUAL), &site),
        ConflictOrigin::SitePolicy,
    );
    assert_eq!(
        conflicts[0],
        ConflictKind::QuotasExceedLength {
            needed: 8,
            available: 6
        }
    );
    assert_eq!(conflicts.len(), 5, "{conflicts:?}");
}

#[test]
fn the_kana_profile_is_the_same_by_blocks_ranges_or_category() {
    let sets = [
        r#"[sets.kana]
        include = ["block:Hiragana", "block:Katakana"]
        exclude = ["U+3040", "U+3097-U+309F", "゠", "・", "ー", "U+30FD-U+30FF"]"#,
        r#"[sets]
        kana = ["U+3041-U+3096", "U+30A1-U+30FA"]"#,
        r#"[sets.kana]
        include = ["block:Hiragana", "block:Katakana"]
        keep = ["gc:Lo"]
        exclude = ["ゟ", "ヿ"]"#,
    ];
    for set in sets {
        let profile = password(&format!(
            "length = 20\nkana = {{ min = 1 }}\ndigits = {{ min = 2 }}\n{set}\n\
             [rules]\nexclude = ['0', '1']\navoid-confusables = false\nmax-consecutive = 2"
        ));
        assert_eq!(bits(&ready(alone(&profile))), "148.25");
        // 184 characters in all, so one position has that many options.
        let free = password(&format!(
            "length = 1\nkana = {{ min = 0 }}\ndigits = {{ min = 0 }}\n{set}\n\
             [rules]\nexclude = ['0', '1']\navoid-confusables = false"
        ));
        let expected = format!("{:.2}", 184_f64.log2());
        assert_eq!(bits(&ready(alone(&free))), expected);
    }
}

#[test]
fn the_compared_profiles_have_their_bits_and_lengths() {
    let kana = ", 'U+3041-U+3096', 'U+30A1-U+30FA'";
    let ascii = "'set:lowercase', 'set:uppercase', 'set:digits', 'set:symbols'";
    for (alphabet, expected, shortest) in [
        (
            "'set:lowercase', 'set:uppercase', 'set:digits'".to_owned(),
            "119.08",
            22,
        ),
        (ascii.to_owned(), "131.09", 20),
        (format!("{ascii}, 'lang:es'"), "135.10", 19),
        (format!("{ascii}{kana}"), "161.54", 16),
    ] {
        let profile = |goal: &str| {
            password(&format!(
                "{goal}\nalphabet = {{ min = 0 }}\n[sets]\nalphabet = [{alphabet}]\n\
                 [rules]\navoid-confusables = false"
            ))
        };
        assert_eq!(bits(&ready(alone(&profile("length = 20")))), expected);
        assert_eq!(length(&ready(alone(&profile("entropy = 128")))), shortest);
    }
}

#[test]
fn default_and_simple_profiles_match() {
    let with_letters = "length = 20\nall = { min = 0 }\nextras = { min = 1 }\n[sets]\n\
        all = ['U+0021-U+007E', 'lang:es']\nextras = ['lang:es']\n\
        [rules]\navoid-confusables = false";
    let digits =
        |goal: &str| format!("{goal}\ndigits = {{ min = 0 }}\n[rules]\navoid-confusables = false");
    let enye = "length = 20\nuppercase = { min = 0 }\nenye = { min = 1 }\n[sets]\n\
        enye = ['Ñ']\n[rules]\navoid-confusables = false";
    for (requirements, expected_length, expected) in [
        ("length = 20", 20, "129.51"),
        (with_letters, 20, "135.01"),
        (&digits("length = 24"), 24, "79.73"),
        (&digits("entropy = 80"), 25, "83.05"),
        (enye, 20, "94.18"),
    ] {
        let plan = ready(alone(&password(requirements)));
        assert_eq!(
            (length(&plan), bits(&plan).as_str()),
            (expected_length, expected),
            "{requirements}"
        );
    }
    let pin = parse_profile("version = '0.1.0'\ntype = 'pin'\n[requirements]\nlength = 6").unwrap();
    assert_eq!(bits(&ready(alone(&pin))), "19.93");
}

#[test]
fn a_set_can_require_alternatives_or_overlap_another() {
    let overlapping = password(
        "length = 3\nletters = { min = 3 }\nuppercase = { min = 2 }\n[sets]\n\
         letters = ['a-z', 'A-Z']\n[rules]\navoid-confusables = false",
    );
    // Two or three uppercase letters: 3 · 26³ + 26³.
    let expected = format!("{:.2}", (4.0 * 26_f64.powi(3)).log2());
    assert_eq!(bits(&ready(alone(&overlapping))), expected);
}

#[test]
fn a_limit_in_bytes_makes_shorter_passwords_the_best_alternative() {
    let small = "[sets]\nall = ['añア']";
    let site = SitePolicy {
        max_bytes: Some(4),
        ..lengths(2, 4)
    };
    let entropy = password(&format!("entropy = 3\nall = {{ min = 0 }}\n{small}"));
    let (plan, _) = degraded(on(&entropy, &site));
    assert_eq!((length(&plan), bits(&plan).as_str()), (2, "2.58"));

    let four = password(&format!("length = 4\nall = {{ min = 0 }}\n{small}"));
    let plan = ready(on(&four, &site));
    assert!(plan.is_single_outcome());
    assert_eq!(plan.entropy_bits(), 0.0);
    let mut rng = ChaCha20Rng::seed_from_u64(0);
    assert_eq!(generate(&plan, &mut rng).unwrap().as_str(), "aaaa");
}

#[test]
fn passphrases_have_eleven_bits_per_word() {
    let options = |words, number| {
        format!("lang = ['es']\nwords = {words}\naccents = false\nnumber = {number}")
    };
    for (words, number, expected) in [(6, false, "66.00"), (7, false, "77.00"), (6, true, "71.91")]
    {
        let plan = ready(alone(&passphrase(&options(words, number))));
        assert_eq!(bits(&plan), expected);
    }
}

#[test]
fn a_preference_that_fits_is_kept() {
    let profile = password("length = 20");
    assert_eq!(length(&ready(on(&profile, &lengths(8, 64)))), 20);
    let range = password("length = { min = 8, max = 12 }");
    assert_eq!(length(&ready(alone(&range))), 12);
    assert_eq!(length(&ready(on(&range, &lengths(4, 10)))), 10);
    // Out of reach, the closest one; and between two, the greater.
    let (plan, _) = degraded(on(&profile, &lengths(8, 16)));
    assert_eq!(length(&plan), 16);
    let (plan, _) = degraded(on(&profile, &lengths(24, 30)));
    assert_eq!(length(&plan), 24);
    let result = analyze(&profile, None, &ComputeBudget::default());
    assert!(matches!(result, AnalysisResult::Ready(_)));
}
