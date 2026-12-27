//! What the apps ask for: a profile with changes, on a page.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use std::num::NonZeroU32;

use kryptopass_generator::apple::parse_rules;
use kryptopass_generator::rand_core::SeedableRng;
use kryptopass_generator::{AnalysisResult, CharacterClass, PlanSize, Strength, generate};
use kryptopass_generator_catalog::{Analysis, Profiles, Request, Sites, UnknownProfile};
use rand_chacha::ChaCha20Rng;

fn request(profile: &str) -> Request {
    Request {
        profile: profile.to_owned(),
        ..Request::default()
    }
}

fn analyze(request: &Request) -> Analysis<'static> {
    request
        .analyze(Profiles::built_in(), Sites::built_in())
        .unwrap()
}

/// Enough samples for a class that is still there to show up.
fn samples(request: &Request) -> Vec<String> {
    let analysis = analyze(request);
    let AnalysisResult::Ready(plan) = analysis.result else {
        panic!("{request:?}: {analysis:?}");
    };
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    (0..200)
        .map(|_| generate(&plan, &mut rng).unwrap().as_str().to_owned())
        .collect()
}

#[test]
fn a_size_replaces_the_one_of_the_profile() {
    let sized = |profile: &str, size: u32| {
        let request = Request {
            size: NonZeroU32::new(size),
            ..request(profile)
        };
        let AnalysisResult::Ready(plan) = analyze(&request).result else {
            panic!("{request:?}");
        };
        plan.size()
    };
    assert_eq!(sized("password", 40), PlanSize::Characters(40));
    assert_eq!(sized("es/passphrase", 4), PlanSize::Words(4));
    assert_eq!(sized("pin", 8), PlanSize::Characters(8));
}

#[test]
fn a_class_that_is_left_out_never_appears_in_any_alphabet() {
    let has = |character: char, class: CharacterClass| match class {
        CharacterClass::Lowercase => character.is_lowercase(),
        CharacterClass::Uppercase => character.is_uppercase(),
        CharacterClass::Digits => character.is_numeric(),
        CharacterClass::Symbols => !character.is_alphanumeric(),
    };
    let classes = [
        CharacterClass::Lowercase,
        CharacterClass::Uppercase,
        CharacterClass::Digits,
        CharacterClass::Symbols,
    ];
    for profile in ["password", "es/password", "ru/password", "ja/password"] {
        for class in classes {
            let all = samples(&request(profile)).concat();
            assert!(all.chars().any(|it| has(it, class)), "{profile} {class:?}");
            let without = Request {
                without: vec![class],
                ..request(profile)
            };
            let left = samples(&without).concat();
            assert!(
                !left.chars().any(|it| has(it, class)),
                "{profile} {class:?}: {left}"
            );
        }
    }
}

#[test]
fn excluded_characters_never_appear() {
    let request = Request {
        excluded: "abcñ7!".to_owned(),
        ..request("es/password")
    };
    let all = samples(&request).concat();
    assert!(!all.contains(['a', 'b', 'c', 'ñ', '7', '!']));
}

#[test]
fn leaving_everything_out_is_impossible() {
    let request = Request {
        without: vec![
            CharacterClass::Lowercase,
            CharacterClass::Uppercase,
            CharacterClass::Digits,
            CharacterClass::Symbols,
        ],
        ..request("password")
    };
    let AnalysisResult::Impossible(conflicts) = analyze(&request).result else {
        panic!("generated from nothing");
    };
    assert_eq!(conflicts[0].kind.code(), "empty-alphabet");
}

#[test]
fn the_page_can_be_a_saved_address_or_a_host() {
    let site = |address: &str| {
        let request = Request {
            address: Some(address.to_owned()),
            ..request("password")
        };
        analyze(&request).site
    };
    for address in [
        "hertz.com",
        "login.hertz.com",
        "https://login.hertz.com:443/sign-in?next=%2F",
        " HERTZ.com/ ",
    ] {
        assert_eq!(site(address), Some("hertz.com"), "{address}");
    }
    for address in ["", "example.org", "not an address", "https://"] {
        assert_eq!(site(address), None, "{address}");
    }
}

fn declared(profile: &str, address: &str, rules: &str) -> Request {
    Request {
        address: Some(address.to_owned()),
        rules: Some(parse_rules(rules).unwrap()),
        ..request(profile)
    }
}

#[test]
fn the_page_can_declare_its_rules_but_the_catalog_wins() {
    let size = |address: &str| {
        let request = declared("password", address, "minlength: 40; maxlength: 40;");
        match analyze(&request).result {
            AnalysisResult::Ready(plan)
            | AnalysisResult::Degraded {
                alternative: plan, ..
            } => plan.size(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(size("example.org"), PlanSize::Characters(40));
    assert_ne!(size("hertz.com"), PlanSize::Characters(40));
}

#[test]
fn a_page_that_only_takes_a_short_password_has_to_be_accepted() {
    let request = declared("password", "example.org", "maxlength: 4;");
    let AnalysisResult::Degraded {
        alternative,
        reasons,
        ..
    } = analyze(&request).result
    else {
        panic!("offered as if it were what the profile asks for");
    };
    assert_eq!(alternative.size(), PlanSize::Characters(4));
    assert_eq!(alternative.strength(), Some(Strength::Weak));
    assert_eq!(reasons[0].kind.code(), "length-range");
}

/// What a browser knows from `maxlength` says nothing about the letters.
#[test]
fn a_page_that_only_declares_lengths_can_allow_every_letter() {
    let rules = "minlength: 8; maxlength: 64; allowed: unicode;";
    assert!(
        samples(&declared("es/password", "example.org", rules))
            .concat()
            .contains('ñ')
    );
    samples(&declared("es/passphrase", "example.org", rules));
}

#[test]
fn passphrases_adapt_to_what_a_page_takes() {
    let google = "minlength: 8; required: lower, upper; required: digit; required: [!#$%&()*.@^];";
    let separators = |rules: &str| {
        let phrases = samples(&declared("es/passphrase", "example.org", rules));
        assert!(phrases.concat().is_ascii(), "{rules}");
        let all = phrases.concat();
        all.chars()
            .filter(char::is_ascii_punctuation)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(separators(google), ['.'].into());
    assert_eq!(separators("allowed: ascii-printable;"), ['-'].into());
    // Without any symbol, a digit goes between the words.
    assert_eq!(
        separators("allowed: lower, upper, digit; required: digit;"),
        [].into()
    );
    // The usual ones, where nothing is known.
    assert!(!samples(&request("es/passphrase")).concat().is_ascii());
}

#[test]
fn a_page_where_no_passphrase_fits_says_that_it_is_the_length() {
    let rules = "minlength: 10; maxlength: 20; required: upper; required: digit; \
        required: [!#$%@]; allowed: unicode;";
    let mut request = declared("es/passphrase", "example.org", rules);
    if let Some(rules) = &mut request.rules {
        rules.forbidden = " \"&'()*+,-./:;<=>?[\\]^_`{|}~¡¿§№₩«»、。《》「」".into();
    }
    let AnalysisResult::Impossible(conflicts) = analyze(&request).result else {
        panic!("six words in twenty characters");
    };
    let codes: Vec<_> = conflicts.iter().map(|it| it.kind.code()).collect();
    assert_eq!(codes, ["mode-mismatch", "length-range"]);
    // With fewer words it does.
    request.size = NonZeroU32::new(3);
    assert!(samples(&request).iter().all(|it| it.chars().count() <= 20));
}

/// `Época` has no capital from A to Z.
#[test]
fn a_page_that_asks_for_a_capital_gets_one_in_every_passphrase() {
    let rules = "required: upper; allowed: unicode;";
    for profile in ["cs", "es", "fr", "pt"] {
        let request = declared(&format!("{profile}/passphrase"), "example.org", rules);
        for phrase in samples(&request) {
            assert!(
                phrase.contains(|it: char| it.is_ascii_uppercase()),
                "{phrase}"
            );
        }
    }
}

/// Otherwise it could not be written again without asking.
#[test]
fn an_adapted_passphrase_is_as_strong() {
    for profile in ["cs", "en", "es", "fr", "it", "pt"] {
        for rules in ["allowed: ascii-printable;", "allowed: lower, upper, digit;"] {
            let request = declared(&format!("{profile}/passphrase"), "example.org", rules);
            let AnalysisResult::Ready(plan) = analyze(&request).result else {
                panic!("{profile}: {rules}");
            };
            assert!(
                matches!(
                    plan.strength(),
                    Some(Strength::Strong | Strength::VeryStrong)
                ),
                "{profile}: {rules}: {}",
                plan.entropy_bits()
            );
        }
    }
}

#[test]
fn an_unknown_profile_is_an_error() {
    let result = request("tlh/password").analyze(Profiles::built_in(), Sites::built_in());
    assert_eq!(result.unwrap_err(), UnknownProfile);
}

#[test]
fn the_letters_of_a_language_go_in_against_the_rules_if_the_person_wants() {
    let rules = "minlength: 10; maxlength: 18; required: digit; allowed: ascii-printable;";
    let foreign = |request: &Request| !samples(request).concat().is_ascii();
    for profile in ["zh/password", "es/password"] {
        let entry = Profiles::built_in().get(profile).unwrap();
        assert!(entry.loses_letters(&parse_rules(rules).unwrap()));
        assert!(!entry.loses_letters(&parse_rules("allowed: unicode;").unwrap()));
        let followed = declared(profile, "example.org", rules);
        assert!(!foreign(&followed), "{profile}");
        let wanted = Request {
            own_letters: true,
            ..followed
        };
        assert!(foreign(&wanted), "{profile}");
    }
    let universal = Profiles::built_in().get("password").unwrap();
    assert!(!universal.loses_letters(&parse_rules(rules).unwrap()));
}
