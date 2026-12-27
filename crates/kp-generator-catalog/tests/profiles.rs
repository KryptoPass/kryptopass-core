//! The profiles that come with the app, and those read from a directory.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use std::collections::BTreeSet;
use std::fs;

use kryptopass_generator::rand_core::SeedableRng;
use kryptopass_generator::{
    AnalysisResult, ComputeBudget, Plan, PlanSize, ProfileKind, analyze, generate,
};
use kryptopass_generator_catalog::{ProfileEntry, Profiles, RejectedReason};
use rand_chacha::ChaCha20Rng;

/// Those with letters of their own. English uses the universal profile.
const LANGUAGES: [&str; 10] = ["cs", "de", "es", "fr", "it", "ja", "ko", "pt", "ru", "zh"];

fn plan(entry: &ProfileEntry) -> Plan {
    match analyze(entry.profile(), None, &ComputeBudget::default()) {
        AnalysisResult::Ready(plan) => plan,
        other => panic!("{}: {other:?}", entry.id()),
    }
}

fn of_kind(kind: ProfileKind) -> Vec<&'static ProfileEntry> {
    let entries = Profiles::built_in().iter();
    entries
        .filter(|entry| entry.profile().kind() == kind)
        .collect()
}

fn ids<'a>(entries: impl IntoIterator<Item = &'a ProfileEntry>) -> Vec<&'a str> {
    entries.into_iter().map(ProfileEntry::id).collect()
}

#[test]
fn every_language_has_a_password_and_those_with_words_a_passphrase() {
    let named = |name: &str, languages: &[&str]| -> Vec<String> {
        languages.iter().map(|it| format!("{it}/{name}")).collect()
    };
    let of_languages = |kind| {
        let entries = of_kind(kind).into_iter();
        ids(entries.filter(|entry| entry.language().is_some()))
    };
    assert_eq!(
        of_languages(ProfileKind::Password),
        named("password", &LANGUAGES)
    );
    assert_eq!(
        of_languages(ProfileKind::Passphrase),
        named("passphrase", &["cs", "en", "es", "fr", "it", "pt"])
    );
    let for_any = Profiles::built_in().iter();
    let for_any = for_any.filter(|entry| entry.language().is_none());
    assert_eq!(ids(for_any), ["password", "pin"]);
    for entry in Profiles::built_in().iter() {
        assert!(entry.profile().name().is_some(), "{}", entry.id());
    }
}

#[test]
fn every_profile_is_strong_on_its_own() {
    for entry in Profiles::built_in().iter() {
        let plan = plan(entry);
        let (size, bits) = match entry.profile().kind() {
            ProfileKind::Passphrase => (PlanSize::Words(6), 71.0),
            ProfileKind::Password => (PlanSize::Characters(20), 120.0),
            ProfileKind::Pin => (PlanSize::Characters(6), 19.9),
        };
        assert_eq!(plan.size(), size, "{}", entry.id());
        assert!(plan.entropy_bits() > bits, "{}: {plan:?}", entry.id());
    }
}

/// What a profile lists in its own sets, without the selectors.
fn listed(entry: &ProfileEntry) -> BTreeSet<char> {
    let file: toml::Table = entry.toml().parse().unwrap();
    let sets = file["sets"].as_table().unwrap().values();
    sets.flat_map(|set| set.as_array().unwrap())
        .map(|selector| selector.as_str().unwrap())
        .filter(|selector| !selector.starts_with("lang:"))
        .flat_map(str::chars)
        .collect()
}

#[test]
fn no_character_is_listed_in_vain() {
    let ascii: BTreeSet<char> = ('0'..='9')
        .chain('A'..='Z')
        .chain('a'..='z')
        .filter(|character| !"01IOl".contains(*character))
        .collect();
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for entry in of_kind(ProfileKind::Password) {
        let expected: BTreeSet<char> = listed(entry).union(&ascii).copied().collect();
        let plan = plan(entry);
        // Enough for a character to be missing by chance once in e²⁰ times.
        let samples = expected.len() * 25 / 20;
        let seen: BTreeSet<char> = (0..samples)
            .flat_map(|_| {
                let secret = generate(&plan, &mut rng).unwrap();
                secret.as_str().chars().collect::<Vec<_>>()
            })
            .collect();
        // Two that look alike would leave each other out.
        let missing: String = expected.difference(&seen).collect();
        assert_eq!(missing, "", "{}", entry.id());
    }
}

#[test]
fn a_locale_finds_its_language() {
    let profiles = Profiles::built_in();
    let spanish = ["es/passphrase", "es/password"];
    for locale in ["es", "es-VE", "es_ES.UTF-8", "ES", "es@euro"] {
        assert_eq!(ids(profiles.for_locale(locale)), spanish, "{locale}");
    }
    for locale in ["", "C", "e", "est", "tlh"] {
        assert_eq!(profiles.for_locale(locale).count(), 0, "{locale}");
    }
}

#[test]
fn a_directory_adds_and_replaces_profiles() {
    let directory = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = directory.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let password = |goal: &str| {
        format!("version = '0.1.0'\ntype = 'password'\nname = 'Mine'\n[requirements]\n{goal}")
    };
    write("bank.toml", &password("length = 8"));
    write("es/password.toml", &password("length = 30"));
    write("es/wrong.toml", &password("lenght = 30"));
    write("es/notes.txt", "not a profile");
    write("es/deeper/other.toml", &password("length = 9"));
    fs::write(directory.path().join("es/binary.toml"), [0xFF]).unwrap();

    let mut profiles = Profiles::built_in().clone();
    let before = profiles.iter().count();
    let rejected = profiles.load(directory.path()).unwrap();

    assert_eq!(profiles.iter().count(), before + 1);
    assert_eq!(profiles.get("bank").unwrap().language(), None);
    let replaced = profiles.get("es/password").unwrap();
    assert_eq!(replaced.profile().name(), Some("Mine"));
    assert_eq!(replaced.toml(), password("length = 30"));
    assert_eq!(plan(replaced).size(), PlanSize::Characters(30));

    let [binary, wrong] = &rejected[..] else {
        panic!("{rejected:?}");
    };
    assert!(binary.path.ends_with("es/binary.toml"));
    assert!(matches!(binary.reason, RejectedReason::Read(_)));
    assert!(wrong.path.ends_with("es/wrong.toml"));
    assert!(matches!(wrong.reason, RejectedReason::Profile(_)));

    assert!(profiles.load(&directory.path().join("missing")).is_err());
}
