//! What the TOML format accepts and refuses, and where it says the error is.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

mod common;

use common::*;
use kryptopass_generator::{Goal, ParseErrorKind, ProfileKind, parse_profile};

const HEAD: &str = "version = '0.1.0'\ntype = 'password'\n";

fn error(toml: &str) -> (ParseErrorKind, String) {
    let error = parse_profile(toml).unwrap_err();
    (error.kind, error.path)
}

/// The error of a password profile with these requirements and tables.
fn refused(requirements: &str) -> (ParseErrorKind, String) {
    error(&format!("{HEAD}[requirements]\n{requirements}"))
}

#[test]
fn a_profile_says_its_name_kind_and_goal() {
    let profile = parse_profile(&format!(
        "{HEAD}name = 'Cuenta'\n[requirements]\nlength = {{ min = 8, max = 12 }}"
    ))
    .unwrap();
    assert_eq!(profile.name(), Some("Cuenta"));
    assert_eq!(profile.kind(), ProfileKind::Password);
    assert_eq!(profile.goal(), Goal::Length { min: 8, max: 12 });
    assert_eq!(password("entropy = 80").goal(), Goal::Entropy { bits: 80 });
    let phrase = passphrase("lang = ['es']\nwords = 6");
    assert_eq!(phrase.goal(), Goal::Words { count: 6 });
}

#[test]
fn errors_point_at_their_place() {
    let toml = format!(
        "{HEAD}[requirements]\nlength = 20\nkana = {{ min = 1 }}\n[sets]\nkana = ['ぁ-ゖ', 'zz:x']"
    );
    let error = parse_profile(&toml).unwrap_err();
    assert_eq!(error.path, "sets.kana[1]");
    assert_eq!((error.line, error.column), (Some(7), Some(16)));
    let syntax = parse_profile("version = \n").unwrap_err();
    assert!(matches!(syntax.kind, ParseErrorKind::Syntax { .. }));
    assert_eq!(syntax.line, Some(1));
}

#[test]
fn the_root_is_strict() {
    use ParseErrorKind::*;
    for (toml, kind, path) in [
        ("type = 'pin'", MissingKey, "version"),
        (
            "version = '0.2.0'\ntype = 'pin'",
            UnsupportedVersion,
            "version",
        ),
        ("version = 1\ntype = 'pin'", WrongType, "version"),
        ("version = '0.1.0'\ntype = 'Pin'", UnknownType, "type"),
        (
            "version = '0.1.0'\ntype = 'pin'",
            MissingKey,
            "requirements",
        ),
        (
            "version = '0.1.0'\ntype = 'password'\nname = ' \u{200B}'",
            EmptyName,
            "name",
        ),
        (
            "version = '0.1.0'\ntype = 'password'\nwords = 6\n[requirements]\nlength = 8",
            UnknownKey,
            "words",
        ),
        (
            "version = '0.1.0'\ntype = 'pin'\n[sets]\na = ['a']\n[requirements]\nlength = 8",
            UnknownKey,
            "sets",
        ),
        (
            "version = '0.1.0'\ntype = 'pin'\n[requirements]\nentropy = 8",
            MissingKey,
            "requirements.length",
        ),
        (
            "version = '0.1.0'\ntype = 'pin'\n[requirements]\nlength = 8\ndigits = 1",
            UnknownKey,
            "requirements.digits",
        ),
        (
            "version = '0.1.0'\ntype = 'pin'\n[requirements]\nlength = 8\n[rules]\nexclude = ['0']",
            UnknownKey,
            "rules.exclude",
        ),
        (
            "version = '0.1.0'\ntype = 'passphrase'\nlang = ['es']\nwords = 6\n[rules]",
            UnknownKey,
            "rules",
        ),
    ] {
        assert_eq!(error(toml), (kind, path.to_owned()), "{toml}");
    }
    let duplicated = error(&format!("{HEAD}[requirements]\nlength = 8\nlength = 9"));
    assert!(matches!(duplicated.0, Syntax { .. }));
}

#[test]
fn requirements_are_strict() {
    use ParseErrorKind::*;
    for (requirements, kind, path) in [
        ("length = 8\nentropy = 80", TwoGoals, "requirements.entropy"),
        ("digits = 1", MissingKey, "requirements.length"),
        ("length = 0", NumberOutOfRange, "requirements.length"),
        ("length = -1", NumberOutOfRange, "requirements.length"),
        (
            "length = 99999999999",
            NumberOutOfRange,
            "requirements.length",
        ),
        ("length = '8'", WrongType, "requirements.length"),
        ("length = 8.0", WrongType, "requirements.length"),
        (
            "length = { min = 8 }",
            MissingKey,
            "requirements.length.max",
        ),
        (
            "length = { min = 9, max = 8 }",
            DescendingRange,
            "requirements.length",
        ),
        ("length = 8\ndigits = {}", EmptyQuota, "requirements.digits"),
        (
            "length = 8\ndigits = { min = 3, max = 2 }",
            DescendingRange,
            "requirements.digits",
        ),
        (
            "length = 8\ndigits = { most = 2 }",
            UnknownKey,
            "requirements.digits.most",
        ),
        (
            "entropy = 80\ndigits = 2",
            QuotaNeedsLength,
            "requirements.digits",
        ),
        (
            "entropy = 80\ndigits = { max = 2 }",
            QuotaNeedsLength,
            "requirements.digits",
        ),
    ] {
        assert_eq!(
            refused(requirements),
            (kind, path.to_owned()),
            "{requirements}"
        );
    }
    let unknown = UnknownSet {
        name: "kana".to_owned(),
    };
    assert_eq!(refused("length = 8\nkana = 1").0, unknown);
}

#[test]
fn sets_are_strict() {
    use ParseErrorKind::*;
    for (sets, kind, path) in [
        ("length = ['a']", InvalidSetName, "sets.length"),
        ("digits = ['a']", InvalidSetName, "sets.digits"),
        ("Kana = ['a']", InvalidSetName, "sets.Kana"),
        ("a = []", EmptyList, "sets.a"),
        ("a = ['']", EmptySelector, "sets.a[0]"),
        ("a = ['text:']", EmptySelector, "sets.a[0]"),
        ("a = [1]", WrongType, "sets.a[0]"),
        ("a = { exclude = ['a'] }", MissingKey, "sets.a.include"),
        (
            "a = { include = ['a'], keep = [] }",
            EmptyList,
            "sets.a.keep",
        ),
        (
            "a = { include = ['a'], only = ['a'] }",
            UnknownKey,
            "sets.a.only",
        ),
        ("a = ['block:Kana']", UnknownBlock, "sets.a[0]"),
        ("a = ['script:Kana']", UnknownScript, "sets.a[0]"),
        ("a = ['gc:X']", UnknownCategory, "sets.a[0]"),
        ("a = ['lang:ja']", UnknownLanguage, "sets.a[0]"),
        ("a = ['U+30']", MalformedCodePoint, "sets.a[0]"),
        ("a = ['z-a']", DescendingRange, "sets.a[0]"),
        (
            "a = ['U+00A0']",
            ForbiddenCharacter { code_point: 0xA0 },
            "sets.a[0]",
        ),
        (
            "a = ['U+3040']",
            ForbiddenCharacter { code_point: 0x3040 },
            "sets.a[0]",
        ),
        (
            "a = ['set:b']",
            UnknownSet {
                name: "b".to_owned(),
            },
            "sets.a[0]",
        ),
    ] {
        let found = refused(&format!("length = 8\n[sets]\n{sets}"));
        assert_eq!(found, (kind, path.to_owned()), "{sets}");
    }
}

#[test]
fn sets_that_depend_on_themselves_are_refused_wherever_they_do() {
    for (sets, name) in [
        ("a = ['set:a']", "a"),
        ("b = ['set:c']\nc = ['set:b']", "b"),
        (
            "a = { include = ['x'], keep = ['set:b'] }\nb = ['set:a']",
            "a",
        ),
        (
            "a = { include = ['x'], exclude = ['set:b'] }\nb = ['set:a']",
            "a",
        ),
        // `a` only leads to the cycle.
        ("a = ['set:c']\nc = ['set:d']\nd = ['set:c']", "c"),
    ] {
        let expected = ParseErrorKind::CircularSet {
            name: name.to_owned(),
        };
        let (kind, path) = refused(&format!("length = 8\n[sets]\n{sets}"));
        assert_eq!((kind, path), (expected, format!("sets.{name}")), "{sets}");
    }
}

#[test]
fn an_auxiliary_set_only_exists_to_be_reused() {
    let size = |rest: &str| {
        let profile = password(&format!("length = 1\n{rest}"));
        ready(alone(&profile)).entropy_bits().exp2().round() as u32
    };
    // Declared but not used: the four built-in sets, without look-alikes.
    assert_eq!(size("[sets]\nextra = ['ñÑ']"), 89);
    // Of these thirteen letters, `l` was already out as a look-alike.
    assert_eq!(
        size("[sets]\nbad = ['a-m']\n[rules]\nexclude = ['set:bad']"),
        89 - 12
    );
    assert_eq!(
        size("[sets]\nextra = ['ñÑ']\n[rules]\ninclude = ['set:extra']"),
        91
    );
    // Defined below the set that uses it.
    assert_eq!(
        size("a = { min = 0 }\n[sets]\na = ['set:z', 'x']\nz = ['yz']"),
        3
    );
    assert_eq!(
        size("a = { min = 0 }\n[sets.a]\nexclude = ['c']\nkeep = ['a-d']\ninclude = ['b-z']"),
        2
    );
}

#[test]
fn an_exact_zero_forbids_characters_that_another_set_brings() {
    let size = |digits: &str| {
        let profile = password(&format!(
            "length = 1\nmixed = {{ min = 0 }}\n{digits}\n[sets]\nmixed = ['a-e', '2-6']"
        ));
        ready(alone(&profile)).entropy_bits().exp2().round() as u32
    };
    assert_eq!(size("digits = 0"), 5);
    // The other three digits that are not look-alikes, and without `0` and
    // `O` or `1` and `l` together, all ten stay.
    assert_eq!(size("digits = { min = 0 }"), 15);
}

#[test]
fn alphabets_that_normalization_could_change_are_refused() {
    use ParseErrorKind::UnstableCharacter;
    for (selector, code_point) in [
        ("block:Hiragana", 0x3099),
        ("U+0301", 0x301),
        ("U+1161-U+1175", 0x1161),
        ("U+11A8", 0x11A8),
        ("U+09BE", 0x9BE),
        ("U+212B", 0x212B),
    ] {
        let set = format!("length = 8\na = {{ min = 0 }}\n[sets]\na = ['{selector}']");
        let expected = (
            UnstableCharacter { code_point },
            "requirements.a".to_owned(),
        );
        assert_eq!(refused(&set), expected);
        let rules = format!("length = 8\n[rules]\ninclude = ['{selector}']");
        let expected = (UnstableCharacter { code_point }, "rules.include".to_owned());
        assert_eq!(refused(&rules), expected);
    }
    // Leaving the marks out, or whole Hangul syllables, is fine.
    password("length = 8\n[rules]\ninclude = ['block:Hiragana']\nexclude = ['gc:M']");
    password("length = 8\n[rules]\ninclude = ['block:Hangul Syllables']");
}

#[test]
fn the_space_has_to_be_asked_for() {
    let profile = |include: &str| {
        password(&format!(
            "length = 200\ndigits = {{ min = 0 }}\n[rules]\ninclude = ['{include}']"
        ))
    };
    let size = |include| {
        (ready(alone(&profile(include))).entropy_bits() / 200.0)
            .exp2()
            .round() as u32
    };
    assert_eq!(size(" "), 11);
    assert_eq!(size("U+0020"), 11);
    assert_eq!(size("U+0020-U+0021"), 11);
    assert_eq!(size("block:Basic Latin"), 89);
}
