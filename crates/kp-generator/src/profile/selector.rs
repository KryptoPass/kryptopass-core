//! The strings that choose characters, such as `a-z` or `block:Katakana`.

use kryptopass_unicode::v17;
use unicode_normalization::UnicodeNormalization;

use super::error::ParseErrorKind;
use crate::alphabet::{letters, selectable};
use crate::charset::CharSet;

type Result<T> = std::result::Result<T, ParseErrorKind>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Selector {
    /// Characters asked for one by one.
    Named(Vec<u32>),
    /// Whatever is in a range, block, script, category or language.
    Class(CharSet),
    /// Another set, by name.
    Set(String),
}

/// Prefixes are recognized first, then ranges, and the rest is literal.
pub(super) fn parse(text: &str) -> Result<Selector> {
    if let Some((prefix, value)) = prefixed(text) {
        return with_prefix(prefix, value);
    }
    if text.starts_with("U+") {
        return code_points(text);
    }
    let characters: Vec<char> = text.nfc().collect();
    match characters[..] {
        [] => Err(ParseErrorKind::EmptySelector),
        [first, '-', last] => range(first.into(), last.into()),
        _ => Ok(literal(&characters)),
    }
}

/// Splits `name:value` when the name could be a prefix.
fn prefixed(text: &str) -> Option<(&str, &str)> {
    let (prefix, value) = text.split_once(':')?;
    let mut characters = prefix.chars();
    let valid = characters.next()?.is_ascii_lowercase()
        && characters
            .all(|it| it.is_ascii_lowercase() || it.is_ascii_digit() || matches!(it, '_' | '-'));
    valid.then_some((prefix, value))
}

fn with_prefix(prefix: &str, value: &str) -> Result<Selector> {
    let class = |ranges: Option<Vec<_>>, error| {
        ranges
            .map(|ranges| Selector::Class(CharSet::from_ranges(ranges)))
            .ok_or(error)
    };
    match prefix {
        _ if value.is_empty() => Err(ParseErrorKind::EmptySelector),
        "text" => Ok(literal(&value.nfc().collect::<Vec<_>>())),
        "block" => class(
            v17::block(value).map(|range| vec![range]),
            ParseErrorKind::UnknownBlock,
        ),
        "script" => class(v17::script_ranges(value), ParseErrorKind::UnknownScript),
        "gc" => class(v17::category_ranges(value), ParseErrorKind::UnknownCategory),
        "lang" => letters(value)
            .map(Selector::Class)
            .ok_or(ParseErrorKind::UnknownLanguage),
        "set" => Ok(Selector::Set(value.to_owned())),
        _ => Err(ParseErrorKind::UnknownPrefix {
            prefix: prefix.to_owned(),
        }),
    }
}

fn literal(characters: &[char]) -> Selector {
    Selector::Named(characters.iter().copied().map(u32::from).collect())
}

/// `U+00F1` or `U+30A1-U+30FA`.
fn code_points(text: &str) -> Result<Selector> {
    match text.split_once('-') {
        Some((first, last)) => range(code_point(first)?, code_point(last)?),
        None => Ok(Selector::Named(vec![code_point(text)?])),
    }
}

fn code_point(text: &str) -> Result<u32> {
    text.strip_prefix("U+")
        .filter(|hex| (4..=6).contains(&hex.len()))
        .filter(|hex| hex.bytes().all(|digit| digit.is_ascii_hexdigit()))
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .filter(|code| *code <= u32::from(char::MAX))
        .ok_or(ParseErrorKind::MalformedCodePoint)
}

fn range(first: u32, last: u32) -> Result<Selector> {
    if first > last {
        return Err(ParseErrorKind::DescendingRange);
    }
    Ok(Selector::Class(CharSet::from_ranges([(first, last)])))
}

/// The characters of a selector that adds to a set. Classes contribute only
/// what can be part of a secret; asking for anything else by name is an
/// error. The space is the exception, and has to be named.
pub(super) fn included(selector: &Selector) -> Result<CharSet> {
    let selectable = selectable();
    match selector {
        Selector::Class(characters) => Ok(characters.intersect(selectable)),
        Selector::Named(codes) => codes
            .iter()
            .map(|code| {
                char::from_u32(*code)
                    .filter(|character| *character == ' ' || selectable.contains(*character))
                    .ok_or(ParseErrorKind::ForbiddenCharacter { code_point: *code })
            })
            .collect(),
        Selector::Set(_) => Ok(CharSet::default()),
    }
}

/// The characters of a selector that only filters, which can name any.
pub(super) fn matched(selector: &Selector) -> CharSet {
    match selector {
        Selector::Class(characters) => characters.clone(),
        Selector::Named(codes) => CharSet::from_ranges(codes.iter().map(|code| (*code, *code))),
        Selector::Set(_) => CharSet::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(text: &str) -> Result<Selector> {
        Ok(literal(&text.chars().collect::<Vec<_>>()))
    }

    fn class(first: char, last: char) -> Result<Selector> {
        range(first.into(), last.into())
    }

    #[test]
    fn only_a_lowercase_name_before_a_colon_is_a_prefix() {
        for literal in ["!#$%&*:;", ":", "A:b", "9:a", "ñ:a", "a b:c", "-:a"] {
            assert_eq!(parse(literal), named(literal), "{literal:?}");
        }
        for unknown in ["a:b", "http://x", "x-1_y:z", "Lang:es"] {
            let expected = unknown.split_once(':').map(|(prefix, _)| prefix);
            match parse(unknown) {
                Err(ParseErrorKind::UnknownPrefix { prefix }) => {
                    assert_eq!(Some(prefix.as_str()), expected);
                }
                other => assert_eq!((unknown, other), ("Lang:es", named("Lang:es"))),
            }
        }
        assert_eq!(parse("text:a:b"), named("a:b"));
        assert_eq!(parse("text:a-z"), named("a-z"));
    }

    #[test]
    fn a_literal_range_has_exactly_three_characters() {
        assert_eq!(parse("a-z"), class('a', 'z'));
        assert_eq!(parse("ぁ-ゖ"), class('ぁ', 'ゖ'));
        assert_eq!(parse("---"), class('-', '-'));
        for literal in ["a-b-c", "-a", "a-", "-", "a--", "ab-z"] {
            let expected = if literal == "a--" {
                Err(ParseErrorKind::DescendingRange)
            } else {
                named(literal)
            };
            assert_eq!(parse(literal), expected, "{literal:?}");
        }
        assert_eq!(parse("z-a"), Err(ParseErrorKind::DescendingRange));
    }

    #[test]
    fn literals_are_normalized_first() {
        assert_eq!(parse("n\u{303}"), named("ñ"));
        assert_eq!(parse("n\u{303}-o\u{301}"), class('ñ', 'ó'));
    }

    #[test]
    fn code_points_have_four_to_six_digits() {
        assert_eq!(parse("U+00F1"), named("ñ"));
        assert_eq!(parse("U+1F600"), named("😀"));
        assert_eq!(parse("U+30A1-U+30FA"), class('ァ', 'ヺ'));
        for malformed in [
            "U+",
            "U+F1",
            "U+0000041",
            "U+110000",
            "U+00F1-z",
            "U+00G1",
            "U+00F1 ",
        ] {
            assert_eq!(
                parse(malformed),
                Err(ParseErrorKind::MalformedCodePoint),
                "{malformed:?}"
            );
        }
        assert_eq!(parse("U+005A-U+0041"), Err(ParseErrorKind::DescendingRange));
    }

    #[test]
    fn classes_never_bring_spaces_or_invisible_characters() {
        let characters = |text: &str| included(&parse(text)?);
        let latin = characters("block:Latin-1 Supplement").unwrap_or_default();
        assert!(latin.contains('ñ'));
        for left_out in ['\u{80}', '\u{A0}', '\u{AD}'] {
            assert!(!latin.contains(left_out), "{left_out:?}");
        }
        assert_eq!(characters("U+0020-U+0021"), Ok(CharSet::from("!")));
        assert_eq!(characters("gc:Zs"), Ok(CharSet::default()));
        assert_eq!(characters("a b"), Ok(CharSet::from(" ab")));
        for code_point in [0x00A0, 0x200B, 0x0007, 0xD800, 0xE000, 0x3040, 0x2028] {
            assert_eq!(
                characters(&format!("U+{code_point:04X}")),
                Err(ParseErrorKind::ForbiddenCharacter { code_point })
            );
        }
    }
}
