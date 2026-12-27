//! What a password generator needs to know about each character, from the
//! files of Unicode 17.0.

use std::collections::BTreeMap;

use crate::DataError;
use crate::files::v17;
use crate::ucd::{character, entries, lines};

/// First and last code point.
pub type Range = (u32, u32);

/// Characters that can change when text is normalized to NFC after joining
/// them to others: those NFC replaces, those it can merge into the previous
/// character, and those it can reorder. Sorted and merged.
///
/// Text made only of other characters is always in NFC.
pub fn unstable() -> Result<Vec<Range>, DataError> {
    let mut ranges = Vec::new();
    for (line, points, rest) in lines(v17::DERIVED_NORMALIZATION_PROPS) {
        // NFC_Quick_Check lists only `N` and `M`; the rest are `Y`.
        if rest.split(';').next().map(str::trim) == Some("NFC_QC") {
            ranges.push(range(line, points)?);
        }
    }
    for (points, class) in entries(v17::DERIVED_COMBINING_CLASS)? {
        if class != "0" {
            ranges.push((*points.start(), *points.end()));
        }
    }
    Ok(merged(ranges))
}

/// Characters that UTS #39 ignores when it compares text.
pub fn ignorable() -> Result<Vec<Range>, DataError> {
    let ranges = entries(v17::DERIVED_CORE_PROPERTIES)?
        .into_iter()
        .filter(|(_, property)| *property == "Default_Ignorable_Code_Point")
        .map(|(points, _)| (*points.start(), *points.end()))
        .collect();
    Ok(merged(ranges))
}

/// What UTS #39 replaces each character with before comparing, exactly as
/// published: unlike [`crate::confusables`], without our corrections and with
/// the replacements that have several characters.
pub fn prototypes() -> Result<BTreeMap<char, String>, DataError> {
    lines(v17::CONFUSABLES)
        .map(|(line, from, rest)| {
            let to = rest.split(';').next().unwrap_or_default();
            character(from)
                .zip(to.split_whitespace().map(character).collect())
                .ok_or_else(|| DataError::Line(line.to_owned()))
        })
        .collect()
}

fn range(line: &str, points: &str) -> Result<Range, DataError> {
    let (first, last) = points.split_once("..").unwrap_or((points, points));
    let parse = |hex| u32::from_str_radix(hex, 16).ok();
    parse(first)
        .zip(parse(last))
        .ok_or_else(|| DataError::Line(line.to_owned()))
}

fn merged(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_unstable();
    let mut result: Vec<Range> = Vec::new();
    for (first, last) in ranges {
        match result.last_mut() {
            Some(previous) if first <= previous.1 + 1 => previous.1 = previous.1.max(last),
            _ => result.push((first, last)),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holds(ranges: &[Range], character: char) -> bool {
        let code = u32::from(character);
        ranges
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&code))
    }

    #[test]
    fn unstable_characters_are_those_that_join_reorder_or_change() {
        let unstable = unstable().unwrap_or_default();
        // Combining marks, Hangul vowels and final consonants, a letter that
        // joins without being a mark, and one that NFC replaces.
        for character in [
            '\u{301}', '\u{3099}', '\u{1161}', '\u{11A8}', '\u{9BE}', '\u{212B}',
        ] {
            assert!(holds(&unstable, character), "{character:?}");
        }
        for character in ['a', 'ñ', 'ア', 'ガ', '한', '\u{1100}'] {
            assert!(!holds(&unstable, character), "{character:?}");
        }
    }

    #[test]
    fn prototypes_keep_sequences_and_the_published_groups() {
        let prototypes = prototypes().unwrap_or_default();
        assert_eq!(prototypes.get(&'m').map(String::as_str), Some("rn"));
        assert_eq!(prototypes.get(&'0').map(String::as_str), Some("O"));
        assert_eq!(prototypes.get(&'\u{430}').map(String::as_str), Some("a"));
    }
}
