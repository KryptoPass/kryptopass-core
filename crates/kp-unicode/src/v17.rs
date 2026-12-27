//! Character sets and comparisons of Unicode 17.0, for the password generator.
//!
//! The same profile must allow the same characters in every app, so this
//! version is fixed and shares no table with the rest of the crate.

use unicode_normalization::UnicodeNormalization;

/// First and last code point of a range.
pub type Range = (u32, u32);
type Ranges = &'static [(u32, u32, &'static str)];

include!(concat!(env!("OUT_DIR"), "/v17.rs"));

/// The block with this exact name, such as `Latin-1 Supplement`. It includes
/// code points without a character.
#[must_use]
pub fn block(name: &str) -> Option<Range> {
    BLOCKS
        .iter()
        .find(|(_, _, block)| *block == name)
        .map(|(first, last, _)| (*first, *last))
}

/// The characters whose `Script` property has this exact name, such as
/// `Katakana`. `None` for an unknown script.
#[must_use]
pub fn script_ranges(name: &str) -> Option<Vec<Range>> {
    non_empty(select(SCRIPTS, |script| script == name))
}

/// The code points of a general category: a subcategory such as `Lo`, or a
/// letter such as `L` for all of its own. `None` for an unknown category.
#[must_use]
pub fn category_ranges(name: &str) -> Option<Vec<Range>> {
    match name.len() {
        1 => non_empty(select(CATEGORIES, |category| category.starts_with(name))),
        2 => non_empty(select(CATEGORIES, |category| category == name)),
        _ => None,
    }
}

/// The script `character` belongs to, `Common` and `Inherited` included.
#[must_use]
pub fn script(character: char) -> Option<&'static str> {
    super::find_range(SCRIPTS, character)
}

/// Characters that may not survive NFC when joined to others: those it
/// replaces, merges into the previous one or reorders. Text without any of
/// them is always in NFC.
#[must_use]
pub fn unstable_ranges() -> &'static [Range] {
    UNSTABLE
}

/// What UTS #39 compares to tell whether two characters look alike: they do
/// when this is the same for both. It is not text to show or to store.
///
/// ```
/// use kryptopass_unicode::v17::skeleton;
///
/// assert_eq!(skeleton('a'), skeleton('\u{430}')); // Cyrillic а
/// assert_ne!(skeleton('n'), skeleton('ñ'));
/// ```
#[must_use]
pub fn skeleton(character: char) -> String {
    let mut replaced = String::new();
    for part in std::iter::once(character).nfd() {
        if contains(IGNORABLE, part) {
            continue;
        }
        match PROTOTYPES.binary_search_by_key(&part, |(from, _)| *from) {
            Ok(index) => replaced.push_str(PROTOTYPES[index].1),
            Err(_) => replaced.push(part),
        }
    }
    replaced.nfd().collect()
}

fn select(ranges: Ranges, matches: impl Fn(&str) -> bool) -> Vec<Range> {
    ranges
        .iter()
        .filter(|(_, _, name)| matches(name))
        .map(|(first, last, _)| (*first, *last))
        .collect()
}

fn non_empty(ranges: Vec<Range>) -> Option<Vec<Range>> {
    (!ranges.is_empty()).then_some(ranges)
}

fn contains(ranges: &[Range], character: char) -> bool {
    let code = u32::from(character);
    let next = ranges.partition_point(|(first, _)| *first <= code);
    next.checked_sub(1)
        .is_some_and(|index| code <= ranges[index].1)
}
