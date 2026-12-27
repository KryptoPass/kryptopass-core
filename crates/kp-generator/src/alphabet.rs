//! The characters a profile can choose from.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use kryptopass_unicode::v17;

use crate::charset::CharSet;

/// Sets every profile has without defining them.
pub(crate) const BUILT_IN: [(&str, &[(u32, u32)]); 4] = [
    ("lowercase", &[(0x61, 0x7A)]),
    ("uppercase", &[(0x41, 0x5A)]),
    ("digits", &[(0x30, 0x39)]),
    (
        "symbols",
        &[(0x21, 0x2F), (0x3A, 0x40), (0x5B, 0x60), (0x7B, 0x7E)],
    ),
];

/// Letters that `lang:` adds to the ASCII ones. Part of the format: changing
/// them is a new version of it.
const LETTERS: [(&str, &str); 5] = [
    ("de", "äöüßÄÖÜẞ"),
    ("es", "áéíóúüñÁÉÍÓÚÜÑ"),
    ("fr", "àâæçéèêëîïôœùûüÿÀÂÆÇÉÈÊËÎÏÔŒÙÛÜŸ"),
    ("it", "àèéìíîòóùúÀÈÉÌÍÎÒÓÙÚ"),
    ("pt", "áâãàçéêíóôõúÁÂÃÀÇÉÊÍÓÔÕÚ"),
];

/// ASCII characters that look alike in many fonts.
const ASCII_LOOKALIKES: [&str; 2] = ["0O", "1Il"];

pub(crate) fn built_in(name: &str) -> Option<CharSet> {
    BUILT_IN
        .iter()
        .find(|(set, _)| *set == name)
        .map(|(_, ranges)| CharSet::from_ranges(ranges.iter().copied()))
}

pub(crate) fn letters(language: &str) -> Option<CharSet> {
    LETTERS
        .iter()
        .find(|(tag, _)| *tag == language)
        .map(|(_, letters)| CharSet::from(*letters))
}

/// Characters that blocks, scripts, categories and ranges can contribute:
/// letters, marks, numbers, punctuation and symbols. The rest are controls,
/// invisible, reserved or spaces.
pub(crate) fn selectable() -> &'static CharSet {
    static SELECTABLE: LazyLock<CharSet> = LazyLock::new(|| {
        let categories = ["L", "M", "N", "P", "S"];
        CharSet::from_ranges(
            categories
                .into_iter()
                .filter_map(v17::category_ranges)
                .flatten(),
        )
    });
    &SELECTABLE
}

/// The first character that could change under NFC next to another.
pub(crate) fn unstable_in(characters: &CharSet) -> Option<char> {
    let unstable = CharSet::from_ranges(v17::unstable_ranges().iter().copied());
    characters.intersect(&unstable).first()
}

/// Which characters are left out for looking like another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lookalikes {
    Keep,
    Ascii,
    Unicode,
}

impl Lookalikes {
    /// Leaves out every member of a group with two or more present, so a
    /// character whose double is already excluded stays.
    pub(crate) fn remove_from(self, characters: CharSet) -> CharSet {
        if self == Self::Keep {
            return characters;
        }
        let ascii = ASCII_LOOKALIKES
            .into_iter()
            .map(|group| characters.intersect(&CharSet::from(group)))
            .filter(|present| present.len() > 1)
            .fold(characters.clone(), |rest, present| rest.subtract(&present));
        if self == Self::Ascii {
            return ascii;
        }
        let mut groups: BTreeMap<String, Vec<char>> = BTreeMap::new();
        for character in ascii.iter() {
            groups
                .entry(v17::skeleton(character))
                .or_default()
                .push(character);
        }
        let alike = groups.into_values().filter(|group| group.len() > 1);
        ascii.subtract(&alike.flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left(mode: Lookalikes, characters: &str) -> String {
        mode.remove_from(CharSet::from(characters)).iter().collect()
    }

    #[test]
    fn only_the_two_documented_ascii_groups_exist() {
        let printable: String = ('!'..='~').collect();
        let removed: String = printable
            .chars()
            .filter(|character| !left(Lookalikes::Ascii, &printable).contains(*character))
            .collect();
        assert_eq!(removed, "01IOl");
    }

    #[test]
    fn a_lookalike_without_its_double_stays() {
        assert_eq!(left(Lookalikes::Ascii, "01"), "01");
        assert_eq!(left(Lookalikes::Ascii, "0Ol"), "l");
        assert_eq!(left(Lookalikes::Ascii, "1Ix"), "x");
    }

    #[test]
    fn unicode_adds_the_groups_with_the_same_skeleton() {
        assert_eq!(left(Lookalikes::Unicode, "aаb"), "b");
        assert_eq!(left(Lookalikes::Ascii, "aаb"), "abа");
        // `|` and `l` share a skeleton, but only this mode compares it.
        assert_eq!(left(Lookalikes::Unicode, "l|x"), "x");
        // `l` leaves with its ASCII group, so `|` has no double left.
        assert_eq!(left(Lookalikes::Unicode, "1l|x"), "x|");
    }

    #[test]
    fn letters_need_no_normalization() {
        for (language, letters) in LETTERS {
            let set = CharSet::from(letters);
            assert_eq!(set.len() as usize, letters.chars().count(), "{language}");
            assert_eq!(unstable_in(&set), None, "{language}");
            assert_eq!(set.subtract(selectable()), CharSet::default(), "{language}");
        }
    }
}
