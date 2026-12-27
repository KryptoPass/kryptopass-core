//! The character sets of the password generator.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use kryptopass_unicode::v17::{block, category_ranges, script, script_ranges, skeleton};

#[test]
fn blocks_scripts_and_categories_are_found_by_their_exact_name() {
    assert_eq!(block("Katakana"), Some((0x30A0, 0x30FF)));
    assert_eq!(block("Basic Latin"), Some((0, 0x7F)));
    assert_eq!(block("katakana"), None);
    assert!(
        script_ranges("Katakana")
            .unwrap()
            .contains(&(0x30A1, 0x30FA))
    );
    assert_eq!(script_ranges("Kana"), None);
    for unknown in ["", "l", "Xx", "LC", "Letter"] {
        assert_eq!(category_ranges(unknown), None, "{unknown:?}");
    }
}

#[test]
fn a_letter_stands_for_all_its_categories() {
    let size = |name| -> u32 {
        let ranges = category_ranges(name).unwrap();
        ranges.iter().map(|(first, last)| last - first + 1).sum()
    };
    let parts = ["Lu", "Ll", "Lt", "Lm", "Lo"].map(size);
    assert_eq!(size("L"), parts.iter().sum());
}

#[test]
fn the_long_vowel_mark_is_shared_by_several_scripts() {
    assert_eq!(script('ー'), Some("Common"));
    assert_eq!(script('ア'), Some("Katakana"));
}

#[test]
fn skeletons_follow_the_published_groups() {
    for (left, right) in [('a', 'а'), ('0', 'O'), ('1', 'l'), ('I', '|')] {
        assert_eq!(skeleton(left), skeleton(right), "{left} {right}");
    }
    for (left, right) in [('S', '5'), ('B', '8'), ('a', 'á'), ('ñ', 'n')] {
        assert_ne!(skeleton(left), skeleton(right), "{left} {right}");
    }
    assert_eq!(skeleton('m'), "rn");
}
