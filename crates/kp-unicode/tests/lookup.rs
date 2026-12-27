//! Lookups on the compiled tables.

use kryptopass_unicode::{Ambiguous, block, is_distinct, is_invisible, script};

/// Cyrillic `а`, ordinary in Russian and a disguise elsewhere.
const CYRILLIC_A: char = '\u{430}';

#[test]
fn a_lookalike_depends_on_who_reads() {
    assert_eq!(Ambiguous::strict().lookalike(CYRILLIC_A), Some('a'));
    for allowed in [&["ru"][..], &["RU-ru"], &["es", "ru"], &["ru", "es"]] {
        let reader = Ambiguous::for_locales(allowed.iter().copied());
        assert_eq!(reader.lookalike(CYRILLIC_A), None, "{allowed:?}");
    }
    for strict in [&["es-VE"][..], &["unknown"], &[]] {
        let reader = Ambiguous::for_locales(strict.iter().copied());
        assert_eq!(reader.lookalike(CYRILLIC_A), Some('a'), "{strict:?}");
    }
}

#[test]
fn regions_find_the_nearest_locale() {
    let allows = |tag, character| Ambiguous::for_locales([tag]).lookalike(character).is_none();
    // The en dash is ordinary in pt-BR and zh-hans, not in zh-hant.
    assert!(allows("pt", '–') && allows("pt-PT", '–'));
    assert!(allows("zh", '–') && allows("zh-CN", '–') && allows("zh-Hans-HK", '–'));
    assert!(!allows("zh-TW", '–') && !allows("zh-Hant", '–'));
}

#[test]
fn ascii_is_never_a_lookalike() {
    assert!((' '..='~').all(|character| Ambiguous::strict().lookalike(character).is_none()));
}

#[test]
fn invisible_characters_are_found_and_ordinary_spaces_are_not() {
    for character in [
        '\u{200B}', '\u{202E}', '\u{A0}', '\u{2028}', '\u{FE0F}', '\0',
    ] {
        assert!(is_invisible(character), "{character:?}");
    }
    assert!(
        ![' ', '\n', '\t', 'a', 'ñ', '漢']
            .into_iter()
            .any(is_invisible)
    );
}

#[test]
fn distinct_letters_survive_and_disguises_do_not() {
    assert!("ñüçøłßжщΩ0O".chars().all(is_distinct));
    // Cyrillic а and ё, Greek ά, a ligature, a full-width letter, zero width.
    for character in [CYRILLIC_A, '\u{451}', '\u{3AC}', 'ﬁ', 'Ａ', '\u{200D}'] {
        assert!(!is_distinct(character), "{character:?}");
    }
}

#[test]
fn scripts_and_blocks_cover_edges_and_gaps() {
    assert_eq!(script('a'), Some("Latin"));
    assert_eq!(script('1'), Some("Common"));
    assert_eq!(script('\u{378}'), None);
    assert_eq!(block('\0'), Some("Basic Latin"));
    assert_eq!(block('\u{7F}'), Some("Basic Latin"));
    assert_eq!(block('\u{80}'), Some("Latin-1 Supplement"));
    assert_eq!(block(char::MAX), Some("Supplementary Private Use Area-B"));
}
