//! The tables equal the ones `vscode-unicode-data` gave to VS Code.
//!
//! `fixtures/` holds the data embedded in `src/vs/base/common/strings.ts` of
//! `microsoft/vscode` (MIT).

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use std::collections::{BTreeMap, BTreeSet};

use kryptopass_unicode_data::confusables::{Ambiguous, Lookalikes};
use kryptopass_unicode_data::invisible;

type Published = BTreeMap<String, Vec<u32>>;

fn character(code: u32) -> char {
    char::from_u32(code).unwrap()
}

#[test]
fn ambiguous_characters_are_identical_in_every_locale() {
    let published: Published =
        serde_json::from_str(include_str!("fixtures/ambiguous.json")).unwrap();
    let built = Ambiguous::build().unwrap();
    let mut ours = built.locales;
    ours.insert("_common".to_owned(), built.common);
    ours.insert("_default".to_owned(), built.default);

    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        published.keys().collect::<Vec<_>>()
    );
    for (locale, numbers) in &published {
        let expected: Lookalikes = numbers
            .chunks_exact(2)
            .map(|pair| (character(pair[0]), character(pair[1])))
            .collect();
        assert_eq!(ours[locale], expected, "locale {locale}");
    }
}

#[test]
fn invisible_characters_differ_only_where_fonts_misled_the_original() {
    let published: Published =
        serde_json::from_str(include_str!("fixtures/invisible.json")).unwrap();
    let theirs: BTreeSet<char> = published.into_values().flatten().map(character).collect();
    let ours = invisible::build().unwrap();

    // Two unassigned code points and a hieroglyph, blank for lack of a font.
    let only_theirs: Vec<char> = theirs.difference(&ours).copied().collect();
    assert_eq!(only_theirs, ['\u{1CBB}', '\u{1CBC}', '\u{133FC}']);

    // Drawn as a box or a dash there, though they are controls, line breaks,
    // the Ogham space, a variation selector and shorthand format controls.
    let expected: BTreeSet<char> = ('\0'..='\u{8}')
        .chain('\u{E}'..='\u{1F}')
        .chain('\u{80}'..='\u{9F}')
        .chain(['\u{1680}', '\u{180F}', '\u{2028}', '\u{2029}'])
        .chain('\u{1BCA0}'..='\u{1BCA3}')
        .collect();
    // The plane of tags is reserved for ignorable characters as a whole.
    let only_ours: BTreeSet<char> = ours
        .difference(&theirs)
        .copied()
        .filter(|character| *character < '\u{E0000}')
        .collect();
    assert_eq!(only_ours, expected);
}
