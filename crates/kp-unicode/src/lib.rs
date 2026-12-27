//! Characters that look like others, or that cannot be seen at all.
//!
//! A Rust rewrite of [`vscode-unicode-data`] and of the lookup VS Code builds
//! on it to highlight suspicious characters. `kp-unicode-data` works the
//! tables out from Unicode's files while this crate compiles; here they are
//! only searched, without allocating.
//!
//! - [`Ambiguous`] finds the ASCII character another one can be mistaken for,
//!   optionally allowing what the reader's own language uses.
//! - [`is_invisible`] finds characters with no visible shape.
//! - [`script`] and [`block`] tell where a character belongs.
//! - [`is_distinct`] combines both with normalization: the test for a
//!   character that a person will read and retype correctly.
//! - [`v17`] has the character sets of the password generator, with a Unicode
//!   version of their own.
//!
//! ```
//! use kryptopass_unicode::{Ambiguous, is_distinct, is_invisible};
//!
//! // Cyrillic `а`, identical to the Latin letter.
//! assert_eq!(Ambiguous::strict().lookalike('\u{430}'), Some('a'));
//! assert!(is_invisible('\u{200B}'));
//! assert!(is_distinct('ñ') && is_distinct('ж'));
//! ```
//!
//! [`vscode-unicode-data`]: https://github.com/hediet/vscode-unicode-data

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod v17;

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::decompose_canonical;

/// Characters with the ASCII one each looks like, sorted by the first.
type Table = &'static [(char, char)];
/// First and last code point of each range with its name, sorted.
type Ranges = &'static [(u32, u32, &'static str)];

include!(concat!(env!("OUT_DIR"), "/tables.rs"));

/// Non-ASCII characters that can be mistaken for an ASCII one.
///
/// What counts depends on the reader: in a Russian text `а` is an ordinary
/// letter, elsewhere it is a disguised Latin `a`.
#[derive(Clone, Debug)]
pub struct Ambiguous {
    /// A character missing from any of these is normal for some reader.
    tables: Vec<Table>,
}

impl Ambiguous {
    /// Every known look-alike, for a reader of no particular language.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            tables: vec![DEFAULT],
        }
    }

    /// Look-alikes for someone who reads all of `locales`: characters that any
    /// of those languages uses are allowed.
    ///
    /// Tags are BCP 47 (`es`, `pt-BR`), in any case; a region without data of
    /// its own uses its language (`es-VE` is `es`, `pt` is `pt-BR`) and Chinese
    /// is told apart by script or region (`zh-TW` is `zh-hant`). Unknown tags are ignored,
    /// and with none left this equals [`Ambiguous::strict`].
    ///
    /// ```
    /// use kryptopass_unicode::Ambiguous;
    ///
    /// let russian = Ambiguous::for_locales(["ru-RU"]);
    /// assert_eq!(russian.lookalike('\u{430}'), None);
    /// ```
    #[must_use]
    pub fn for_locales<'a>(locales: impl IntoIterator<Item = &'a str>) -> Self {
        let tables: Vec<Table> = locales.into_iter().filter_map(locale_table).collect();
        if tables.is_empty() {
            Self::strict()
        } else {
            Self { tables }
        }
    }

    /// The ASCII character that `character` can be mistaken for.
    ///
    /// Always `None` for an ASCII character.
    #[must_use]
    pub fn lookalike(&self, character: char) -> Option<char> {
        find(COMMON, character).or_else(|| {
            let (first, rest) = self.tables.split_first()?;
            let lookalike = find(first, character)?;
            rest.iter()
                .all(|table| find(table, character).is_some())
                .then_some(lookalike)
        })
    }
}

impl Default for Ambiguous {
    fn default() -> Self {
        Self::strict()
    }
}

/// Whether `character` has no visible shape: zero-width characters, direction
/// marks, unusual spaces, variation selectors and the like.
#[must_use]
pub fn is_invisible(character: char) -> bool {
    INVISIBLE.binary_search(&character).is_ok()
}

/// Whether `character` can be read and typed again without mistaking it for
/// another, whatever the reader's language.
///
/// It must be visible, survive NFC and NFKC normalization unchanged (some
/// systems normalize text before using it), and no part of it may be an ASCII
/// look-alike. The parts matter: Cyrillic `ё` is not in the data, but its base
/// letter `е` is, and it looks like Latin `ë`.
///
/// ASCII characters are only compared with other scripts, so `0` and `O` are
/// both distinct here.
///
/// ```
/// use kryptopass_unicode::is_distinct;
///
/// assert!(is_distinct('ü'));
/// assert!(!is_distinct('\u{451}')); // Cyrillic ё
/// assert!(!is_distinct('ﬁ')); // a ligature: NFKC makes it "fi"
/// ```
#[must_use]
pub fn is_distinct(character: char) -> bool {
    let strict = Ambiguous::strict();
    let mut looks_like_ascii = false;
    decompose_canonical(character, |part| {
        looks_like_ascii |= strict.lookalike(part).is_some();
    });
    let once = || std::iter::once(character);
    !looks_like_ascii
        && !character.is_control()
        && !is_invisible(character)
        && once().nfc().eq(once())
        && once().nfkc().eq(once())
}

/// The script `character` belongs to, by its Unicode name: `Latin`,
/// `Cyrillic`, or `Common` when several share it.
///
/// ```
/// use kryptopass_unicode::script;
///
/// assert_eq!(script('ñ'), Some("Latin"));
/// assert_eq!(script('ж'), Some("Cyrillic"));
/// ```
#[must_use]
pub fn script(character: char) -> Option<&'static str> {
    find_range(SCRIPTS, character)
}

/// The block `character` is in, such as `Latin-1 Supplement`.
#[must_use]
pub fn block(character: char) -> Option<&'static str> {
    find_range(BLOCKS, character)
}

fn find_range(ranges: Ranges, character: char) -> Option<&'static str> {
    let code = u32::from(character);
    let next = ranges.partition_point(|(first, _, _)| *first <= code);
    let (_, last, name) = ranges.get(next.checked_sub(1)?)?;
    (code <= *last).then_some(*name)
}

fn find(table: Table, character: char) -> Option<char> {
    let index = table.binary_search_by_key(&character, |(from, _)| *from);
    index.ok().map(|index| table[index].1)
}

fn locale_table(tag: &str) -> Option<Table> {
    let language = tag.split('-').next()?;
    let has = |names: &[&str]| {
        tag.split('-')
            .skip(1)
            .any(|subtag| names.iter().any(|name| subtag.eq_ignore_ascii_case(name)))
    };
    let tag = if !language.eq_ignore_ascii_case("zh") {
        tag
    } else if has(&["hant"]) || (has(&["TW", "HK", "MO"]) && !has(&["hans"])) {
        "zh-hant"
    } else {
        "zh-hans"
    };
    let exact = LOCALES
        .iter()
        .find(|(locale, _)| locale.eq_ignore_ascii_case(tag));
    let same_language = || {
        LOCALES.iter().find(|(locale, _)| {
            let known = locale.split('-').next().unwrap_or_default();
            known.eq_ignore_ascii_case(language)
        })
    };
    exact.or_else(same_language).map(|(_, table)| *table)
}
