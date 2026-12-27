//! What can be observed in a text, without estimating how hard it is to guess.

use std::collections::BTreeSet;

use kryptopass_unicode::v17;
use unicode_normalization::UnicodeNormalization;

use crate::site::{SitePolicy, SiteRules, SiteViolation};

/// Facts about a text. It never includes the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextInspection {
    /// Unicode scalar values, which is what site limits count.
    pub characters: u32,
    /// Size in UTF-8, as written.
    pub utf8_bytes: u32,
    pub coverage: Coverage,
    /// Unicode names of its scripts, sorted, without the characters that
    /// several scripts share, such as digits.
    pub scripts: Vec<String>,
    /// Whether normalizing it, as some sites do, would leave it as it is.
    pub nfc: bool,
    /// Rules of the site that it breaks.
    pub violations: Vec<SiteViolation>,
}

/// The smallest of these repertoires that has every character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    Ascii,
    /// Up to U+00FF.
    Latin1,
    BeyondLatin1,
}

/// Describes `text`, generated or typed, and checks it against the site.
#[must_use]
pub fn inspect(text: &str, site: Option<&SitePolicy>) -> TextInspection {
    let scripts: BTreeSet<&str> = text
        .chars()
        .filter_map(v17::script)
        .filter(|script| !matches!(*script, "Common" | "Inherited"))
        .collect();
    let bytes_in_nfc = text.nfc().map(char::len_utf8).sum();
    TextInspection {
        characters: saturated(text.chars().count()),
        utf8_bytes: saturated(text.len()),
        coverage: match text.chars().max() {
            Some('\u{100}'..) => Coverage::BeyondLatin1,
            Some('\u{80}'..) => Coverage::Latin1,
            _ => Coverage::Ascii,
        },
        scripts: scripts.into_iter().map(str::to_owned).collect(),
        nfc: text.nfc().eq(text.chars()),
        violations: site.map_or_else(Vec::new, |site| {
            SiteRules::from(site).violations(text, bytes_in_nfc)
        }),
    }
}

fn saturated(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}
