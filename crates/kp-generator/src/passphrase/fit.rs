//! The passphrases of a profile that a site takes.

use std::collections::BTreeSet;

use super::{PassphraseProfile, without_accent};
use crate::site::SiteRules;

/// The easiest to read and to type first. A space is not here: many sites trim
/// it, and nobody sees it.
const SEPARATORS: &str = "-._+*=:/,;!#$%&@?^~|()";
/// Where no symbol is accepted. It does not look like any letter.
const DIGIT: &str = "4";

impl PassphraseProfile {
    /// The same, with other words or another separator where the site does not
    /// take those of the profile. What it still asks for and they cannot give
    /// is for the analysis to say.
    pub(crate) fn fitted(&self, site: &SiteRules) -> Self {
        // Without accents before no word at all, but never `ano`. Also because
        // for most sites the capital of `Época` is not one.
        let plain: Vec<String> = self.words.iter().map(|word| unaccented(word)).collect();
        let accepts = |text: &str| text.chars().all(|it| site.accepts_character(it));
        let mixed = self
            .words
            .iter()
            .zip(&plain)
            .map(|(word, plain)| if accepts(word) { word } else { plain });
        let spelled = |words: BTreeSet<&String>| Self {
            words: words.into_iter().cloned().collect(),
            ..self.clone()
        };
        let mut spellings = vec![spelled(mixed.filter(|word| accepts(word)).collect())];
        let plain = spelled(plain.iter().filter(|word| accepts(word)).collect());
        if plain.words != spellings[0].words {
            spellings.push(plain);
        }
        spellings.retain(|it| !it.words.is_empty());

        let mut first = None;
        for separator in Separator::all(&self.separator) {
            for spelling in &spellings {
                let phrases = separator.between(spelling);
                if !accepts(&phrases.separator) || phrases.check_separator().is_err() {
                    continue;
                }
                if phrases.mismatches(site).is_empty() {
                    return phrases;
                }
                first.get_or_insert(phrases);
            }
        }
        first.unwrap_or_else(|| self.clone())
    }
}

enum Separator {
    Symbol(String),
    Digit,
}

impl Separator {
    fn all(own: &str) -> impl Iterator<Item = Self> {
        let others = SEPARATORS.chars().map(String::from);
        std::iter::once(own.to_owned())
            .chain(others)
            .map(Self::Symbol)
            .chain([Self::Digit])
    }

    fn between(&self, spelling: &PassphraseProfile) -> PassphraseProfile {
        match self {
            Self::Symbol(separator) => PassphraseProfile {
                separator: separator.clone(),
                ..spelling.clone()
            },
            // It takes the place of the one in a word. Another word makes up for
            // it always being the same.
            Self::Digit => PassphraseProfile {
                separator: DIGIT.to_owned(),
                number: false,
                count: spelling.count.saturating_add(1),
                ..spelling.clone()
            },
        }
    }
}

fn unaccented(word: &str) -> String {
    word.chars().map(without_accent).collect()
}
