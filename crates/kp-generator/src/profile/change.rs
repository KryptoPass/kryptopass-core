//! What a person changes in a profile before using it.

use std::num::NonZeroU32;

use kryptopass_unicode::v17;
use unicode_normalization::UnicodeNormalization;

use super::{CharacterGoal, Profile, Rules};
use crate::charset::CharSet;
use crate::site::{SitePolicy, SiteRules};

/// Characters by what they are, in any alphabet. Those without case, such as
/// kana, are in none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharacterClass {
    Lowercase,
    Uppercase,
    Digits,
    /// Punctuation and symbols.
    Symbols,
}

impl CharacterClass {
    fn characters(self) -> CharSet {
        let categories: &[&str] = match self {
            Self::Lowercase => &["Ll"],
            Self::Uppercase => &["Lu", "Lt"],
            Self::Digits => &["N"],
            Self::Symbols => &["P", "S"],
        };
        let ranges = categories.iter().filter_map(|it| v17::category_ranges(it));
        CharSet::from_ranges(ranges.flatten())
    }
}

impl Profile {
    /// The same profile for exactly this many characters, or words in a
    /// passphrase.
    #[must_use]
    pub fn with_size(mut self, size: NonZeroU32) -> Self {
        match &mut self.rules {
            Rules::Characters(rules) => {
                rules.goal = CharacterGoal::Length {
                    min: size.get(),
                    max: size.get(),
                };
            }
            Rules::Passphrase(rules) => rules.count = size.get(),
        }
        self
    }

    /// The same profile without a class of characters. It stops requiring
    /// the sets that are left empty. Passphrases stay as they are.
    #[must_use]
    pub fn without(self, class: CharacterClass) -> Self {
        self.leaving_out(&class.characters())
    }

    /// Like [`Profile::without`], for each character of a text.
    #[must_use]
    pub fn excluding(self, characters: &str) -> Self {
        self.leaving_out(&characters.nfc().collect())
    }

    /// The same profile for the pages of a site. Passphrases use only the words
    /// that it takes, and another separator if it refuses theirs. Passwords stay
    /// as they are: the analysis already chooses their characters.
    #[must_use]
    pub fn fitting(mut self, policy: &SitePolicy) -> Self {
        if let Rules::Passphrase(rules) = &mut self.rules {
            *rules = rules.fitted(&SiteRules::from(policy));
        }
        self
    }

    fn leaving_out(mut self, characters: &CharSet) -> Self {
        if let Rules::Characters(rules) = &mut self.rules {
            rules.excluded = rules.excluded.union(characters);
            let excluded = &rules.excluded;
            rules
                .quotas
                .retain(|quota| !quota.characters.subtract(excluded).is_empty());
        }
        self
    }
}
