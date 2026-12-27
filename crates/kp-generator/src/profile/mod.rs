//! What a person wants to generate, read from a TOML file.

mod change;
mod error;
mod parse;
mod selector;
mod sets;
mod toml;

pub use change::CharacterClass;
pub use error::{ParseError, ParseErrorKind};
pub use parse::parse_profile;

use crate::alphabet::Lookalikes;
use crate::charset::CharSet;
use crate::passphrase::PassphraseProfile;
use crate::problem::Quota;

/// The kind of secret a profile generates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileKind {
    Password,
    Passphrase,
    Pin,
}

/// What a profile asks for. The site's limits are not part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goal {
    /// The greatest possible length between both, included.
    Length { min: u32, max: u32 },
    /// The smallest length that gives at least these bits.
    Entropy { bits: u32 },
    /// A passphrase of this many words.
    Words { count: u32 },
}

/// A valid profile. Only [`parse_profile`] creates it.
#[derive(Clone, Debug)]
pub struct Profile {
    pub(crate) name: Option<String>,
    pub(crate) kind: ProfileKind,
    pub(crate) rules: Rules,
}

#[derive(Clone, Debug)]
pub(crate) enum Rules {
    Characters(CharacterProfile),
    Passphrase(PassphraseProfile),
}

/// The rules of a password or a PIN.
#[derive(Clone, Debug)]
pub(crate) struct CharacterProfile {
    pub(crate) goal: CharacterGoal,
    /// Before leaving anything out.
    pub(crate) characters: CharSet,
    pub(crate) excluded: CharSet,
    pub(crate) lookalikes: Lookalikes,
    /// Only those that limit something.
    pub(crate) quotas: Vec<Quota>,
    pub(crate) max_consecutive: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CharacterGoal {
    Length { min: u32, max: u32 },
    Entropy { bits: u32 },
}

impl Profile {
    /// The name in the file, if it has one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    #[must_use]
    pub fn kind(&self) -> ProfileKind {
        self.kind
    }

    /// The letters that are not English, empty for a passphrase.
    #[must_use]
    pub fn other_letters(&self) -> String {
        match &self.rules {
            Rules::Characters(rules) => rules
                .characters
                .iter()
                .filter(|character| !character.is_ascii() && character.is_alphabetic())
                .collect(),
            Rules::Passphrase(_) => String::new(),
        }
    }

    #[must_use]
    pub fn goal(&self) -> Goal {
        match &self.rules {
            Rules::Characters(rules) => match rules.goal {
                CharacterGoal::Length { min, max } => Goal::Length { min, max },
                CharacterGoal::Entropy { bits } => Goal::Entropy { bits },
            },
            Rules::Passphrase(rules) => Goal::Words { count: rules.count },
        }
    }
}
