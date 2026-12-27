//! A choice of length with everything needed to draw from it.

use std::fmt;

use kryptopass_secure_memory::SensitiveText;
use num_bigint::BigUint;

use crate::count::{Characters, Phrase, Pick, SecretIndex, Table, WordPick, log2};
use crate::passphrase::PassphraseProfile;
use crate::problem::Problem;
use crate::profile::ProfileKind;
use crate::site::SiteRules;

/// What will be generated: every output that follows the rules, each with the
/// same probability. Only [`crate::analyze`] creates it.
pub struct Plan {
    size: PlanSize,
    outcomes: BigUint,
    source: Source,
}

// The bindings for mobile apps share plans between threads.
const _: () = {
    const fn is_shareable<T: Send + Sync>() {}
    is_shareable::<Plan>();
};

/// The size of the secrets of a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanSize {
    Characters(u32),
    Words(u32),
}

/// How hard a secret is to guess for someone who can try without limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

pub(crate) enum Source {
    Characters {
        kind: ProfileKind,
        table: Table<Pick>,
        model: Characters,
        problem: Problem,
    },
    Passphrase {
        table: Table<WordPick>,
        model: Phrase,
        profile: PassphraseProfile,
        site: Option<SiteRules>,
    },
}

impl Plan {
    pub(crate) fn new(size: PlanSize, outcomes: BigUint, source: Source) -> Self {
        Self {
            size,
            outcomes,
            source,
        }
    }

    #[must_use]
    pub fn kind(&self) -> ProfileKind {
        match &self.source {
            Source::Characters { kind, .. } => *kind,
            Source::Passphrase { .. } => ProfileKind::Passphrase,
        }
    }

    #[must_use]
    pub fn size(&self) -> PlanSize {
        self.size
    }

    /// Exact entropy of the generation, for someone who knows the profile and
    /// the site. Rounding it can make it look like it reaches a goal that it
    /// does not: [`crate::AnalysisResult`] already compared the exact count.
    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        log2(&self.outcomes)
    }

    /// `None` for a PIN: it is for places that count the attempts.
    #[must_use]
    pub fn strength(&self) -> Option<Strength> {
        if self.kind() == ProfileKind::Pin {
            return None;
        }
        Some(match self.entropy_bits() {
            ..50.0 => Strength::Weak,
            ..70.0 => Strength::Fair,
            ..100.0 => Strength::Strong,
            _ => Strength::VeryStrong,
        })
    }

    /// Whether there is only one possible output, which makes it predictable.
    #[must_use]
    pub fn is_single_outcome(&self) -> bool {
        self.outcomes == BigUint::from(1_u32)
    }

    pub(crate) fn outcomes(&self) -> &BigUint {
        &self.outcomes
    }

    /// The output at a position, or `None` if there are not as many.
    pub(crate) fn output(&self, index: SecretIndex) -> Option<SensitiveText> {
        // With enough room from the start, the text never moves and leaves no
        // copy behind.
        match &self.source {
            Source::Characters { table, model, .. } => {
                let PlanSize::Characters(length) = self.size else {
                    return None;
                };
                let mut text = SensitiveText::with_capacity(length as usize * char::MAX.len_utf8());
                let mut previous = None;
                table.unrank(index, |pick, option| {
                    previous = Some(model.character(pick, option, previous)?);
                    text.push(previous?);
                    Some(())
                })?;
                Some(text)
            }
            Source::Passphrase {
                table,
                model,
                profile,
                ..
            } => {
                let [_, (_, largest)] = profile.sizes();
                let mut text = SensitiveText::with_capacity(largest as usize);
                table.unrank(index, |pick, option| {
                    let (word, digit) = model.word(pick, option)?;
                    if !text.is_empty() {
                        text.push_str(&profile.separator);
                    }
                    text.push_str(word);
                    if let Some(digit) = digit {
                        text.push(char::from_digit(digit, 10)?);
                    }
                    Some(())
                })?;
                Some(text)
            }
        }
    }

    /// Checks an output against the rules themselves, not against the counts
    /// it came from.
    pub(crate) fn accepts(&self, text: &str) -> bool {
        let follows_rules = match (&self.source, self.size) {
            (Source::Characters { problem, .. }, PlanSize::Characters(length)) => {
                text.chars().count() == length as usize && problem.accepts(text)
            }
            (Source::Passphrase { profile, site, .. }, PlanSize::Words(_)) => {
                profile.accepts(text)
                    && site
                        .as_ref()
                        .is_none_or(|site| site.violations(text, text.len()).is_empty())
            }
            _ => false,
        };
        follows_rules && unicode_normalization::is_nfc(text)
    }
}

impl fmt::Debug for Plan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Plan")
            .field("kind", &self.kind())
            .field("size", &self.size)
            .field("outcomes", &self.outcomes)
            .finish_non_exhaustive()
    }
}
