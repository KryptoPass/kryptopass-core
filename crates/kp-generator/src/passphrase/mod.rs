//! Passphrases: words from one or more lists, told apart by a separator.

mod dictionary;
mod fit;

use std::collections::{BTreeMap, BTreeSet};

use unicode_normalization::UnicodeNormalization;

use crate::alphabet::{selectable, unstable_in};
use crate::charset::CharSet;
use crate::count::{Phrase, PhraseLimits};
use crate::problem::{count_in, longest_run};
use crate::profile::ParseErrorKind;
use crate::site::SiteRules;

pub(crate) use dictionary::dictionary;

/// How words are written.
#[derive(Clone, Debug)]
pub(crate) struct Style {
    pub(crate) separator: String,
    pub(crate) capitalize: bool,
    /// Adds a digit to one of the words.
    pub(crate) number: bool,
    /// Keeps the original spelling.
    pub(crate) accents: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct PassphraseProfile {
    pub(crate) count: u32,
    pub(crate) separator: String,
    pub(crate) number: bool,
    /// As they are written, sorted and without duplicates.
    words: Vec<String>,
}

/// What a site asks that no passphrase of a profile, or not all of them,
/// can give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mismatch {
    /// Only this many of its characters are accepted.
    Characters {
        available: u32,
    },
    /// The quota at this index.
    Quota {
        index: usize,
    },
    MaxConsecutive {
        limit: u32,
    },
}

impl PassphraseProfile {
    pub(crate) fn new<'a>(
        words: impl IntoIterator<Item = &'a str>,
        count: u32,
        style: Style,
    ) -> Result<Self, ParseErrorKind> {
        let words: BTreeSet<String> = words
            .into_iter()
            .map(|word| written(word, &style))
            .filter(|word| !word.is_empty())
            .collect();
        let profile = Self {
            count,
            separator: style.separator,
            number: style.number,
            words: words.into_iter().collect(),
        };
        profile.check_separator()?;
        Ok(profile)
    }

    /// Checks that each passphrase can be split back into its words in only
    /// one way, so that different choices never give the same text, and that
    /// joining them keeps the text in NFC.
    fn check_separator(&self) -> Result<(), ParseErrorKind> {
        let separator = self.separator.as_str();
        let Some(first) = separator.chars().next() else {
            return Err(ParseErrorKind::EmptySeparator);
        };
        for character in separator.chars() {
            if character != ' ' && !selectable().contains(character) {
                return Err(ParseErrorKind::ForbiddenCharacter {
                    code_point: character.into(),
                });
            }
        }
        // Only the first character of a text can join what comes before it.
        let starts = self.words.iter().filter_map(|word| word.chars().next());
        let starts: CharSet = starts.chain([first]).collect();
        let changed = separator
            .nfc()
            .zip(separator.chars())
            .find(|(nfc, it)| nfc != it);
        if let Some(character) = unstable_in(&starts).or(changed.map(|(_, it)| it)) {
            return Err(ParseErrorKind::UnstableCharacter {
                code_point: character.into(),
            });
        }
        let is_digit = |character: char| character.is_ascii_digit();
        let digits_touch = self.number
            && (separator.starts_with(is_digit)
                || separator.ends_with(is_digit)
                || self.words.iter().any(|word| word.ends_with(is_digit)));
        // The separator has to appear first right where each word ends. That
        // it is not inside a word is not enough: with `kk`, `win·know` and
        // `wink·now` would both be `winkkknow`.
        let ends_cleanly = |word: &str| {
            let joined = format!("{word}{separator}");
            joined.find(separator) == Some(word.len())
        };
        let clean = self.words.iter().all(|word| {
            // It can only appear earlier where its first character does.
            let may_be_early = word.contains(first) || (self.number && is_digit(first));
            !may_be_early
                || ends_cleanly(word)
                    && (!self.number
                        || ('0'..='9').all(|digit| ends_cleanly(&format!("{word}{digit}"))))
        });
        if digits_touch || !clean {
            return Err(ParseErrorKind::AmbiguousSeparator);
        }
        Ok(())
    }

    pub(crate) fn model(&self, limits: PhraseLimits) -> Phrase {
        Phrase::new(&self.words, &self.separator, self.number, limits)
    }

    /// The site's limits that some passphrase would exceed.
    pub(crate) fn limits(&self, site: &SiteRules) -> PhraseLimits {
        let [(shortest, longest), (_, largest)] = self.sizes();
        PhraseLimits {
            min_length: site.min_length.filter(|min| *min > shortest),
            max_length: site.max_length.filter(|max| *max < longest),
            max_bytes: site.max_bytes.filter(|max| *max < largest),
        }
    }

    /// The fewest and the most characters, and then bytes, of a passphrase.
    pub(crate) fn sizes(&self) -> [(u32, u32); 2] {
        let characters = |text: &str| text.chars().count();
        [self.extremes(characters), self.extremes(str::len)]
            .map(|(min, max)| (saturated(min), saturated(max)))
    }

    /// The smallest and greatest total of something that adds up word by
    /// word, without the digit.
    fn extremes_of_words(&self, measure: impl Fn(&str) -> usize) -> (usize, usize) {
        let count = self.count as usize;
        let separators = (count - 1).saturating_mul(measure(&self.separator));
        let words = || self.words.iter().map(|word| measure(word));
        let total = |word: Option<usize>| {
            count
                .saturating_mul(word.unwrap_or(0))
                .saturating_add(separators)
        };
        (total(words().min()), total(words().max()))
    }

    fn extremes(&self, measure: impl Fn(&str) -> usize) -> (usize, usize) {
        let digit = |value: usize| value.saturating_add(usize::from(self.number));
        let (min, max) = self.extremes_of_words(measure);
        (digit(min), digit(max))
    }

    /// What the site asks that some passphrase would not follow. Sizes are
    /// left to the count, which can leave out those that do not fit; for the
    /// rest, either all of them comply or the site needs a password.
    pub(crate) fn mismatches(&self, site: &SiteRules) -> Vec<Mismatch> {
        let mut mismatches = Vec::new();
        let texts = || self.words.iter().chain([&self.separator]);
        let mut used: CharSet = texts().flat_map(|text| text.chars()).collect();
        let digits: CharSet = ('0'..='9').collect();
        if self.number {
            used = used.union(&digits);
        }
        let accepted: CharSet = used
            .iter()
            .filter(|it| site.accepts_character(*it))
            .collect();
        if accepted != used {
            mismatches.push(Mismatch::Characters {
                available: accepted.len(),
            });
        }
        for (index, quota) in site.quotas.iter().enumerate() {
            let (min, max) = self.extremes_of_words(|text| count_in(text, &quota.characters));
            let digits = digits.intersect(&quota.characters).len();
            let always = usize::from(self.number && digits == 10);
            let ever = usize::from(self.number && digits > 0);
            if min + always < quota.min as usize
                || quota
                    .max
                    .is_some_and(|limit| max.saturating_add(ever) > limit as usize)
            {
                mismatches.push(Mismatch::Quota { index });
            }
        }
        if let Some(limit) = site.max_consecutive {
            if self.longest_run() > limit as usize {
                mismatches.push(Mismatch::MaxConsecutive { limit });
            }
        }
        mismatches
    }

    /// The most times in a row that a character can appear in a passphrase.
    fn longest_run(&self) -> usize {
        let mut words = Runs::default();
        for word in &self.words {
            words.add(word);
        }
        if self.number {
            // No word ends in a digit and no separator starts with one, so a
            // digit only cuts the run at the end of a word.
            words.inside = words.inside.max(1);
        }
        let mut separators = Runs::default();
        separators.add(&self.separator);

        let mut longest = 0;
        let mut open: BTreeMap<char, usize> = BTreeMap::new();
        for position in 0..self.count as usize * 2 - 1 {
            let part = if position % 2 == 0 {
                &words
            } else {
                &separators
            };
            longest = longest.max(part.inside);
            let mut next = part.end.clone();
            for (character, before) in open {
                if let Some(start) = part.start.get(&character) {
                    longest = longest.max(before + start);
                }
                if let Some(whole) = part.whole.get(&character) {
                    let run = next.entry(character).or_default();
                    *run = (*run).max(before + whole);
                }
            }
            open = next;
        }
        longest
    }

    /// Whether `text` is one of these passphrases, found by splitting it.
    pub(crate) fn accepts(&self, text: &str) -> bool {
        let mut digits = 0;
        let mut words = 0;
        let known = text.split(self.separator.as_str()).all(|part| {
            words += 1;
            let is_word = |word: &str| {
                self.words
                    .binary_search_by(|it| it.as_str().cmp(word))
                    .is_ok()
            };
            if is_word(part) {
                return true;
            }
            digits += 1;
            part.strip_suffix(|last: char| last.is_ascii_digit())
                .is_some_and(is_word)
        });
        known && words == self.count && digits == u32::from(self.number)
    }
}

#[cfg(test)]
impl PassphraseProfile {
    /// The same profile with other words, one per line, already written.
    pub(crate) fn with_words(mut self, words: &str) -> Self {
        let words: BTreeSet<String> = words.lines().map(str::to_owned).collect();
        self.words = words.into_iter().collect();
        self
    }
}

/// The longest runs of each character in a group of texts.
#[derive(Default)]
struct Runs {
    inside: usize,
    start: BTreeMap<char, usize>,
    end: BTreeMap<char, usize>,
    /// Texts that are a single run.
    whole: BTreeMap<char, usize>,
}

impl Runs {
    fn add(&mut self, text: &str) {
        let (Some(first), Some(last)) = (text.chars().next(), text.chars().next_back()) else {
            return;
        };
        let length = text.chars().count();
        let start = text.chars().take_while(|it| *it == first).count();
        let end = text.chars().rev().take_while(|it| *it == last).count();
        self.inside = self.inside.max(longest_run(text));
        let raise = |runs: &mut BTreeMap<char, usize>, character, run: usize| {
            let longest = runs.entry(character).or_default();
            *longest = run.max(*longest);
        };
        raise(&mut self.start, first, start);
        raise(&mut self.end, last, end);
        if start == length {
            raise(&mut self.whole, first, length);
        }
    }
}

/// A word of a list as the passphrase writes it.
fn written(word: &str, style: &Style) -> String {
    let word: String = if style.accents {
        word.nfc().collect()
    } else {
        word.nfc().map(without_accent).collect()
    };
    if !style.capitalize {
        return word;
    }
    let mut characters = word.chars();
    let first = characters.next().into_iter().flat_map(char::to_uppercase);
    first.chain(characters).nfc().collect()
}

/// Vowels lose their accents. `ñ` and `ç` are letters of their own, and
/// removing every mark would turn `año` into `ano`.
fn without_accent(letter: char) -> char {
    let base = std::iter::once(letter).nfd().next().unwrap_or(letter);
    if matches!(base.to_ascii_lowercase(), 'a' | 'e' | 'i' | 'o' | 'u' | 'y') {
        base
    } else {
        letter
    }
}

fn saturated(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}
