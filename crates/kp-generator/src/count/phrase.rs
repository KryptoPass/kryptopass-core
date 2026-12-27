//! Passphrases, one word at a time.

use std::collections::BTreeMap;

use super::Model;

/// The sizes a site accepts for the whole passphrase.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PhraseLimits {
    pub(crate) min_length: Option<u32>,
    pub(crate) max_length: Option<u32>,
    pub(crate) max_bytes: Option<u32>,
}

/// Words of the same size, which no limit can tell apart.
struct Group {
    words: Vec<String>,
    /// In characters and in bytes, with a separator.
    size: (u32, u32),
}

pub(crate) struct Phrase {
    groups: Vec<Group>,
    /// Whether one of the words carries a digit.
    number: bool,
    /// They count one separator per word, one more than a passphrase has.
    limits: PhraseLimits,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct State {
    number: bool,
    /// Used so far. They stay at zero when nothing limits them.
    characters: u32,
    bytes: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WordPick {
    group: usize,
    number: bool,
}

const DIGITS: u32 = 10;

impl Phrase {
    pub(crate) fn new(
        words: &[String],
        separator: &str,
        number: bool,
        limits: PhraseLimits,
    ) -> Self {
        let separator = size(separator);
        let mut groups: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
        for word in words {
            let (characters, bytes) = size(word);
            groups
                .entry((characters + separator.0, bytes + separator.1))
                .or_default()
                .push(word.clone());
        }
        let raised = |limit: Option<u32>, by| limit.map(|limit: u32| limit.saturating_add(by));
        Self {
            groups: groups
                .into_iter()
                .map(|(size, words)| Group { words, size })
                .collect(),
            number,
            limits: PhraseLimits {
                min_length: raised(limits.min_length, separator.0),
                max_length: raised(limits.max_length, separator.0),
                max_bytes: raised(limits.max_bytes, separator.1),
            },
        }
    }

    /// The word, and the digit after it, that take the place `option`.
    pub(crate) fn word(&self, pick: WordPick, option: u32) -> Option<(&str, Option<u32>)> {
        let (word, digit) = if pick.number {
            (option / DIGITS, Some(option % DIGITS))
        } else {
            (option, None)
        };
        let words = &self.groups.get(pick.group)?.words;
        Some((words.get(usize::try_from(word).ok()?)?, digit))
    }
}

/// In characters and in bytes. Words are far shorter than `u32::MAX`.
fn size(text: &str) -> (u32, u32) {
    (text.chars().count() as u32, text.len() as u32)
}

impl Model for Phrase {
    type State = State;
    type Choice = WordPick;

    fn start(&self) -> State {
        State {
            number: self.number,
            characters: 0,
            bytes: 0,
        }
    }

    fn moves(&self, state: &State) -> Vec<(WordPick, u32, State)> {
        let limits = &self.limits;
        let mut moves = Vec::new();
        for (id, group) in self.groups.iter().enumerate() {
            for number in [false, true] {
                if number && !state.number {
                    continue;
                }
                let characters = state.characters + group.size.0 + u32::from(number);
                let bytes = state.bytes + group.size.1 + u32::from(number);
                if limits.max_length.is_some_and(|max| characters > max)
                    || limits.max_bytes.is_some_and(|max| bytes > max)
                {
                    continue;
                }
                let next = State {
                    number: state.number && !number,
                    characters: match (limits.max_length, limits.min_length) {
                        (Some(_), _) => characters,
                        (None, Some(min)) => characters.min(min),
                        (None, None) => 0,
                    },
                    bytes: if limits.max_bytes.is_some() { bytes } else { 0 },
                };
                let words = group.words.len() as u32;
                let options = if number { words * DIGITS } else { words };
                moves.push((WordPick { group: id, number }, options, next));
            }
        }
        moves
    }

    fn accepts(&self, state: &State) -> bool {
        !state.number && state.characters >= self.limits.min_length.unwrap_or(0)
    }

    fn is_dead(&self, state: &State, remaining: u32) -> bool {
        let number = u32::from(state.number);
        let smallest = |size: fn(&Group) -> u32| {
            let word = self.groups.iter().map(size).min().unwrap_or(0);
            word.saturating_mul(remaining).saturating_add(number)
        };
        let exceeds = |used: u32, left: u32, max: Option<u32>| {
            max.is_some_and(|max| used.saturating_add(left) > max)
        };
        exceeds(
            state.characters,
            smallest(|group| group.size.0),
            self.limits.max_length,
        ) || exceeds(
            state.bytes,
            smallest(|group| group.size.1),
            self.limits.max_bytes,
        )
    }
}
