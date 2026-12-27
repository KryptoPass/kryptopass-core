//! Passwords and PINs, one character at a time.

use super::Model;
use crate::charset::CharSet;
use crate::problem::Problem;

/// Characters that the rules cannot tell apart, except by being the same as
/// the previous one.
struct Group {
    characters: CharSet,
    size: u32,
    /// Zero unless bytes are limited.
    bytes: u32,
    /// The minimums and maximums each of its characters counts for.
    mins: Vec<usize>,
    maxs: Vec<usize>,
}

pub(crate) struct Characters {
    groups: Vec<Group>,
    mins: Vec<u32>,
    maxs: Vec<u32>,
    max_bytes: Option<u32>,
    max_consecutive: Option<u32>,
}

/// What a password still has to respect after some characters.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct State {
    /// Characters still required, by quota.
    mins: Vec<u32>,
    /// Characters still allowed, by quota.
    maxs: Vec<u32>,
    bytes: u32,
    /// Group of the last character and how many times in a row it appears.
    run: Option<(usize, u32)>,
}

/// Which characters of a group can come next.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Pick {
    Any {
        group: usize,
    },
    /// The previous character again.
    Repeat,
    /// Any except the previous one, which is in the same group.
    Other {
        group: usize,
    },
}

/// UTF-8 length of each range of code points.
const ENCODED: [(u32, (u32, u32)); 4] = [
    (1, (0, 0x7F)),
    (2, (0x80, 0x7FF)),
    (3, (0x800, 0xFFFF)),
    (4, (0x1_0000, 0x10_FFFF)),
];

/// Characters in the same quotas and, when bytes are limited, of the same
/// size.
struct Part {
    signature: Vec<bool>,
    bytes: u32,
    characters: CharSet,
}

impl Part {
    /// The characters outside and inside a quota.
    fn split(self, quota: &CharSet) -> impl Iterator<Item = Self> {
        let Self {
            signature,
            bytes,
            characters,
        } = self;
        [
            (false, characters.subtract(quota)),
            (true, characters.intersect(quota)),
        ]
        .into_iter()
        .filter(|(_, characters)| !characters.is_empty())
        .map(move |(inside, characters)| Self {
            signature: signature.iter().copied().chain([inside]).collect(),
            bytes,
            characters,
        })
    }
}

/// Where the states keep the minimum and the maximum of a quota.
struct Counted {
    min: Option<usize>,
    max: Option<usize>,
}

impl Characters {
    /// The model for passwords of at most `longest` characters. Rules that
    /// cannot matter within that length take no part in the states.
    pub(crate) fn new(problem: &Problem, longest: u32) -> Self {
        let (max_bytes, mut parts) = by_size(problem, longest);
        let (mut mins, mut maxs) = (Vec::new(), Vec::new());
        let mut counted = Vec::new();
        for quota in &problem.quotas {
            let min = Some(quota.min).filter(|min| *min > 0);
            let max = quota.max.filter(|max| *max < longest);
            if min.is_none() && max.is_none() {
                continue;
            }
            let store = |values: &mut Vec<u32>, value: Option<u32>| {
                values.extend(value);
                value.map(|_| values.len() - 1)
            };
            counted.push(Counted {
                min: store(&mut mins, min),
                max: store(&mut maxs, max),
            });
            parts = parts
                .into_iter()
                .flat_map(|part| part.split(&quota.characters))
                .collect();
        }
        // The same groups in the same order, however the rules are written.
        parts.sort_unstable_by(|left, right| {
            (&left.signature, left.bytes).cmp(&(&right.signature, right.bytes))
        });
        let groups = parts
            .into_iter()
            .map(|part| {
                let own = || {
                    let quotas = part.signature.iter().zip(&counted);
                    quotas
                        .filter(|(inside, _)| **inside)
                        .map(|(_, quota)| quota)
                };
                Group {
                    size: part.characters.len(),
                    bytes: part.bytes,
                    mins: own().filter_map(|quota| quota.min).collect(),
                    maxs: own().filter_map(|quota| quota.max).collect(),
                    characters: part.characters,
                }
            })
            .collect();
        Self {
            groups,
            mins,
            maxs,
            max_bytes,
            max_consecutive: problem.max_consecutive.filter(|limit| *limit < longest),
        }
    }

    /// How many quotas the states keep track of.
    pub(crate) fn quotas(&self) -> usize {
        self.mins.len().max(self.maxs.len())
    }

    /// The character that takes the place `option` of a choice.
    pub(crate) fn character(
        &self,
        pick: Pick,
        option: u32,
        previous: Option<char>,
    ) -> Option<char> {
        match pick {
            Pick::Any { group } => self.groups.get(group)?.characters.nth(option),
            Pick::Repeat => previous,
            Pick::Other { group } => {
                let characters = &self.groups.get(group)?.characters;
                let skipped = characters.position(previous?)?;
                characters.nth(option + u32::from(option >= skipped))
            }
        }
    }

    /// `state` after a character of `group`, or `None` if a rule forbids it.
    fn after(&self, state: &State, group: &Group) -> Option<State> {
        let mut next = state.clone();
        next.bytes = state.bytes.checked_sub(group.bytes)?;
        for max in &group.maxs {
            next.maxs[*max] = next.maxs[*max].checked_sub(1)?;
        }
        for min in &group.mins {
            next.mins[*min] = next.mins[*min].saturating_sub(1);
        }
        Some(next)
    }
}

/// The alphabet, divided by encoded size only if the limit in bytes, which is
/// returned too, can matter.
fn by_size(problem: &Problem, longest: u32) -> (Option<u32>, Vec<Part>) {
    let part = |bytes, characters| Part {
        signature: Vec::new(),
        bytes,
        characters,
    };
    let sizes: Vec<Part> = ENCODED
        .into_iter()
        .map(|(bytes, range)| {
            let encoded = CharSet::from_ranges([range]);
            part(bytes, problem.characters.intersect(&encoded))
        })
        .filter(|part| !part.characters.is_empty())
        .collect();
    let largest = sizes.last().map_or(0, |part| part.bytes);
    // With a single size, a limit in bytes is one in characters, and
    // `Problem::max_length` already takes it into account.
    let max_bytes = problem
        .max_bytes
        .filter(|limit| sizes.len() > 1 && *limit < largest.saturating_mul(longest));
    match max_bytes {
        Some(_) => (max_bytes, sizes),
        None => {
            let whole = part(0, problem.characters.clone());
            let used = Some(whole).filter(|part| !part.characters.is_empty());
            (None, used.into_iter().collect())
        }
    }
}

impl Model for Characters {
    type State = State;
    type Choice = Pick;

    fn start(&self) -> State {
        State {
            mins: self.mins.clone(),
            maxs: self.maxs.clone(),
            bytes: self.max_bytes.unwrap_or(0),
            run: None,
        }
    }

    fn moves(&self, state: &State) -> Vec<(Pick, u32, State)> {
        let mut moves = Vec::new();
        for (id, group) in self.groups.iter().enumerate() {
            let Some(next) = self.after(state, group) else {
                continue;
            };
            let Some(limit) = self.max_consecutive else {
                moves.push((Pick::Any { group: id }, group.size, next));
                continue;
            };
            let mut push = |pick, options, run| {
                if options > 0 && run <= limit {
                    let run = Some((id, run));
                    moves.push((
                        pick,
                        options,
                        State {
                            run,
                            ..next.clone()
                        },
                    ));
                }
            };
            match state.run {
                Some((last, run)) if last == id => {
                    push(Pick::Repeat, 1, run + 1);
                    push(Pick::Other { group: id }, group.size - 1, 1);
                }
                _ => push(Pick::Any { group: id }, group.size, 1),
            }
        }
        moves
    }

    fn accepts(&self, state: &State) -> bool {
        state.mins.iter().all(|min| *min == 0)
    }

    fn is_dead(&self, state: &State, remaining: u32) -> bool {
        let smallest = self.groups.iter().map(|group| group.bytes).min();
        state.mins.iter().any(|min| *min > remaining)
            || smallest.unwrap_or(0).saturating_mul(remaining) > state.bytes
    }
}
