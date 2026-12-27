//! Counting the outputs that follow the rules, and finding the one at a
//! given position.
//!
//! A [`Model`] describes how an output is built step by step. For each number
//! of steps left, [`Counter`] works out in how many ways each state can be
//! completed. The same counts then lead from a position to its output, so
//! every output has exactly one.

mod characters;
mod index;
mod phrase;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use num_bigint::BigUint;

pub(crate) use characters::{Characters, Pick};
pub(crate) use index::SecretIndex;
pub(crate) use phrase::{Phrase, PhraseLimits, WordPick};

use crate::budget::{BudgetLimit, ComputeBudget, Meter};

/// How outputs are built. States hold only what the remaining steps depend
/// on, and moves always come in the same order.
pub(crate) trait Model {
    type State: Ord;
    type Choice: Copy;

    fn start(&self) -> Self::State;
    fn moves(&self, state: &Self::State) -> Vec<(Self::Choice, u32, Self::State)>;
    /// Whether an output can end here.
    fn accepts(&self, state: &Self::State) -> bool;
    /// Whether it is already certain that no output ends in `remaining` steps.
    fn is_dead(&self, state: &Self::State, remaining: u32) -> bool;
}

/// A step that `options` different characters or words can take.
struct Move<C> {
    choice: C,
    options: u32,
    next: usize,
}

pub(crate) struct Counter<M: Model> {
    model: M,
    ids: BTreeMap<Arc<M::State>, usize>,
    states: Vec<Arc<M::State>>,
    moves: BTreeMap<usize, Vec<Move<M::Choice>>>,
    /// By steps left, the completions of each state. Dead ones are missing.
    completions: Vec<BTreeMap<usize, BigUint>>,
    meter: Meter,
}

const START: usize = 0;

impl<M: Model> Counter<M> {
    pub(crate) fn new(model: M, meter: Meter) -> Self {
        let start = Arc::new(model.start());
        Self {
            model,
            ids: BTreeMap::from([(Arc::clone(&start), START)]),
            states: vec![start],
            moves: BTreeMap::new(),
            completions: Vec::new(),
            meter,
        }
    }

    pub(crate) fn budget(&self) -> &ComputeBudget {
        &self.meter.budget
    }

    pub(crate) fn into_meter(self) -> Meter {
        self.meter
    }

    /// How many outputs take exactly `length` steps. Work done for other
    /// lengths is reused.
    pub(crate) fn count(&mut self, length: u32) -> Result<BigUint, BudgetLimit> {
        if length > self.meter.budget.max_length {
            return Err(BudgetLimit::Length);
        }
        let length = length as usize;
        while self.completions.len() <= length {
            self.completions.push(BTreeMap::new());
        }
        if self.is_dead(START, length) {
            return Ok(BigUint::ZERO);
        }
        // Forwards, the states whose completions are not known yet; then
        // backwards, from the end of the output, their completions.
        let mut pending = vec![BTreeSet::new(); length + 1];
        if !self.completions[length].contains_key(&START) {
            pending[length].insert(START);
        }
        for remaining in (0..=length).rev() {
            for state in std::mem::take(&mut pending[remaining]) {
                self.meter.state()?;
                pending[remaining].insert(state);
                if remaining == 0 {
                    continue;
                }
                for next in self.expand(state)? {
                    if !self.is_dead(next, remaining - 1)
                        && !self.completions[remaining - 1].contains_key(&next)
                    {
                        pending[remaining - 1].insert(next);
                    }
                }
            }
        }
        for (remaining, states) in pending.into_iter().enumerate() {
            for state in states {
                let total = self.completions_of(state, remaining);
                if total.bits() > u64::from(self.meter.budget.max_bigint_bits) {
                    return Err(BudgetLimit::BigintBits);
                }
                self.completions[remaining].insert(state, total);
            }
        }
        Ok(self.completions[length]
            .get(&START)
            .cloned()
            .unwrap_or_default())
    }

    /// Whether no output exists, of any length from one step up.
    pub(crate) fn is_impossible(&mut self) -> Result<bool, BudgetLimit> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![START];
        while let Some(state) = pending.pop() {
            self.meter.state()?;
            for next in self.expand(state)? {
                if self.model.accepts(&self.states[next]) {
                    return Ok(false);
                }
                if seen.insert(next) {
                    pending.push(next);
                }
            }
        }
        Ok(true)
    }

    /// Keeps only what drawing an output of `length` steps needs.
    pub(crate) fn into_table(mut self, length: u32) -> (M, Table<M::Choice>) {
        let length = length as usize;
        self.completions.truncate(length + 1);
        let mut needed = BTreeSet::from([START]);
        for completions in self.completions.iter_mut().rev() {
            completions.retain(|state, _| needed.contains(state));
            needed = completions
                .keys()
                .filter_map(|state| self.moves.get(state))
                .flatten()
                .map(|step| step.next)
                .collect();
        }
        let used: BTreeSet<usize> = self
            .completions
            .iter()
            .flat_map(BTreeMap::keys)
            .copied()
            .collect();
        self.moves.retain(|state, _| used.contains(state));
        let table = Table {
            moves: self.moves,
            completions: self.completions,
        };
        (self.model, table)
    }

    fn is_dead(&self, state: usize, remaining: usize) -> bool {
        // Lengths fit: `count` checked them against the budget.
        self.model.is_dead(&self.states[state], remaining as u32)
    }

    /// The states one step away.
    fn expand(&mut self, state: usize) -> Result<Vec<usize>, BudgetLimit> {
        if !self.moves.contains_key(&state) {
            let moves = self
                .model
                .moves(&self.states[state])
                .into_iter()
                .map(|(choice, options, next)| Move {
                    choice,
                    options,
                    next: self.intern(next),
                })
                .collect();
            self.moves.insert(state, moves);
        }
        let next: Vec<usize> = self
            .moves
            .get(&state)
            .into_iter()
            .flatten()
            .map(|step| step.next)
            .collect();
        self.meter.transitions(next.len())?;
        Ok(next)
    }

    fn intern(&mut self, state: M::State) -> usize {
        if let Some(id) = self.ids.get(&state) {
            return *id;
        }
        let state = Arc::new(state);
        let id = self.states.len();
        self.ids.insert(Arc::clone(&state), id);
        self.states.push(state);
        id
    }

    fn completions_of(&self, state: usize, remaining: usize) -> BigUint {
        if remaining == 0 {
            return u8::from(self.model.accepts(&self.states[state])).into();
        }
        let after = &self.completions[remaining - 1];
        self.moves
            .get(&state)
            .into_iter()
            .flatten()
            .filter_map(|step| Some(after.get(&step.next)? * step.options))
            .sum()
    }
}

/// The counts for one length.
pub(crate) struct Table<C> {
    moves: BTreeMap<usize, Vec<Move<C>>>,
    completions: Vec<BTreeMap<usize, BigUint>>,
}

impl<C: Copy> Table<C> {
    /// Passes the steps of the output at `index` to `take`, each with which
    /// of its options to use. `None` if the index is not below the count.
    pub(crate) fn unrank(
        &self,
        mut index: SecretIndex,
        mut take: impl FnMut(C, u32) -> Option<()>,
    ) -> Option<()> {
        let mut state = START;
        for completions in self.completions.iter().rev().skip(1) {
            // Each step owns as many consecutive positions as outputs follow.
            let (step, after) = self.moves.get(&state)?.iter().find_map(|step| {
                let after = completions.get(&step.next)?;
                let positions = after * step.options;
                if index.is_below(&positions) {
                    return Some((step, after));
                }
                index.subtract(&positions);
                None
            })?;
            take(step.choice, index.divide(after, step.options))?;
            state = step.next;
        }
        Some(())
    }
}

/// `log₂(count)`, for counts far beyond the range of `f64`.
pub(crate) fn log2(count: &BigUint) -> f64 {
    let dropped = count.bits().saturating_sub(64);
    let leading = (count >> dropped).iter_u64_digits().next().unwrap_or(0);
    libm::log2(leading as f64) + dropped as f64
}

/// Whether there are at least `2^bits` outputs.
pub(crate) fn reaches(count: &BigUint, bits: u32) -> bool {
    count.bits() > u64::from(bits)
}
