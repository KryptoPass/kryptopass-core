//! Choosing a length by counting what each one allows.

use num_bigint::BigUint;

use crate::budget::{BudgetLimit, Meter};
use crate::count::{Characters, Counter, reaches};
use crate::plan::{Plan, PlanSize, Source};
use crate::problem::Problem;
use crate::profile::{CharacterGoal, ProfileKind};

/// `Ok(None)` is a proof that there is none; not knowing is an error.
type Found = Result<Option<u32>, BudgetLimit>;

/// More quotas than this make each state too large to keep many of them.
const MAX_QUOTAS: usize = 64;

pub(super) struct Solver {
    problem: Problem,
    counter: Counter<Characters>,
    /// The greatest length that could have a solution, if there is one.
    max_length: Option<u32>,
}

impl Solver {
    pub(super) fn new(problem: Problem, meter: Meter) -> Result<Self, BudgetLimit> {
        let model = problem.model(meter.budget.max_length);
        if model.quotas() > MAX_QUOTAS {
            return Err(BudgetLimit::DpStates);
        }
        Ok(Self {
            max_length: problem.max_length(),
            counter: Counter::new(model, meter),
            problem,
        })
    }

    pub(super) fn into_meter(self) -> Meter {
        self.counter.into_meter()
    }

    pub(super) fn into_plan(mut self, kind: ProfileKind, length: u32) -> Result<Plan, BudgetLimit> {
        let outcomes = self.counter.count(length)?;
        let (model, table) = self.counter.into_table(length);
        let source = Source::Characters {
            kind,
            table,
            model,
            problem: self.problem,
        };
        Ok(Plan::new(PlanSize::Characters(length), outcomes, source))
    }

    /// The length that a goal asks for, if some length meets it.
    pub(super) fn achieve(&mut self, goal: CharacterGoal) -> Found {
        match goal {
            CharacterGoal::Length { min, max } => self.longest(min, max),
            CharacterGoal::Entropy { bits } => self.with_entropy(bits),
        }
    }

    /// The shortest length with any solution.
    pub(super) fn shortest(&mut self) -> Found {
        if self.is_hopeless() {
            return Ok(None);
        }
        for length in self.problem.min_length..=self.last() {
            if self.has_solutions(length)? {
                return Ok(Some(length));
            }
        }
        self.none_beyond()
    }

    /// The best length when the goal is known to be out of reach.
    pub(super) fn alternative(&mut self, goal: CharacterGoal) -> Found {
        if self.is_hopeless() {
            return Ok(None);
        }
        match goal {
            CharacterGoal::Length { min, max } => self.nearest(min, max),
            CharacterGoal::Entropy { .. } => self.with_most_outcomes(),
        }
    }

    fn longest(&mut self, min: u32, max: u32) -> Found {
        let first = min.max(self.problem.min_length);
        let last = self.max_length.map_or(max, |limit| limit.min(max));
        if first > last || self.is_hopeless() {
            return Ok(None);
        }
        if last > self.budget_length() {
            return Err(BudgetLimit::Length);
        }
        for length in (first..=last).rev() {
            if self.has_solutions(length)? {
                return Ok(Some(length));
            }
        }
        Ok(None)
    }

    fn with_entropy(&mut self, bits: u32) -> Found {
        if self.is_hopeless()
            || self
                .ceiling()
                .is_some_and(|ceiling| !reaches(&ceiling, bits))
        {
            return Ok(None);
        }
        // Rules only remove outputs, so shorter lengths than a free alphabet
        // would need are not worth counting.
        let mut free = self.free(self.problem.min_length - 1);
        for length in self.problem.min_length..=self.last() {
            free *= self.problem.characters.len();
            if reaches(&free, bits) && reaches(&self.counter.count(length)?, bits) {
                return Ok(Some(length));
            }
        }
        self.none_beyond()
    }

    /// The viable length closest to a range, and the greater of two equally
    /// close ones.
    fn nearest(&mut self, min: u32, max: u32) -> Found {
        let first = self.problem.min_length;
        for distance in 1.. {
            let above = max
                .checked_add(distance)
                .filter(|length| self.max_length.is_none_or(|limit| *length <= limit));
            let below = min.checked_sub(distance).filter(|length| *length >= first);
            if above.is_none() && below.is_none() {
                break;
            }
            let fits = |length: &u32| self.max_length.is_none_or(|limit| *length <= limit);
            for length in [above.filter(|length| *length >= first), below.filter(fits)]
                .into_iter()
                .flatten()
            {
                if length > self.budget_length() {
                    return self.none_beyond();
                }
                if self.has_solutions(length)? {
                    return Ok(Some(length));
                }
            }
        }
        Ok(None)
    }

    /// The length with the most solutions, and the smallest of several.
    ///
    /// With a limit in bytes a greater length can have fewer, so going down
    /// only stops where not even a free alphabet could match the best one.
    fn with_most_outcomes(&mut self) -> Found {
        let mut best: Option<(u32, BigUint)> = None;
        for length in (self.problem.min_length..=self.last()).rev() {
            if let Some((_, most)) = &best {
                if self.free(length) < *most {
                    break;
                }
            }
            let count = self.counter.count(length)?;
            let improves = best.as_ref().is_none_or(|(_, most)| count >= *most);
            if count != BigUint::ZERO && improves {
                best = Some((length, count));
            }
        }
        let is_final = self.is_bounded()
            || best.is_some() && best.as_ref().map(|(_, most)| most) == self.ceiling().as_ref();
        match best {
            Some((length, _)) if is_final => Ok(Some(length)),
            Some(_) => Err(BudgetLimit::Length),
            None => self.none_beyond(),
        }
    }

    fn has_solutions(&mut self, length: u32) -> Result<bool, BudgetLimit> {
        Ok(self.counter.count(length)? != BigUint::ZERO)
    }

    /// After finding nothing up to the last length counted: whether that
    /// covers every length there is.
    fn none_beyond(&mut self) -> Found {
        if self.is_bounded() || self.counter.is_impossible()? {
            return Ok(None);
        }
        Err(BudgetLimit::Length)
    }

    fn is_bounded(&self) -> bool {
        self.max_length
            .is_some_and(|limit| limit <= self.budget_length())
    }

    fn budget_length(&self) -> u32 {
        self.counter.budget().max_length
    }

    fn last(&self) -> u32 {
        self.max_length.map_or(self.budget_length(), |limit| {
            limit.min(self.budget_length())
        })
    }

    /// Whether a quota alone rules out every length.
    fn is_hopeless(&self) -> bool {
        let characters = &self.problem.characters;
        characters.is_empty()
            || self.problem.quotas.iter().any(|quota| {
                quota.is_missing_from(characters) || quota.max.is_some_and(|max| max < quota.min)
            })
    }

    /// How many outputs `length` characters would have without rules.
    fn free(&self, length: u32) -> BigUint {
        BigUint::from(self.problem.characters.len()).pow(length)
    }

    /// The most outputs any length can have, when it does not grow with the
    /// length: a single character can only repeat, and two that cannot repeat
    /// can only alternate.
    fn ceiling(&self) -> Option<BigUint> {
        match (self.problem.characters.len(), self.problem.max_consecutive) {
            (size @ (0 | 1), _) | (size @ 2, Some(1)) => Some(size.into()),
            _ => None,
        }
    }
}
