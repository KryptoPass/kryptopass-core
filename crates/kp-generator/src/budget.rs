//! How much work an analysis may do.

use thiserror::Error;

/// Limits of the exact count, the same on every platform so that a profile
/// gives the same result everywhere.
///
/// `max_dp_states` and `max_dp_transitions` apply to each count. Finding out
/// why a site prevents a goal takes further counts, which share one more
/// budget of the same size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputeBudget {
    /// The longest password considered, in characters, or passphrase, in words.
    pub max_length: u32,
    /// The highest entropy a profile can ask for. A fixed length may exceed it.
    pub max_entropy_bits: u32,
    /// Distinct situations kept in memory.
    pub max_dp_states: u32,
    /// Steps between those situations.
    pub max_dp_transitions: u32,
    /// Size of the numbers that count passwords.
    pub max_bigint_bits: u32,
}

impl Default for ComputeBudget {
    fn default() -> Self {
        Self {
            max_length: 256,
            max_entropy_bits: 512,
            max_dp_states: 200_000,
            max_dp_transitions: 2_000_000,
            max_bigint_bits: 4096,
        }
    }
}

/// The limit of a [`ComputeBudget`] that stopped an analysis. It says nothing
/// about whether the profile has a solution.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum BudgetLimit {
    /// [`ComputeBudget::max_length`].
    #[error("the length is beyond what is analyzed")]
    Length,
    /// [`ComputeBudget::max_entropy_bits`].
    #[error("the entropy goal is beyond what is analyzed")]
    EntropyBits,
    /// [`ComputeBudget::max_dp_states`].
    #[error("the rules combine in too many ways")]
    DpStates,
    /// [`ComputeBudget::max_dp_transitions`].
    #[error("counting the passwords takes too many steps")]
    DpTransitions,
    /// [`ComputeBudget::max_bigint_bits`].
    #[error("the number of passwords is too large")]
    BigintBits,
}

/// What is left of a budget.
#[derive(Clone, Debug)]
pub(crate) struct Meter {
    pub(crate) budget: ComputeBudget,
    states: u32,
    transitions: u32,
}

impl Meter {
    pub(crate) fn new(budget: &ComputeBudget) -> Self {
        Self {
            budget: *budget,
            states: budget.max_dp_states,
            transitions: budget.max_dp_transitions,
        }
    }

    pub(crate) fn state(&mut self) -> Result<(), BudgetLimit> {
        self.states = self.states.checked_sub(1).ok_or(BudgetLimit::DpStates)?;
        Ok(())
    }

    pub(crate) fn transitions(&mut self, count: usize) -> Result<(), BudgetLimit> {
        self.transitions = u32::try_from(count)
            .ok()
            .and_then(|count| self.transitions.checked_sub(count))
            .ok_or(BudgetLimit::DpTransitions)?;
        Ok(())
    }
}
