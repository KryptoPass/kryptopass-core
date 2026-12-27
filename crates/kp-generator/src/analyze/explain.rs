//! Which rules are to blame when there is no solution.
//!
//! Rules are left out one at a time, and those that make no difference stay
//! out. What remains is a group that cannot hold together and in which every
//! rule matters. When the budget does not allow to tell, the rule stays: the
//! group is still a true explanation, only not the shortest one.

use super::conflict::{Conflict, ConflictKind, ConflictOrigin};
use super::solver::Solver;
use crate::budget::{BudgetLimit, ComputeBudget, Meter};
use crate::problem::Problem;
use crate::profile::{CharacterGoal, CharacterProfile};
use crate::site::SiteRules;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    MaxConsecutive,
    MaxBytes,
    Quota(usize),
    Forbidden,
    Allowed,
    MinLength,
    MaxLength,
}

/// What a group of rules is asked for.
#[derive(Clone, Copy)]
enum Question {
    Goal(CharacterGoal),
    AnySolution,
}

/// Rules that can be left out. The first ones listed are the least likely to
/// be blamed when several explanations exist.
trait Removable: Clone {
    fn rules(&self) -> Vec<Rule>;
    fn remove(&mut self, rule: Rule);

    fn without(&self, rule: Rule) -> Self {
        let mut rest = self.clone();
        rest.remove(rule);
        rest
    }
}

impl Removable for CharacterProfile {
    fn rules(&self) -> Vec<Rule> {
        let repeated = self.max_consecutive.map(|_| Rule::MaxConsecutive);
        repeated
            .into_iter()
            .chain((0..self.quotas.len()).map(Rule::Quota))
            .collect()
    }

    fn remove(&mut self, rule: Rule) {
        match rule {
            Rule::MaxConsecutive => self.max_consecutive = None,
            Rule::Quota(index) => {
                // It stays in its place, so the other indices still hold.
                self.quotas[index].min = 0;
                self.quotas[index].max = None;
            }
            _ => {}
        }
    }
}

impl Removable for SiteRules {
    fn rules(&self) -> Vec<Rule> {
        let quotas = (0..self.quotas.len()).map(Rule::Quota);
        [
            self.max_consecutive.map(|_| Rule::MaxConsecutive),
            self.max_bytes.map(|_| Rule::MaxBytes),
        ]
        .into_iter()
        .flatten()
        .chain(quotas)
        .chain((!self.forbidden.is_empty()).then_some(Rule::Forbidden))
        .chain(self.allowed.as_ref().map(|_| Rule::Allowed))
        .chain(self.min_length.map(|_| Rule::MinLength))
        .chain(self.max_length.map(|_| Rule::MaxLength))
        .collect()
    }

    fn remove(&mut self, rule: Rule) {
        match rule {
            Rule::MaxConsecutive => self.max_consecutive = None,
            Rule::MaxBytes => self.max_bytes = None,
            Rule::Quota(index) => {
                self.quotas[index].min = 0;
                self.quotas[index].max = None;
            }
            Rule::Forbidden => self.forbidden = Default::default(),
            Rule::Allowed => self.allowed = None,
            Rule::MinLength => self.min_length = None,
            Rule::MaxLength => self.max_length = None,
        }
    }
}

/// The whole explanation shares one budget.
struct Search(Meter);

impl Search {
    fn ask(&mut self, problem: Problem, question: Question) -> Result<Option<u32>, BudgetLimit> {
        let mut solver = Solver::new(problem, self.0.clone())?;
        let answer = match question {
            Question::Goal(goal) => solver.achieve(goal),
            Question::AnySolution => solver.shortest(),
        };
        self.0 = solver.into_meter();
        answer
    }

    fn blamed<R: Removable>(
        &mut self,
        rules: &R,
        question: Question,
        problem: impl Fn(&R) -> Problem,
    ) -> Vec<Rule> {
        let mut rest = rules.clone();
        let mut blamed = Vec::new();
        for rule in rules.rules() {
            let without = rest.without(rule);
            if let Ok(None) = self.ask(problem(&without), question) {
                rest = without;
            } else {
                blamed.push(rule);
            }
        }
        blamed
    }

    /// Why a site has no solution for `question`, given how its rules turn
    /// into a problem.
    fn site(
        &mut self,
        origin: ConflictOrigin,
        site: &SiteRules,
        question: Question,
        problem: impl Fn(&SiteRules) -> Problem,
    ) -> Vec<Conflict> {
        let blamed = self.blamed(site, question, &problem);
        let is_blamed = |rule| blamed.contains(&rule);
        let whole = problem(site);
        let mut kinds = Vec::new();

        if is_blamed(Rule::MinLength) || is_blamed(Rule::MaxLength) {
            let mut free = site.clone();
            for rule in [Rule::MinLength, Rule::MaxLength] {
                if is_blamed(rule) {
                    free.remove(rule);
                }
            }
            let needed = self.ask(problem(&free), question).ok().flatten();
            kinds.push(match (question, needed, site.max_length) {
                (Question::AnySolution, Some(needed), Some(available))
                    if !is_blamed(Rule::MinLength) =>
                {
                    ConflictKind::QuotasExceedLength { needed, available }
                }
                _ => {
                    let (wanted_min, wanted_max) = match question {
                        Question::Goal(CharacterGoal::Length { min, max }) => {
                            (Some(min), Some(max))
                        }
                        Question::Goal(CharacterGoal::Entropy { .. }) => (needed, needed),
                        Question::AnySolution => (None, None),
                    };
                    ConflictKind::LengthRange {
                        wanted_min,
                        wanted_max,
                        min: site.min_length,
                        max: site.max_length,
                    }
                }
            });
        }
        if let Some(limit) = site.max_bytes.filter(|_| is_blamed(Rule::MaxBytes)) {
            kinds.push(ConflictKind::MaxBytes { limit });
        }
        if is_blamed(Rule::Allowed) || is_blamed(Rule::Forbidden) {
            let missing: Vec<_> = missing_sets(&whole).collect();
            if whole.characters.is_empty() {
                kinds.push(ConflictKind::EmptyAlphabet);
            } else if missing.is_empty() {
                kinds.push(ConflictKind::RestrictedCharacters {
                    available: whole.characters.len(),
                });
            }
            kinds.extend(missing);
        }
        for (index, quota) in site.quotas.iter().enumerate() {
            if is_blamed(Rule::Quota(index)) {
                kinds.push(if quota.is_missing_from(&whole.characters) {
                    ConflictKind::MissingCharacters {
                        set: quota.name.clone(),
                    }
                } else {
                    quota.into()
                });
            }
        }
        if let Some(limit) = site
            .max_consecutive
            .filter(|_| is_blamed(Rule::MaxConsecutive))
        {
            kinds.push(ConflictKind::MaxConsecutive { limit });
        }
        Conflict::all(origin, kinds)
    }
}

fn missing_sets(problem: &Problem) -> impl Iterator<Item = ConflictKind> {
    problem
        .quotas
        .iter()
        .filter(|quota| quota.is_missing_from(&problem.characters))
        .map(|quota| ConflictKind::MissingCharacters {
            set: quota.name.clone(),
        })
}

/// Why nothing follows the site's rules, whatever the profile.
pub(super) fn site_alone(site: &SiteRules, budget: &ComputeBudget) -> Vec<Conflict> {
    Search(Meter::new(budget)).site(
        ConflictOrigin::SitePolicy,
        site,
        Question::AnySolution,
        Problem::of_site,
    )
}

/// Explains the failures of a profile.
pub(super) struct Explainer<'a> {
    profile: &'a CharacterProfile,
    budget: ComputeBudget,
}

impl<'a> Explainer<'a> {
    pub(super) fn new(profile: &'a CharacterProfile, budget: &ComputeBudget) -> Self {
        Self {
            profile,
            budget: *budget,
        }
    }

    /// Why the profile cannot meet its goal on any site.
    pub(super) fn profile_alone(&self) -> Vec<Conflict> {
        let mut search = Search(Meter::new(&self.budget));
        let problem = |profile: &CharacterProfile| Problem::new(profile, None);
        let question = Question::Goal(self.profile.goal);
        let blamed = search.blamed(self.profile, question, problem);
        let whole = problem(self.profile);
        let mut kinds = Vec::new();
        if whole.characters.is_empty() {
            kinds.push(ConflictKind::EmptyAlphabet);
        }
        match self.profile.goal {
            CharacterGoal::Entropy { bits } => {
                kinds.push(ConflictKind::EntropyOutOfReach { wanted_bits: bits });
            }
            CharacterGoal::Length { max, .. } => {
                let needed = search.ask(whole.clone(), Question::AnySolution);
                if let Some(needed) = needed.ok().flatten().filter(|needed| *needed > max) {
                    kinds.push(ConflictKind::QuotasExceedLength {
                        needed,
                        available: max,
                    });
                }
            }
        }
        for rule in blamed {
            match rule {
                Rule::Quota(index) => {
                    let quota = &self.profile.quotas[index];
                    kinds.push(if quota.is_missing_from(&whole.characters) {
                        ConflictKind::MissingCharacters {
                            set: quota.name.clone(),
                        }
                    } else {
                        quota.into()
                    });
                }
                Rule::MaxConsecutive => {
                    let limit = self.profile.max_consecutive;
                    kinds.extend(limit.map(|limit| ConflictKind::MaxConsecutive { limit }));
                }
                _ => {}
            }
        }
        Conflict::all(ConflictOrigin::Profile, kinds)
    }

    pub(super) fn site_alone(&self, site: &SiteRules) -> Vec<Conflict> {
        site_alone(site, &self.budget)
    }

    /// Why the profile and the site have nothing in common.
    pub(super) fn clash(&self, site: &SiteRules) -> Vec<Conflict> {
        self.with_site(site, Question::AnySolution)
    }

    /// Why the goal is out of reach on the site.
    pub(super) fn missed_goal(&self, site: &SiteRules) -> Vec<Conflict> {
        self.with_site(site, Question::Goal(self.profile.goal))
    }

    fn with_site(&self, site: &SiteRules, question: Question) -> Vec<Conflict> {
        Search(Meter::new(&self.budget)).site(
            ConflictOrigin::ProfileVsSite,
            site,
            question,
            |site| Problem::new(self.profile, Some(site)),
        )
    }
}
