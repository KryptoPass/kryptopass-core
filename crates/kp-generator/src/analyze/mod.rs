//! Whether a profile can be met on a site, and with what.

mod conflict;
mod explain;
mod solver;

pub use conflict::{Conflict, ConflictKind, ConflictOrigin};

use num_bigint::BigUint;

use crate::budget::{BudgetLimit, ComputeBudget, Meter};
use crate::count::{Counter, PhraseLimits};
use crate::passphrase::PassphraseProfile;
use crate::plan::{Plan, PlanSize, Source};
use crate::problem::Problem;
use crate::profile::{CharacterGoal, CharacterProfile, Profile, ProfileKind, Rules};
use crate::site::{SitePolicy, SiteRules};
use explain::Explainer;
use solver::Solver;

/// What can be generated from a profile on a site.
#[derive(Debug)]
pub enum AnalysisResult {
    /// The goal is met.
    Ready(Plan),
    /// The profile could meet its goal, but not on this site. The best
    /// alternative is only used if someone takes it out and accepts it.
    Degraded {
        alternative: Plan,
        achieved_bits: f64,
        /// The site's rules that prevent it: without any one of them, the
        /// goal would be within reach.
        reasons: Vec<Conflict>,
    },
    /// Nothing follows every rule.
    Impossible(Vec<Conflict>),
    /// The analysis did not finish, so there may or may not be a solution.
    BudgetExceeded(BudgetLimit),
}

/// Finds the best length for a profile and counts what it can generate.
///
/// The same arguments always give the same result, on every platform.
#[must_use]
pub fn analyze(
    profile: &Profile,
    site: Option<&SitePolicy>,
    budget: &ComputeBudget,
) -> AnalysisResult {
    let site = site.map(SiteRules::from);
    match &profile.rules {
        Rules::Characters(rules) => characters(profile.kind, rules, site, budget),
        Rules::Passphrase(rules) => passphrase(rules, site, budget),
    }
    .unwrap_or_else(AnalysisResult::BudgetExceeded)
}

type Outcome = Result<AnalysisResult, BudgetLimit>;

fn characters(
    kind: ProfileKind,
    profile: &CharacterProfile,
    site: Option<SiteRules>,
    budget: &ComputeBudget,
) -> Outcome {
    let goal = profile.goal;
    if matches!(goal, CharacterGoal::Entropy { bits } if bits > budget.max_entropy_bits) {
        return Err(BudgetLimit::EntropyBits);
    }
    let problem = Problem::new(profile, site.as_ref());
    let mut solver = Solver::new(problem, Meter::new(budget))?;
    if let Some(length) = solver.achieve(goal)? {
        return Ok(AnalysisResult::Ready(solver.into_plan(kind, length)?));
    }
    let explainer = Explainer::new(profile, budget);
    let Some(site) = site else {
        return Ok(AnalysisResult::Impossible(explainer.profile_alone()));
    };

    // An alternative is only honest once the profile is known to work
    // elsewhere and the site to accept something.
    let mut contradictions = Vec::new();
    let mut alone = Solver::new(Problem::new(profile, None), Meter::new(budget))?;
    if alone.achieve(goal)?.is_none() {
        contradictions.extend(explainer.profile_alone());
    }
    let mut alone = Solver::new(Problem::of_site(&site), Meter::new(budget))?;
    if alone.shortest()?.is_none() {
        contradictions.extend(explainer.site_alone(&site));
    }
    if !contradictions.is_empty() {
        return Ok(AnalysisResult::Impossible(contradictions));
    }
    let Some(length) = solver.alternative(goal)? else {
        return Ok(AnalysisResult::Impossible(explainer.clash(&site)));
    };
    let reasons = explainer.missed_goal(&site);
    let alternative = solver.into_plan(kind, length)?;
    Ok(AnalysisResult::Degraded {
        achieved_bits: alternative.entropy_bits(),
        alternative,
        reasons,
    })
}

fn passphrase(
    profile: &PassphraseProfile,
    site: Option<SiteRules>,
    budget: &ComputeBudget,
) -> Outcome {
    if profile.count > budget.max_length {
        return Err(BudgetLimit::Length);
    }
    let limits = site
        .as_ref()
        .map(|site| profile.limits(site))
        .unwrap_or_default();
    let mismatches = site
        .as_ref()
        .map(|site| profile.mismatches(site))
        .unwrap_or_default();
    if mismatches.is_empty() {
        let mut counter = Counter::new(profile.model(limits), Meter::new(budget));
        let outcomes = counter.count(profile.count)?;
        if outcomes != BigUint::ZERO {
            let (model, table) = counter.into_table(profile.count);
            let source = Source::Passphrase {
                table,
                model,
                profile: profile.clone(),
                site,
            };
            let size = PlanSize::Words(profile.count);
            return Ok(AnalysisResult::Ready(Plan::new(size, outcomes, source)));
        }
    }
    let Some(site) = site else {
        // Without a site nothing is left out, and the lists have words.
        return Ok(AnalysisResult::Impossible(Vec::new()));
    };
    // A site that contradicts itself is not a reason to change of mode.
    let alone = Solver::new(Problem::of_site(&site), Meter::new(budget));
    if let Ok(None) = alone.and_then(|mut alone| alone.shortest()) {
        let conflicts = explain::site_alone(&site, budget);
        return Ok(AnalysisResult::Impossible(conflicts));
    }
    let mut kinds = vec![ConflictKind::ModeMismatch {
        kind: ProfileKind::Passphrase,
    }];
    if mismatches.is_empty() {
        let fits = |limits: PhraseLimits| {
            let mut counter = Counter::new(profile.model(limits), Meter::new(budget));
            counter
                .count(profile.count)
                .is_ok_and(|count| count != BigUint::ZERO)
        };
        kinds.extend(conflict::of_sizes(profile, &site, limits, fits));
    } else {
        kinds.extend(conflict::of_mismatches(mismatches, &site));
    }
    Ok(AnalysisResult::Impossible(Conflict::all(
        ConflictOrigin::ProfileVsSite,
        kinds,
    )))
}
