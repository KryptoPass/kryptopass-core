//! The count and the draw against a check that enumerates every string.
//!
//! The rules are written again here, over plain strings, so that a mistake in
//! the solver cannot hide in code that both share.

#![allow(clippy::unwrap_used, reason = "test fixtures")]

use std::collections::BTreeSet;

use num_bigint::BigUint;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use crate::budget::{ComputeBudget, Meter};
use crate::charset::CharSet;
use crate::count::{Counter, SecretIndex};
use crate::plan::{Plan, PlanSize, Source};
use crate::problem::{Problem, Quota};
use crate::profile::{ProfileKind, Rules};
use crate::site::SiteRules;
use crate::{AnalysisResult, SitePolicy, analyze, generate, parse_profile};

/// Letters, digits and characters of two and three bytes, in sets that
/// overlap.
#[derive(Clone, Debug, Default)]
struct Case {
    alphabet: &'static str,
    /// Characters, minimum and maximum.
    quotas: Vec<(&'static str, u32, Option<u32>)>,
    max_consecutive: Option<u32>,
    max_bytes: Option<u32>,
}

impl Case {
    fn follows(&self, text: &str) -> bool {
        let characters: Vec<char> = text.chars().collect();
        let repeated = |limit: u32| {
            characters
                .windows(limit as usize + 1)
                .any(|window| window.iter().all(|it| *it == window[0]))
        };
        self.quotas.iter().all(|(set, min, max)| {
            let count = characters.iter().filter(|it| set.contains(**it)).count() as u32;
            count >= *min && max.is_none_or(|max| count <= max)
        }) && !self.max_consecutive.is_some_and(repeated)
            && self.max_bytes.is_none_or(|max| text.len() <= max as usize)
    }

    /// Every string of `length` characters that follows the rules.
    fn enumerate(&self, length: u32) -> BTreeSet<String> {
        let mut all = vec![String::new()];
        for _ in 0..length {
            all = all
                .iter()
                .flat_map(|start| {
                    self.alphabet
                        .chars()
                        .map(move |next| format!("{start}{next}"))
                })
                .collect();
        }
        all.into_iter().filter(|text| self.follows(text)).collect()
    }

    fn problem(&self) -> Problem {
        let site = SiteRules::from(&SitePolicy {
            max_bytes: self.max_bytes,
            max_consecutive: self.max_consecutive,
            allowed: Some(self.alphabet.to_owned()),
            ..SitePolicy::default()
        });
        let mut problem = Problem::of_site(&site);
        problem.quotas = self
            .quotas
            .iter()
            .enumerate()
            .map(|(index, (set, min, max))| Quota {
                name: index.to_string(),
                characters: CharSet::from(*set),
                min: *min,
                max: *max,
            })
            .collect();
        problem
    }

    fn check(&self) {
        let budget = ComputeBudget::default();
        let problem = self.problem();
        // One counter for every length, as the analysis uses it.
        let mut shared = Counter::new(problem.model(5), Meter::new(&budget));
        for length in 1..=5 {
            let expected = self.enumerate(length);
            if problem.max_length().is_some_and(|max| length > max) {
                assert!(expected.is_empty(), "{self:?} at {length}");
                continue;
            }
            let count = shared.count(length).unwrap();
            assert_eq!(count, BigUint::from(expected.len()), "{self:?} at {length}");

            let mut counter = Counter::new(problem.model(length), Meter::new(&budget));
            assert_eq!(
                counter.count(length).unwrap(),
                count,
                "{self:?} at {length}"
            );
            let (model, table) = counter.into_table(length);
            let source = Source::Characters {
                kind: ProfileKind::Password,
                table,
                model,
                problem: problem.clone(),
            };
            let plan = Plan::new(PlanSize::Characters(length), count, source);
            assert_eq!(all_outputs(&plan), expected, "{self:?} at {length}");
        }
    }
}

/// The output at every position, checking that none repeats.
fn all_outputs(plan: &Plan) -> BTreeSet<String> {
    let count = plan.outcomes();
    let size = u64::try_from(count).unwrap();
    let outputs: BTreeSet<String> = (0..size)
        .map(|index| {
            let index = SecretIndex::new(&index.into(), count);
            let text = plan.output(index).unwrap();
            assert!(plan.accepts(text.as_str()));
            text.as_str().to_owned()
        })
        .collect();
    assert_eq!(outputs.len() as u64, size, "an output has two positions");
    assert!(plan.output(SecretIndex::new(count, count)).is_none());
    outputs
}

#[test]
fn counts_and_draws_agree_with_enumerating_every_string() {
    let quotas: [Vec<(&str, u32, Option<u32>)>; 10] = [
        vec![],
        vec![("ab", 1, None)],
        vec![("ab", 1, None), ("ñア", 1, None)],
        vec![("ab", 2, Some(2)), ("bñ", 1, Some(3))],
        vec![("abñ", 3, None), ("b", 2, None)],
        vec![("ab", 0, Some(1)), ("bア", 0, Some(2))],
        vec![("a", 0, Some(0)), ("aア", 1, None)],
        vec![("abñア", 0, Some(4)), ("ñ", 1, Some(1))],
        vec![("b", 1, None), ("bñ", 2, None), ("bñア", 3, Some(4))],
        vec![("a", 3, None), ("a", 0, Some(2))],
    ];
    for quotas in quotas {
        for max_consecutive in [None, Some(1), Some(2), Some(3)] {
            for max_bytes in [None, Some(4), Some(7), Some(12)] {
                Case {
                    alphabet: "abñア",
                    quotas: quotas.clone(),
                    max_consecutive,
                    max_bytes,
                }
                .check();
            }
        }
    }
}

#[test]
fn small_and_uniform_alphabets_agree_too() {
    for alphabet in ["a", "ab", "ñÑ", "abc01", "アñ"] {
        for max_consecutive in [None, Some(1), Some(2)] {
            for max_bytes in [None, Some(1), Some(5), Some(8)] {
                Case {
                    alphabet,
                    max_consecutive,
                    max_bytes,
                    ..Case::default()
                }
                .check();
            }
        }
    }
}

/// The count of a profile, on a site.
fn outcomes(profile: &str, site: &SitePolicy) -> BigUint {
    let profile = parse_profile(profile).unwrap();
    match analyze(&profile, Some(site), &ComputeBudget::default()) {
        AnalysisResult::Ready(plan) => plan.outcomes().clone(),
        other => panic!("{other:?}"),
    }
}

/// `{a, b, c}` and `{0, 1}`, three characters and at least one of each.
fn letters_and_digits(digits: &str, rules: &str) -> BigUint {
    let profile = format!(
        "version = '0.1.0'\ntype = 'password'\n\
         [requirements]\nlength = 3\nletters = {{ min = 1 }}\nbinary = {digits}\n\
         [sets]\nletters = ['abc']\nbinary = ['01']\n\
         [rules]\navoid-confusables = false\n{rules}"
    );
    outcomes(&profile, &SitePolicy::default())
}

#[test]
fn the_examples_of_the_design_have_their_exact_counts() {
    let min = "{ min = 1 }";
    assert_eq!(letters_and_digits(min, ""), 90_u32.into());
    assert_eq!(
        letters_and_digits("{ min = 1, max = 1 }", ""),
        54_u32.into()
    );
    assert_eq!(letters_and_digits(min, "exclude = ['0']"), 36_u32.into());
    assert_eq!(
        letters_and_digits(min, "max-consecutive = 1"),
        66_u32.into()
    );

    let four_bytes = SitePolicy {
        max_bytes: Some(4),
        ..SitePolicy::default()
    };
    for (length, count) in [(2, 6_u32), (3, 4), (4, 1)] {
        let profile = format!(
            "version = '0.1.0'\ntype = 'password'\n\
             [requirements]\nlength = {length}\nall = {{ min = 0 }}\n\
             [sets]\nall = ['añア']"
        );
        assert_eq!(outcomes(&profile, &four_bytes), count.into(), "{length}");
    }

    let with_enye = "version = '0.1.0'\ntype = 'password'\n\
         [requirements]\nlength = 20\nuppercase = { min = 0 }\nenye = { min = 1 }\n\
         [sets]\nenye = ['Ñ']\n[rules]\navoid-confusables = false";
    let expected = BigUint::from(27_u32).pow(20) - BigUint::from(26_u32).pow(20);
    assert_eq!(outcomes(with_enye, &SitePolicy::default()), expected);
}

/// A passphrase plan over a few short words.
fn phrase_plan(words: &str, options: &str, site: SitePolicy) -> AnalysisResult {
    let mut profile = parse_profile(&format!(
        "version = '0.1.0'\ntype = 'passphrase'\nlang = ['en']\n{options}"
    ))
    .unwrap();
    let Rules::Passphrase(rules) = &mut profile.rules else {
        panic!("not a passphrase");
    };
    *rules = rules.clone().with_words(words);
    analyze(&profile, Some(&site), &ComputeBudget::default())
}

#[test]
fn passphrases_agree_with_enumerating_the_ones_that_fit() {
    let words = ["a", "bc", "ñu", "def", "ghij"];
    let enumerate = |number: bool, fits: &dyn Fn(&str) -> bool| -> BTreeSet<String> {
        let mut phrases = BTreeSet::new();
        for first in words {
            for second in words {
                for third in words {
                    let chosen = [first, second, third];
                    if !number {
                        phrases.insert(chosen.join("-"));
                        continue;
                    }
                    for place in 0..3 {
                        for digit in 0..10 {
                            let mut numbered = chosen.map(str::to_owned);
                            numbered[place].push_str(&digit.to_string());
                            phrases.insert(numbered.join("-"));
                        }
                    }
                }
            }
        }
        phrases.into_iter().filter(|phrase| fits(phrase)).collect()
    };
    for number in [false, true] {
        for (min_length, max_length, max_bytes) in [
            (None, None, None),
            (None, Some(8), None),
            (Some(9), None, None),
            (Some(7), Some(9), None),
            (None, None, Some(8)),
            (Some(6), Some(10), Some(9)),
        ] {
            let site = SitePolicy {
                min_length,
                max_length,
                max_bytes,
                ..SitePolicy::default()
            };
            let expected = enumerate(number, &|phrase| {
                let length = phrase.chars().count() as u32;
                min_length.is_none_or(|min| length >= min)
                    && max_length.is_none_or(|max| length <= max)
                    && max_bytes.is_none_or(|max| phrase.len() as u32 <= max)
            });
            let options = format!("words = 3\nnumber = {number}");
            let AnalysisResult::Ready(plan) =
                phrase_plan(&words.join("\n"), &options, site.clone())
            else {
                panic!("{site:?}");
            };
            assert_eq!(all_outputs(&plan), expected, "{number} {site:?}");
        }
    }
}

#[test]
fn drawing_reaches_every_output_about_as_often() {
    let case = Case {
        alphabet: "abc01",
        quotas: vec![("abc", 1, None), ("01", 1, None)],
        max_consecutive: Some(1),
        ..Case::default()
    };
    let problem = case.problem();
    let mut counter = Counter::new(problem.model(3), Meter::new(&ComputeBudget::default()));
    let count = counter.count(3).unwrap();
    let (model, table) = counter.into_table(3);
    let source = Source::Characters {
        kind: ProfileKind::Password,
        table,
        model,
        problem,
    };
    let plan = Plan::new(PlanSize::Characters(3), count, source);
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let mut seen = std::collections::BTreeMap::<String, u32>::new();
    for _ in 0..66_000 {
        let secret = generate(&plan, &mut rng).unwrap();
        *seen.entry(secret.as_str().to_owned()).or_default() += 1;
    }
    assert_eq!(
        seen.keys().cloned().collect::<BTreeSet<_>>(),
        case.enumerate(3)
    );
    // Around 1000 each, six standard deviations apart.
    assert!(
        seen.values().all(|times| (810..1_190).contains(times)),
        "{seen:?}"
    );
}
