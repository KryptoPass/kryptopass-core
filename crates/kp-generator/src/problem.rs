//! The rules a password has to follow, whoever sets them.

use crate::charset::CharSet;
use crate::count::Characters;
use crate::profile::CharacterProfile;
use crate::site::SiteRules;

/// How many characters of a set a password may have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Quota {
    pub(crate) name: String,
    pub(crate) characters: CharSet,
    pub(crate) min: u32,
    pub(crate) max: Option<u32>,
}

impl Quota {
    /// Whether it requires characters that are not in `available`.
    pub(crate) fn is_missing_from(&self, available: &CharSet) -> bool {
        self.min > 0 && self.characters.intersect(available).is_empty()
    }
}

/// Every rule that applies at once, except for the profile's goal.
#[derive(Clone, Debug)]
pub(crate) struct Problem {
    pub(crate) characters: CharSet,
    pub(crate) quotas: Vec<Quota>,
    pub(crate) max_consecutive: Option<u32>,
    pub(crate) max_bytes: Option<u32>,
    pub(crate) min_length: u32,
    max_length: Option<u32>,
}

impl Problem {
    /// The rules of a profile together with those of a site.
    pub(crate) fn new(profile: &CharacterProfile, site: Option<&SiteRules>) -> Self {
        let mut characters = profile.characters.clone();
        let mut excluded = profile.excluded.clone();
        let mut quotas = profile.quotas.clone();
        if let Some(site) = site {
            if let Some(allowed) = &site.allowed {
                characters = characters.intersect(allowed);
            }
            excluded = excluded.union(&site.forbidden);
            quotas.extend(site.quotas.iter().cloned());
        }
        let characters = characters.subtract(&excluded);
        Self {
            characters: profile.lookalikes.remove_from(characters),
            quotas,
            max_consecutive: [
                profile.max_consecutive,
                site.and_then(|site| site.max_consecutive),
            ]
            .into_iter()
            .flatten()
            .min(),
            max_bytes: site.and_then(|site| site.max_bytes),
            min_length: site.and_then(|site| site.min_length).unwrap_or(1).max(1),
            max_length: site.and_then(|site| site.max_length),
        }
    }

    /// The rules of a site for someone who would accept any character.
    pub(crate) fn of_site(site: &SiteRules) -> Self {
        let characters = site.allowed.clone().unwrap_or_else(CharSet::all);
        Self {
            characters: characters.subtract(&site.forbidden),
            quotas: site.quotas.clone(),
            max_consecutive: site.max_consecutive,
            max_bytes: site.max_bytes,
            min_length: site.min_length.unwrap_or(1).max(1),
            max_length: site.max_length,
        }
    }

    /// The greatest length that could have a solution, if there is one: the
    /// site's, what fits in its bytes, or what the maximums of the quotas add
    /// up to when they cover every character.
    pub(crate) fn max_length(&self) -> Option<u32> {
        let bytes = self.characters.first().map_or(1, char::len_utf8);
        let by_bytes = self.max_bytes.map(|max| max / bytes as u32);
        let capped = || {
            self.quotas
                .iter()
                .filter_map(|quota| Some((quota, quota.max?)))
        };
        let uncapped = capped().fold(self.characters.clone(), |rest, (quota, _)| {
            rest.subtract(&quota.characters)
        });
        let by_quotas = uncapped
            .is_empty()
            .then(|| capped().fold(0, |sum: u32, (_, max)| sum.saturating_add(max)));
        [self.max_length, by_bytes, by_quotas]
            .into_iter()
            .flatten()
            .min()
    }

    pub(crate) fn model(&self, longest: u32) -> Characters {
        Characters::new(
            self,
            self.max_length().map_or(longest, |max| max.min(longest)),
        )
    }

    /// Whether `text` follows every rule. It repeats nothing of how the text
    /// was built.
    pub(crate) fn accepts(&self, text: &str) -> bool {
        let length = text.chars().count();
        let within = |value: usize, max: Option<u32>| max.is_none_or(|max| value <= max as usize);
        length >= self.min_length as usize
            && within(length, self.max_length)
            && within(text.len(), self.max_bytes)
            && within(longest_run(text), self.max_consecutive)
            && text
                .chars()
                .all(|character| self.characters.contains(character))
            && self.quotas.iter().all(|quota| {
                let count = count_in(text, &quota.characters);
                count >= quota.min as usize && within(count, quota.max)
            })
    }
}

/// How many characters of `text` are in `characters`.
pub(crate) fn count_in(text: &str, characters: &CharSet) -> usize {
    text.chars()
        .filter(|character| characters.contains(*character))
        .count()
}

/// The most times in a row that a character appears.
pub(crate) fn longest_run(text: &str) -> usize {
    let mut longest = 0;
    let mut current = 0;
    let mut previous = None;
    for character in text.chars() {
        current = if previous == Some(character) {
            current + 1
        } else {
            1
        };
        previous = Some(character);
        longest = longest.max(current);
    }
    longest
}
