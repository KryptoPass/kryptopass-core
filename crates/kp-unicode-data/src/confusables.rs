//! Which characters look like an ASCII one, in general and per language.

use std::collections::{BTreeMap, BTreeSet};

use crate::ucd::{character, lines};
use crate::{DataError, files, locales};

/// A character and what it looks like.
pub type Lookalikes = BTreeMap<char, char>;

/// Printable ASCII, the characters others are compared with.
const ASCII: std::ops::RangeInclusive<char> = ' '..='~';
/// From a full-width form to its ASCII character.
const FULL_WIDTH: u32 = 0xFEE0;
/// The longest chain in the data has a few steps.
const MAX_STEPS: usize = 10;

/// The tables VS Code publishes, under its names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ambiguous {
    /// `_common`: look-alikes in every language.
    pub common: Lookalikes,
    /// `_default`: the rest, for a reader of no known language.
    pub default: Lookalikes,
    /// By locale, the rest without the characters the language uses.
    pub locales: BTreeMap<String, Lookalikes>,
}

impl Ambiguous {
    /// Builds the tables from the files of this crate.
    pub fn build() -> Result<Self, DataError> {
        let all = ascii_lookalikes(&confusables(files::CONFUSABLES, files::CORRECTIONS)?)?;
        Ok(Self::split(&all, &locales::parse(files::LOCALES)?))
    }

    /// Separates what is a look-alike everywhere from what depends on the
    /// language, given the characters each language uses.
    #[must_use]
    pub fn split(all: &Lookalikes, used: &BTreeMap<String, BTreeSet<char>>) -> Self {
        let in_use = |character: &char| used.values().any(|used| used.contains(character));
        let (default, common): (Lookalikes, Lookalikes) =
            all.iter().partition(|(character, _)| in_use(character));
        let locales = used
            .iter()
            .map(|(locale, used)| {
                let mut rest = default.clone();
                rest.retain(|character, _| !used.contains(character));
                (locale.clone(), rest)
            })
            .collect();
        Self {
            common,
            default,
            locales,
        }
    }
}

/// One step from each character towards the one that stands for its group:
/// `confusables.txt`, the full-width forms it lacks, then our corrections.
///
/// Only pairs of single characters count: `rn` looking like `m` is left out.
pub fn confusables(file: &str, corrections: &str) -> Result<Lookalikes, DataError> {
    let mut map = Lookalikes::new();
    for (line, from, rest) in lines(file) {
        let to = rest.split(';').next().unwrap_or_default().trim();
        if from.contains(' ') || to.contains(' ') {
            continue;
        }
        let pair = character(from).zip(character(to));
        let (from, to) = pair.ok_or_else(|| DataError::Line(line.to_owned()))?;
        map.insert(from, to);
    }
    map.extend(ASCII.skip(1).filter_map(|ascii| {
        let wide = char::from_u32(u32::from(ascii) + FULL_WIDTH)?;
        Some((wide, ascii))
    }));
    for (line, from, to) in lines(corrections) {
        let error = || DataError::Line(line.to_owned());
        let from = character(from).ok_or_else(error)?;
        if to.is_empty() {
            map.remove(&from);
        } else {
            map.insert(from, character(to).ok_or_else(error)?);
        }
    }
    Ok(map)
}

/// Every non-ASCII character in the same group as an ASCII one, with it.
pub fn ascii_lookalikes(confusables: &Lookalikes) -> Result<Lookalikes, DataError> {
    // When a group has several ASCII characters the last one stands for it.
    let groups = ASCII
        .map(|ascii| Ok((representative(confusables, ascii)?, ascii)))
        .collect::<Result<Lookalikes, DataError>>()?;
    let mut result = Lookalikes::new();
    for character in confusables.iter().flat_map(|(from, to)| [*from, *to]) {
        if ASCII.contains(&character) {
            continue;
        }
        if let Some(ascii) = groups.get(&representative(confusables, character)?) {
            result.insert(character, *ascii);
        }
    }
    Ok(result)
}

/// The character at the end of the chain that starts at `start`.
fn representative(confusables: &Lookalikes, start: char) -> Result<char, DataError> {
    let mut current = start;
    for _ in 0..MAX_STEPS {
        match confusables.get(&current) {
            Some(next) if *next != current => current = *next,
            _ => return Ok(current),
        }
    }
    Err(DataError::Cycle(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_are_followed_to_their_end() {
        let map = Lookalikes::from([('\u{430}', 'ɑ'), ('ɑ', 'a')]);
        assert_eq!(
            ascii_lookalikes(&map),
            Ok(Lookalikes::from([('\u{430}', 'a'), ('ɑ', 'a')]))
        );
    }

    #[test]
    fn a_cycle_is_an_error() {
        let map = Lookalikes::from([('ñ', 'ü'), ('ü', 'ñ')]);
        assert!(matches!(ascii_lookalikes(&map), Err(DataError::Cycle(_))));
    }

    #[test]
    fn sequences_are_skipped_and_corrections_win() {
        let file = "0430 ; 0061 ; MA\n006D ; 0072 006E ; MA\n0435 ; 0065 ; MA";
        let map = confusables(file, "0430 ; 0062\n0435 ;").unwrap_or_default();
        assert_eq!(map.get(&'\u{430}'), Some(&'b'));
        assert_eq!(map.get(&'\u{435}'), None);
        assert_eq!(map.get(&'m'), None);
        assert_eq!(map.get(&'Ａ'), Some(&'A'));
    }
}
