//! Sets of characters, as large as all of Unicode.

/// Characters stored as sorted ranges that neither overlap nor touch.
/// Surrogates are never included.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CharSet {
    ranges: Vec<(u32, u32)>,
}

const SURROGATES: (u32, u32) = (0xD800, 0xDFFF);
const LAST: u32 = char::MAX as u32;

impl CharSet {
    pub(crate) fn all() -> Self {
        Self::from_ranges([(0, LAST)])
    }

    pub(crate) fn from_ranges(ranges: impl IntoIterator<Item = (u32, u32)>) -> Self {
        let mut sorted: Vec<(u32, u32)> = ranges
            .into_iter()
            .flat_map(|(first, last)| {
                [
                    (first, last.min(SURROGATES.0 - 1)),
                    (first.max(SURROGATES.1 + 1), last.min(LAST)),
                ]
            })
            .filter(|(first, last)| first <= last)
            .collect();
        sorted.sort_unstable();
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for (first, last) in sorted {
            match ranges.last_mut() {
                Some(previous) if first <= previous.1 + 1 => previous.1 = previous.1.max(last),
                _ => ranges.push((first, last)),
            }
        }
        Self { ranges }
    }

    pub(crate) fn union(&self, other: &Self) -> Self {
        Self::from_ranges(self.ranges.iter().chain(&other.ranges).copied())
    }

    pub(crate) fn intersect(&self, other: &Self) -> Self {
        let mut ranges = Vec::new();
        let (mut left, mut right) = (0, 0);
        while let (Some(a), Some(b)) = (self.ranges.get(left), other.ranges.get(right)) {
            let common = (a.0.max(b.0), a.1.min(b.1));
            if common.0 <= common.1 {
                ranges.push(common);
            }
            if a.1 <= b.1 {
                left += 1;
            } else {
                right += 1;
            }
        }
        Self { ranges }
    }

    pub(crate) fn subtract(&self, other: &Self) -> Self {
        self.intersect(&other.complement())
    }

    fn complement(&self) -> Self {
        let mut ranges = Vec::new();
        let mut next = 0;
        for (first, last) in &self.ranges {
            if next < *first {
                ranges.push((next, first - 1));
            }
            next = last + 1;
        }
        ranges.push((next, LAST));
        Self::from_ranges(ranges)
    }

    pub(crate) fn contains(&self, character: char) -> bool {
        self.position(character).is_some()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub(crate) fn len(&self) -> u32 {
        self.ranges
            .iter()
            .map(|(first, last)| last - first + 1)
            .sum()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = char> {
        self.ranges
            .iter()
            .flat_map(|(first, last)| (*first..=*last).filter_map(char::from_u32))
    }

    pub(crate) fn first(&self) -> Option<char> {
        self.nth(0)
    }

    /// The character at `index`, in code point order.
    pub(crate) fn nth(&self, mut index: u32) -> Option<char> {
        for (first, last) in &self.ranges {
            let size = last - first + 1;
            if index < size {
                return char::from_u32(first + index);
            }
            index -= size;
        }
        None
    }

    /// The index [`Self::nth`] gives this character.
    pub(crate) fn position(&self, character: char) -> Option<u32> {
        let code = u32::from(character);
        let mut before = 0;
        for (first, last) in &self.ranges {
            if code < *first {
                return None;
            }
            if code <= *last {
                return Some(before + code - first);
            }
            before += last - first + 1;
        }
        None
    }
}

impl FromIterator<char> for CharSet {
    fn from_iter<T: IntoIterator<Item = char>>(characters: T) -> Self {
        Self::from_ranges(characters.into_iter().map(|character| {
            let code = u32::from(character);
            (code, code)
        }))
    }
}

impl From<&str> for CharSet {
    fn from(characters: &str) -> Self {
        characters.chars().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_agree_with_each_character() {
        let left = CharSet::from("abcxyz09ñ");
        let right = CharSet::from_ranges([(0x62, 0x79), (0x30, 0x30)]);
        for character in ('\0'..='\u{17F}').chain(['\u{D7FF}', '\u{E000}', char::MAX]) {
            let (a, b) = (left.contains(character), right.contains(character));
            assert_eq!(left.union(&right).contains(character), a || b);
            assert_eq!(left.intersect(&right).contains(character), a && b);
            assert_eq!(left.subtract(&right).contains(character), a && !b);
        }
    }

    #[test]
    fn indices_cross_ranges_and_skip_surrogates() {
        let set = CharSet::from_ranges([(0x61, 0x63), (0xD7FF, 0xE000)]);
        let characters: Vec<char> = set.iter().collect();
        assert_eq!(characters, ['a', 'b', 'c', '\u{D7FF}', '\u{E000}']);
        assert_eq!(set.len(), 5);
        for (index, character) in (0..).zip(characters) {
            assert_eq!(set.nth(index), Some(character));
            assert_eq!(set.position(character), Some(index));
        }
        assert_eq!(set.nth(5), None);
        assert_eq!(CharSet::all().len(), 0x11_0000 - 0x800);
        assert!(CharSet::all().complement().is_empty());
    }
}
