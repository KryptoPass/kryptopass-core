//! How well a public title answers a query, for ordering results.

use crate::normalize::public_field;

/// Longest title or query considered; longer ones rank as [`TitleMatch::Elsewhere`].
const MAX_RANKED_BYTES: usize = 4096;

/// From best to worst, so results can be sorted by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TitleMatch {
    Exact,
    /// The title starts with the query.
    Prefix,
    /// A later word of the title starts with the query.
    WordPrefix,
    /// The title contains every word of the query.
    Contains,
    /// Not in the title; another field may match.
    Elsewhere,
}

/// A short public text, such as a folder name, compared by whole word starts:
/// `ban` finds `Mis bancos`, `cos` does not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label(String);

impl Label {
    /// `None` if the text is empty or too long to search.
    pub fn new(text: &str) -> Option<Self> {
        public_field(text, MAX_RANKED_BYTES)
            .ok()
            .filter(|text| !text.is_empty())
            .map(Self)
    }

    /// Whether a word of the label starts with `word`, from [`query_words`].
    pub fn has_word(&self, word: &str) -> bool {
        starts_a_word(&self.0, word)
    }
}

/// `text` as names are ordered: ignoring case, accents and extra spaces.
pub fn sort_key(text: &str) -> String {
    public_field(text, MAX_RANKED_BYTES).unwrap_or_else(|_| text.to_lowercase())
}

/// The words of a query, normalized like the index does.
pub fn query_words(query: &str) -> Vec<String> {
    public_field(query, MAX_RANKED_BYTES)
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// Whether `wanted` is in `text` at the start of a word; both normalized.
fn starts_a_word(text: &str, wanted: &str) -> bool {
    text.match_indices(wanted).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|previous| !previous.is_alphanumeric())
    })
}

/// Compares titles with one query, ignoring case, accents and extra spaces
/// like the index does.
pub struct TitleRanker {
    query: String,
}

impl TitleRanker {
    pub fn new(query: &str) -> Self {
        Self {
            query: public_field(query, MAX_RANKED_BYTES).unwrap_or_default(),
        }
    }

    /// The rank of `title`; an empty query matches nothing in particular.
    pub fn rank(&self, title: &str) -> TitleMatch {
        if self.query.is_empty() {
            return TitleMatch::Elsewhere;
        }
        let Ok(title) = public_field(title, MAX_RANKED_BYTES) else {
            return TitleMatch::Elsewhere;
        };
        if title == self.query {
            return TitleMatch::Exact;
        }
        if title.starts_with(&self.query) {
            return TitleMatch::Prefix;
        }
        if starts_a_word(&title, &self.query) {
            return TitleMatch::WordPrefix;
        }
        if self
            .query
            .split_whitespace()
            .all(|word| title.contains(word))
        {
            return TitleMatch::Contains;
        }
        TitleMatch::Elsewhere
    }
}
