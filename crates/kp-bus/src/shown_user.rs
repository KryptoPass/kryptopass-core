//! The user a page says is signing in: a hint that chooses among the user's
//! accounts of a site, never a permission. It is private and is not logged.

const MAX_BYTES: usize = 1024;

pub(crate) struct ShownUser(String);

/// How an account's saved user relates to the one shown. `Same` is greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Resemblance {
    /// One is written without the domain: `alex` for `alex@example.org`.
    Alias,
    Same,
}

impl ShownUser {
    /// `None` if the page shows nobody.
    pub(crate) fn read(text: &str) -> Option<Self> {
        let user = text.trim();
        let valid =
            !user.is_empty() && user.len() <= MAX_BYTES && !user.chars().any(char::is_control);
        valid.then(|| Self(user.to_lowercase()))
    }

    pub(crate) fn resembles(&self, saved: &str) -> Option<Resemblance> {
        let saved = saved.trim().to_lowercase();
        if saved.is_empty() {
            return None;
        }
        if saved == self.0 {
            return Some(Resemblance::Same);
        }
        let alias = match (saved.split_once('@'), self.0.split_once('@')) {
            (None, Some((name, _))) => saved == name,
            (Some((name, _)), None) => self.0 == name,
            _ => false,
        };
        alias.then_some(Resemblance::Alias)
    }
}

#[cfg(test)]
mod tests {
    use super::Resemblance::{Alias, Same};
    use super::*;

    #[test]
    fn a_saved_user_is_the_shown_one_only_if_it_is_written_the_same() {
        for (shown, saved, expected) in [
            ("alex@example.org", "alex@example.org", Some(Same)),
            (" Alex@Example.org ", "alex@example.org", Some(Same)),
            ("alex@example.org", "alex", Some(Alias)),
            ("alex", "alex@example.org", Some(Alias)),
            ("alex@example.org", "alex@example.com", None),
            ("alex@example.org", "alexa@example.org", None),
            ("alex@example.org", "ale", None),
            ("alex", "example.org", None),
            ("alex@example.org", "", None),
        ] {
            let found = ShownUser::read(shown).and_then(|user| user.resembles(saved));
            assert_eq!(found, expected, "{shown:?} with {saved:?}");
        }
    }

    #[test]
    fn a_page_that_shows_nobody_gives_no_hint() {
        let long = "a".repeat(MAX_BYTES + 1);
        for text in ["", "   ", "alex\n@example.org", long.as_str()] {
            assert!(ShownUser::read(text).is_none());
        }
    }
}
