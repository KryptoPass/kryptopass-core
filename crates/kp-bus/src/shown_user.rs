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
