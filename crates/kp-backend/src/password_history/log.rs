//! What the history holds and what leaves it.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Of those that are no longer needed.
const LONGEST_SECONDS: i64 = 90 * 24 * 60 * 60;
const MOST: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PasswordState {
    /// Nobody knows how it ended: only the person can remove it.
    #[default]
    Unsaved,
    /// Copied to the account in `item`.
    Saved,
    /// Refused by the page, or changed for another.
    Unused,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PasswordSource {
    /// Written in a web page.
    #[default]
    Page,
    /// Taken from the generator window.
    Window,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GeneratedPassword {
    /// UUID.
    #[serde(default)]
    pub id: String,
    /// Empty if it was not for a website.
    pub origin: String,
    /// Empty if nobody knows it.
    pub user: String,
    /// The account it is in or, until it is saved, the one it is for.
    pub item: Option<String>,
    /// Unix seconds.
    pub created: i64,
    #[serde(default)]
    pub source: PasswordSource,
    #[serde(default)]
    pub state: PasswordState,
    /// The person knows that it is not saved.
    #[serde(default)]
    pub told: bool,
    /// When it stopped being needed, in Unix seconds.
    #[serde(default)]
    pub ended: i64,
    pub password: Zeroizing<String>,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Log {
    entries: Vec<GeneratedPassword>,
    /// Different from what is on disk.
    #[serde(skip)]
    changed: bool,
}

impl Log {
    pub(super) fn changed(&self) -> bool {
        self.changed
    }

    pub(super) fn entries(&self) -> &[GeneratedPassword] {
        &self.entries
    }

    /// The newest first.
    pub(super) fn into_entries(mut self) -> Vec<GeneratedPassword> {
        self.entries.sort_by_key(|entry| -entry.created);
        self.entries
    }

    /// What the log already says of that password is newer.
    pub(super) fn add(&mut self, entry: GeneratedPassword) {
        if self.entries.iter().all(|known| known.id != entry.id) {
            self.entries.push(entry);
            self.changed = true;
        }
    }

    pub(super) fn save(&mut self, id: &str, item: &str, now: i64) {
        self.end(id, PasswordState::Saved, now);
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
            entry.item = Some(item.to_owned());
        }
    }

    /// One that is in the vault stays as saved.
    pub(super) fn discard(&mut self, id: &str, now: i64) {
        let unsaved =
            |entry: &GeneratedPassword| entry.id == id && entry.state == PasswordState::Unsaved;
        if self.entries.iter().any(unsaved) {
            self.end(id, PasswordState::Unused, now);
        }
    }

    fn end(&mut self, id: &str, state: PasswordState, now: i64) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
            entry.state = state;
            entry.ended = now;
            self.changed = true;
        }
    }

    pub(super) fn remove(&mut self, id: &str) {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.id != id);
        self.changed |= self.entries.len() != before;
    }

    /// Unsaved ones of a web page that the person was not told about. They are
    /// from now on.
    pub(super) fn tell(&mut self) -> impl Iterator<Item = &GeneratedPassword> {
        let changed = &mut self.changed;
        self.entries
            .iter_mut()
            .filter(|entry| {
                entry.state == PasswordState::Unsaved
                    && entry.source == PasswordSource::Page
                    && !entry.told
            })
            .map(|entry| {
                entry.told = true;
                *changed = true;
                &*entry
            })
    }

    /// Removes the old ones and those that do not fit, never an unsaved one.
    pub(super) fn trim(&mut self, now: i64) {
        self.entries.retain(|entry| {
            entry.state == PasswordState::Unsaved || now - entry.ended <= LONGEST_SECONDS
        });
        let mut excess = self.entries.len().saturating_sub(MOST);
        self.entries.sort_by_key(|entry| entry.created);
        self.entries.retain(|entry| {
            let leaves = excess > 0 && entry.state != PasswordState::Unsaved;
            excess -= usize::from(leaves);
            !leaves
        });
    }

    /// Room for every escaped byte.
    pub(super) fn size(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| 512 + 6 * (entry.password.len() + entry.user.len() + entry.origin.len()))
            .sum::<usize>()
            + 64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: usize, state: PasswordState, at: i64) -> GeneratedPassword {
        GeneratedPassword {
            id: id.to_string(),
            origin: "https://example.org".into(),
            user: String::new(),
            item: None,
            created: at,
            source: PasswordSource::Page,
            state,
            told: false,
            ended: at,
            password: Zeroizing::new("secret".into()),
        }
    }

    fn log(entries: impl IntoIterator<Item = GeneratedPassword>) -> Log {
        let mut log = Log::default();
        entries.into_iter().for_each(|entry| log.add(entry));
        log
    }

    fn ids(log: Log) -> Vec<String> {
        log.into_entries()
            .into_iter()
            .map(|entry| entry.id)
            .collect()
    }

    #[test]
    fn an_unsaved_one_never_leaves_by_itself() {
        let old = 2 * MOST;
        let mut log = log((0..old).map(|id| entry(id, PasswordState::Unsaved, 0)));
        log.trim(10 * LONGEST_SECONDS);
        assert_eq!(log.entries().len(), old);
    }

    #[test]
    fn the_oldest_finished_ones_make_room() {
        let unsaved = (0..2).map(|id| entry(id, PasswordState::Unsaved, id as i64));
        let saved = (2..MOST + 3).map(|id| entry(id, PasswordState::Saved, id as i64));
        let mut log = log(unsaved.chain(saved));
        log.trim(MOST as i64);
        let left = ids(log);
        assert_eq!(left.len(), MOST);
        assert!(["0", "1"].iter().all(|id| left.contains(&(*id).to_owned())));
        assert!(
            ["2", "3", "4"]
                .iter()
                .all(|id| !left.contains(&(*id).to_owned()))
        );
    }

    #[test]
    fn time_counts_from_when_it_was_saved() {
        let mut log = log([entry(0, PasswordState::Unsaved, 0)]);
        let saved = 2 * LONGEST_SECONDS;
        log.save("0", "item", saved);
        log.trim(saved + LONGEST_SECONDS);
        assert_eq!(log.entries().len(), 1);
        log.trim(saved + LONGEST_SECONDS + 1);
        assert!(log.entries().is_empty());
    }

    #[test]
    fn a_saved_one_is_not_discarded() {
        let mut log = log([entry(0, PasswordState::Unsaved, 0)]);
        log.save("0", "item", 1);
        log.discard("0", 2);
        assert_eq!(log.entries()[0].state, PasswordState::Saved);
    }

    #[test]
    fn the_person_is_told_once() {
        let mut from_window = entry(2, PasswordState::Unsaved, 0);
        from_window.source = PasswordSource::Window;
        let mut log = log([
            entry(0, PasswordState::Unsaved, 0),
            entry(1, PasswordState::Saved, 0),
            from_window,
        ]);
        assert_eq!(log.tell().count(), 1);
        assert_eq!(log.tell().count(), 0);
    }
}
