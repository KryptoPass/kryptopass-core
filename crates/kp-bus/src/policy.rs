//! Who may read what, and the approvals waiting for an answer.
//!
//! - Level 2 (metadata): trusted programs, or programs the user allowed
//!   once; that choice is saved.
//! - Level 3 (secrets): a grant for one item or for the whole program,
//!   both forgotten when the vault locks.
//! - Filling: a grant for one item in one site of one browser, also until the
//!   vault locks. It never lets that browser use `Items`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kryptopass_process::Identity;

use crate::{Answer, Approval, CopyConfirmation, EntryGrant, Grants};

/// How many approvals may wait at once; more callers get `Busy`.
pub(crate) const MAX_PENDING: usize = 8;

pub(crate) struct Pending {
    pub(crate) approval: Approval,
    pub(crate) reply: async_channel::Sender<Answer>,
}

#[derive(Default)]
pub(crate) struct Policy {
    trusted: Vec<PathBuf>,
    grants_path: Option<PathBuf>,
    readers: BTreeSet<PathBuf>,
    /// Origins whose logins are never offered to be saved.
    never_save: BTreeSet<String>,
    program_secrets: BTreeSet<PathBuf>,
    /// `(program, item id)` → item title shown in the permissions settings.
    item_secrets: BTreeMap<(PathBuf, String), String>,
    /// How often each of KryptoPass's own programs asks before copying.
    confirmations: BTreeMap<PathBuf, CopyConfirmation>,
    /// Logins a browser may fill again without asking.
    fills: BTreeMap<FillGrant, AllowedFill>,
    /// `(browser, origin)` → the item filled last.
    last_filled: BTreeMap<(PathBuf, String), String>,
    pub(crate) pending: BTreeMap<String, Pending>,
    next_id: u64,
}

/// One item, in one site, for one running browser: it ends when the browser
/// closes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FillGrant {
    browser: PathBuf,
    pid: u32,
    start_time: u64,
    origin: String,
    item: String,
}

impl FillGrant {
    fn new(browser: &Identity, origin: &str, item: &str) -> Self {
        Self {
            browser: browser.exe.clone(),
            pid: browser.pid,
            start_time: browser.start_time,
            origin: origin.to_owned(),
            item: item.to_owned(),
        }
    }
}

pub(crate) struct AllowedFill {
    /// What the permissions settings show.
    pub(crate) shown: String,
    /// The saved address the user approved.
    pub(crate) approved: String,
    /// The account's user; empty if none.
    pub(crate) user: String,
}

impl Policy {
    pub(crate) fn new(trusted: Vec<PathBuf>, grants_path: Option<PathBuf>) -> Self {
        let (readers, never_save) = grants_path.as_deref().map(load).unwrap_or_default();
        Self {
            trusted,
            grants_path,
            readers,
            never_save,
            ..Self::default()
        }
    }

    pub(crate) fn may_read(&self, program: &Path) -> bool {
        self.trusted.iter().any(|path| path == program) || self.readers.contains(program)
    }

    pub(crate) fn allow_reader(&mut self, program: &Path) {
        if self.readers.insert(program.to_path_buf()) {
            self.save();
        }
    }

    pub(crate) fn is_never_saved(&self, origin: &str) -> bool {
        self.never_save.contains(origin)
    }

    pub(crate) fn never_save(&mut self, origin: &str) {
        if self.never_save.insert(origin.to_owned()) {
            self.save();
        }
    }

    /// Offers to save in that site again.
    pub(crate) fn revoke_never_save(&mut self, origin: &str) -> bool {
        let removed = self.never_save.remove(origin);
        if removed {
            self.save();
        }
        removed
    }

    pub(crate) fn confirmation(&self, program: &Path) -> Option<CopyConfirmation> {
        self.confirmations.get(program).copied()
    }

    /// Permissions given under the previous choice end, so a stricter one
    /// applies at once. False if nothing changed.
    pub(crate) fn set_confirmation(&mut self, program: &Path, choice: CopyConfirmation) -> bool {
        if self.confirmation(program) == Some(choice) {
            return false;
        }
        self.confirmations.insert(program.to_path_buf(), choice);
        self.program_secrets.remove(program);
        self.item_secrets.retain(|(known, _), _| known != program);
        true
    }

    /// Whether the owner may copy without asking. Only for the clipboard: a
    /// program that wants the value itself always needs a grant.
    pub(crate) fn may_copy(&self, program: &Path, item: &str) -> bool {
        self.confirmation(program) == Some(CopyConfirmation::Automatic)
            || self.may_reveal(program, item)
    }

    pub(crate) fn may_reveal(&self, program: &Path, item: &str) -> bool {
        self.program_secrets.contains(program)
            || self
                .item_secrets
                .contains_key(&(program.to_path_buf(), item.to_owned()))
    }

    pub(crate) fn allow_item(&mut self, program: &Path, item: &str, title: &str) {
        self.item_secrets
            .insert((program.to_path_buf(), item.to_owned()), title.to_owned());
    }

    /// False if this program must be approved entry by entry.
    pub(crate) fn allow_program(&mut self, program: &Path) -> bool {
        if self.confirmation(program) == Some(CopyConfirmation::EachEntry) {
            return false;
        }
        self.program_secrets.insert(program.to_path_buf());
        true
    }

    /// What this browser may fill in a site without asking, by item.
    pub(crate) fn allowed_fills<'a>(
        &'a self,
        browser: &'a Identity,
        origin: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a AllowedFill)> {
        self.fills.iter().filter_map(move |(grant, allowed)| {
            (*grant == FillGrant::new(browser, origin, &grant.item))
                .then_some((grant.item.as_str(), allowed))
        })
    }

    pub(crate) fn allow_fill(
        &mut self,
        browser: &Identity,
        origin: &str,
        item: &str,
        allowed: AllowedFill,
    ) {
        self.fills
            .insert(FillGrant::new(browser, origin, item), allowed);
    }

    pub(crate) fn last_filled(&self, browser: &Path, origin: &str) -> Option<String> {
        self.last_filled
            .get(&(browser.to_path_buf(), origin.to_owned()))
            .cloned()
    }

    pub(crate) fn set_last_filled(&mut self, browser: &Path, origin: &str, item: &str) {
        self.last_filled
            .insert((browser.to_path_buf(), origin.to_owned()), item.to_owned());
    }

    pub(crate) fn grants(&self) -> Grants {
        let path = |value: &PathBuf| value.to_string_lossy().into_owned();
        Grants {
            readers: self.readers.iter().map(path).collect(),
            never_save: self.never_save.iter().cloned().collect(),
            all_entries: self.program_secrets.iter().map(path).collect(),
            entries: self
                .item_secrets
                .iter()
                .map(|((program, item_id), item)| EntryGrant {
                    program: path(program),
                    item_id: item_id.clone(),
                    item: item.clone(),
                })
                .chain(self.fills.iter().map(|(grant, allowed)| EntryGrant {
                    program: path(&grant.browser),
                    item_id: grant.item.clone(),
                    item: allowed.shown.clone(),
                }))
                .collect(),
        }
    }

    pub(crate) fn revoke_reader(&mut self, program: &Path) -> bool {
        let removed = self.readers.remove(program);
        if removed {
            self.save();
        }
        removed
    }

    pub(crate) fn revoke_all_entries(&mut self, program: &Path) -> bool {
        self.program_secrets.remove(program)
    }

    pub(crate) fn revoke_entry(&mut self, program: &Path, item_id: &str) -> bool {
        let fills = self.fills.len();
        self.fills
            .retain(|grant, _| grant.browser != program || grant.item != item_id);
        self.item_secrets
            .remove(&(program.to_path_buf(), item_id.to_owned()))
            .is_some()
            || self.fills.len() != fills
    }

    /// On lock: secret grants end and every waiting approval is denied.
    pub(crate) fn lock(&mut self) {
        self.program_secrets.clear();
        self.item_secrets.clear();
        self.fills.clear();
        self.last_filled.clear();
        for (_, pending) in std::mem::take(&mut self.pending) {
            let _ = pending.reply.try_send(Answer::Deny);
        }
    }

    pub(crate) fn next_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    fn save(&self) {
        let Some(path) = &self.grants_path else {
            return;
        };
        let readers: Vec<String> = self
            .readers
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        let text = serde_json::json!({ "v": 1, "readers": readers, "neverSave": self.never_save })
            .to_string();
        let temporary = path.with_extension("tmp");
        let result =
            std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, path));
        if let Err(error) = result {
            tracing::warn!(phase = "bus", %error, "bus grants not saved");
        }
    }
}

/// Remembered readers and the sites whose logins are never saved.
fn load(path: &Path) -> (BTreeSet<PathBuf>, BTreeSet<String>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Default::default();
    };
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let texts = |key: &str| {
        value[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|text| text.as_str())
    };
    (
        texts("readers")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .collect(),
        texts("neverSave").map(str::to_owned).collect(),
    )
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Notes a delivery without the item: which items a program read is itself
/// sensitive, and the access log belongs encrypted in the vault (roadmap P5).
pub(crate) fn record_delivery(program: &Path, field: &str, how: &str) {
    tracing::info!(phase = "bus", program = %program.display(), field, how, "secret delivered");
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNNER: &str = "/usr/bin/kryptopass-krunner";
    const OTHER: &str = "/usr/bin/other";

    fn policy(choice: CopyConfirmation) -> Policy {
        let mut policy = Policy::new(vec![PathBuf::from(RUNNER)], None);
        policy.set_confirmation(Path::new(RUNNER), choice);
        policy
    }

    #[test]
    fn automatic_copies_but_never_hands_over_the_value() {
        let policy = policy(CopyConfirmation::Automatic);
        assert!(policy.may_copy(Path::new(RUNNER), "a"));
        assert!(!policy.may_reveal(Path::new(RUNNER), "a"));
        assert!(!policy.may_copy(Path::new(OTHER), "a"));
    }

    #[test]
    fn one_approval_covers_the_session_until_lock() {
        let mut policy = policy(CopyConfirmation::Session);
        assert!(!policy.may_copy(Path::new(RUNNER), "a"));
        assert!(policy.allow_program(Path::new(RUNNER)));
        assert!(policy.may_copy(Path::new(RUNNER), "b"));
        policy.lock();
        assert!(!policy.may_copy(Path::new(RUNNER), "b"));
    }

    #[test]
    fn each_entry_refuses_a_permission_for_all() {
        let mut policy = policy(CopyConfirmation::EachEntry);
        assert!(!policy.allow_program(Path::new(RUNNER)));
        policy.allow_item(Path::new(RUNNER), "a", "A");
        assert!(policy.may_copy(Path::new(RUNNER), "a"));
        assert!(!policy.may_copy(Path::new(RUNNER), "b"));
    }

    #[test]
    fn changing_the_choice_drops_only_that_programs_permissions() {
        let mut policy = policy(CopyConfirmation::Session);
        policy.allow_program(Path::new(RUNNER));
        policy.allow_item(Path::new(RUNNER), "a", "A");
        policy.allow_program(Path::new(OTHER));
        assert!(policy.set_confirmation(Path::new(RUNNER), CopyConfirmation::EachEntry));
        assert!(!policy.may_copy(Path::new(RUNNER), "a"));
        assert!(policy.may_copy(Path::new(OTHER), "a"));
        assert!(!policy.set_confirmation(Path::new(RUNNER), CopyConfirmation::EachEntry));
    }
}
