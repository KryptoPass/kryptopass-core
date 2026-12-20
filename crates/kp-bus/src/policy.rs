//! Who may read what, and the approvals waiting for an answer.
//!
//! - Level 2 (metadata): trusted programs, or programs the user allowed
//!   once; that choice is saved.
//! - Level 3 (secrets): a grant for one item or for the whole program,
//!   both forgotten when the vault locks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{Answer, Approval, EntryGrant, Grants};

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
    program_secrets: BTreeSet<PathBuf>,
    /// `(program, item id)` → item title shown in the permissions settings.
    item_secrets: BTreeMap<(PathBuf, String), String>,
    pub(crate) pending: BTreeMap<String, Pending>,
    next_id: u64,
}

impl Policy {
    pub(crate) fn new(trusted: Vec<PathBuf>, grants_path: Option<PathBuf>) -> Self {
        let readers = grants_path.as_deref().map(load_readers).unwrap_or_default();
        Self {
            trusted,
            grants_path,
            readers,
            ..Self::default()
        }
    }

    pub(crate) fn may_read(&self, program: &Path) -> bool {
        self.trusted.iter().any(|path| path == program) || self.readers.contains(program)
    }

    pub(crate) fn allow_reader(&mut self, program: &Path) {
        if self.readers.insert(program.to_path_buf()) {
            self.save_readers();
        }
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

    pub(crate) fn allow_program(&mut self, program: &Path) {
        self.program_secrets.insert(program.to_path_buf());
    }

    pub(crate) fn grants(&self) -> Grants {
        let path = |value: &PathBuf| value.to_string_lossy().into_owned();
        Grants {
            readers: self.readers.iter().map(path).collect(),
            all_entries: self.program_secrets.iter().map(path).collect(),
            entries: self
                .item_secrets
                .iter()
                .map(|((program, item_id), item)| EntryGrant {
                    program: path(program),
                    item_id: item_id.clone(),
                    item: item.clone(),
                })
                .collect(),
        }
    }

    pub(crate) fn revoke_reader(&mut self, program: &Path) -> bool {
        let removed = self.readers.remove(program);
        if removed {
            self.save_readers();
        }
        removed
    }

    pub(crate) fn revoke_all_entries(&mut self, program: &Path) -> bool {
        self.program_secrets.remove(program)
    }

    pub(crate) fn revoke_entry(&mut self, program: &Path, item_id: &str) -> bool {
        self.item_secrets
            .remove(&(program.to_path_buf(), item_id.to_owned()))
            .is_some()
    }

    /// On lock: secret grants end and every waiting approval is denied.
    pub(crate) fn lock(&mut self) {
        self.program_secrets.clear();
        self.item_secrets.clear();
        for (_, pending) in std::mem::take(&mut self.pending) {
            let _ = pending.reply.try_send(Answer::Deny);
        }
    }

    pub(crate) fn next_id(&mut self) -> String {
        self.next_id += 1;
        self.next_id.to_string()
    }

    fn save_readers(&self) {
        let Some(path) = &self.grants_path else {
            return;
        };
        let readers: Vec<String> = self
            .readers
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        let text = serde_json::json!({ "v": 1, "readers": readers }).to_string();
        let temporary = path.with_extension("tmp");
        let result =
            std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, path));
        if let Err(error) = result {
            tracing::warn!(phase = "bus", %error, "bus grants not saved");
        }
    }
}

fn load_readers(path: &Path) -> BTreeSet<PathBuf> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    value["readers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|reader| reader.as_str())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .collect()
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
