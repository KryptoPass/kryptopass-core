//! The index in memory while the vault is open.

use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use kryptopass_core::KeyFingerprint;
use kryptopass_core::SensitiveBytes;
use kryptopass_core::vault::{Summary, VersionId};
use zeroize::Zeroizing;

use crate::format::{self, FormatError};
use crate::{FolderText, ItemText};

/// Entries by the version they belong to.
#[derive(Default)]
pub struct Texts {
    pub items: HashMap<VersionId, ItemText>,
    pub folders: HashMap<VersionId, FolderText>,
    /// See [`OpenIndex::icon_cache_key`].
    pub(crate) icon_cache: Option<Zeroizing<[u8; 32]>>,
}

/// An index to encrypt, and the change it includes, for [`OpenIndex::saved`].
pub struct Draft {
    pub plaintext: SensitiveBytes,
    pub change: u64,
}

struct State {
    open: bool,
    texts: Texts,
    /// Grows with every change and never goes back, not even on lock.
    change: u64,
    /// Keys whose message this process has read or is replacing, with the
    /// last change saved for each. The message of any other key may hold
    /// entries unknown here, so it is never overwritten.
    keys: HashMap<KeyFingerprint, Option<u64>>,
}

/// One vault's index, shared by every connection to it in the process.
///
/// Closed, it holds nothing and ignores what it is given.
pub struct OpenIndex {
    state: Mutex<State>,
    changed: Condvar,
}

impl OpenIndex {
    /// An empty index that accepts entries.
    pub fn new() -> Self {
        Self::with(true)
    }

    /// An index that holds nothing until [`OpenIndex::open`].
    pub fn closed() -> Self {
        Self::with(false)
    }

    fn with(open: bool) -> Self {
        Self {
            state: Mutex::new(State {
                open,
                texts: Texts::default(),
                change: 0,
                keys: HashMap::new(),
            }),
            changed: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn open(&self) {
        self.state().open = true;
    }

    /// Wipes every entry and ignores new ones until it opens again.
    pub fn close(&self) {
        let mut state = self.state();
        state.open = false;
        state.texts = Texts::default();
        state.keys.clear();
    }

    pub fn is_open(&self) -> bool {
        self.state().open
    }

    /// Reads several entries at once. `read` must not call back into the index.
    pub fn read<T>(&self, read: impl FnOnce(&Texts) -> T) -> T {
        read(&self.state().texts)
    }

    /// The random key that seals this vault's icon cache, which the index
    /// keeps so that it only exists while the vault is open. Made the first
    /// time; `None` until some key's message was read, since that may hold it.
    pub fn icon_cache_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        let mut state = self.state();
        if !state.open || state.keys.is_empty() {
            return None;
        }
        if let Some(key) = &state.texts.icon_cache {
            return Some(key.clone());
        }
        let mut key = Zeroizing::new([0_u8; 32]);
        getrandom::fill(key.as_mut_slice()).ok()?;
        state.texts.icon_cache = Some(key.clone());
        state.change += 1;
        drop(state);
        self.changed.notify_all();
        Some(key)
    }

    pub fn item(&self, version: VersionId) -> Option<ItemText> {
        self.read(|texts| texts.items.get(&version).cloned())
    }

    pub fn folder(&self, version: VersionId) -> Option<FolderText> {
        self.read(|texts| texts.folders.get(&version).cloned())
    }

    pub fn put_item(&self, version: VersionId, text: ItemText) {
        self.write(|texts| {
            texts.items.insert(version, text);
            true
        });
    }

    pub fn put_folder(&self, version: VersionId, text: FolderText) {
        self.write(|texts| {
            texts.folders.insert(version, text);
            true
        });
    }

    /// Adds what an item's content shows, if its version is still listed.
    pub fn put_summary(&self, version: VersionId, summary: Summary) {
        self.write(|texts| match texts.items.get_mut(&version) {
            Some(item) => {
                item.summary = Some(summary);
                true
            }
            None => false,
        });
    }

    /// Marks the index as changed, after versions were deleted: what is on
    /// disk still names them.
    pub fn touch(&self) {
        self.write(|_| true);
    }

    fn write(&self, change: impl FnOnce(&mut Texts) -> bool) {
        let mut state = self.state();
        if state.open && change(&mut state.texts) {
            state.change += 1;
            drop(state);
            self.changed.notify_all();
        }
    }

    /// Whether the message of `key` was read, or there was none to read.
    pub fn is_loaded(&self, key: &KeyFingerprint) -> bool {
        self.state().keys.contains_key(key)
    }

    /// Adds the entries of `key`'s message. Entries already here stay.
    /// Returns the versions the message names.
    pub fn load(
        &self,
        key: &KeyFingerprint,
        plaintext: &[u8],
    ) -> Result<Vec<VersionId>, FormatError> {
        let read = format::decode(plaintext)?;
        let named = read
            .items
            .keys()
            .chain(read.folders.keys())
            .copied()
            .collect();
        let mut state = self.state();
        if state.open {
            for (version, text) in read.items {
                state.texts.items.entry(version).or_insert(text);
            }
            for (version, text) in read.folders {
                state.texts.folders.entry(version).or_insert(text);
            }
            // Every message carries the same key; one that differs is rewritten.
            let same = match (&state.texts.icon_cache, read.icon_cache) {
                (None, stored) => {
                    state.texts.icon_cache = stored;
                    true
                }
                (Some(held), stored) => stored.is_some_and(|stored| stored == *held),
            };
            let saved = same.then_some(state.change);
            state.keys.insert(key.clone(), saved);
        }
        Ok(named)
    }

    /// Starts the message of `key` anew: it has none, or it is unreadable.
    pub fn start(&self, key: &KeyFingerprint) {
        let mut state = self.state();
        if state.open {
            state.keys.insert(key.clone(), None);
        }
    }

    /// Whether any loaded key has changes to save.
    pub fn is_dirty(&self) -> bool {
        let state = self.state();
        state
            .keys
            .values()
            .any(|saved| *saved != Some(state.change))
    }

    /// The message of `key` with the entries of `versions`, when it has
    /// changes to save.
    pub fn draft(
        &self,
        key: &KeyFingerprint,
        versions: &[VersionId],
    ) -> Result<Option<Draft>, FormatError> {
        let state = self.state();
        match state.keys.get(key) {
            Some(saved) if *saved != Some(state.change) => Ok(Some(Draft {
                plaintext: format::encode(&state.texts, versions)?,
                change: state.change,
            })),
            _ => Ok(None),
        }
    }

    /// Records that the message of `key` on disk includes `change`.
    pub fn saved(&self, key: &KeyFingerprint, change: u64) {
        if let Some(saved) = self.state().keys.get_mut(key) {
            *saved = Some(change);
        }
    }

    /// Blocks until something changes after `seen`; returns the last change.
    pub fn wait_change(&self, seen: u64) -> u64 {
        let mut state = self.state();
        while state.change == seen {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.change
    }
}

impl Default for OpenIndex {
    fn default() -> Self {
        Self::new()
    }
}
