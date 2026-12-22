//! Opening the index and completing it.
//!
//! The index is one OpenPGP message per key of this device, so opening the
//! vault takes one decryption per key. What it lacks (versions received from
//! another device, or written since it was last saved) is opened one by one.

use std::collections::HashSet;

use super::cipher::CipherError;
use super::error::VaultError;
use super::record::{ItemMeta, VersionId};
use super::state::{open_folder, open_state};
use super::store::{Change, IndexedFolder, IndexedVersion, OpaqueItem, SealedRecord, StoreError};
use super::summary::Summary;
use super::{Cipher, Store, Vault, logged};
use crate::domain::KeyFingerprint;

/// Versions opened between writes, so an interrupted pass keeps its progress.
const BATCH: usize = 64;

/// What an indexing pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reindex {
    /// How many versions became listable.
    pub indexed: usize,
    /// A key of this device whose locked passphrase left versions out.
    pub waiting_for: Option<KeyFingerprint>,
}

impl<S: Store, C: Cipher> Vault<S, C> {
    /// Opens the index of every key and indexes what it lacks that this
    /// device can read. Returns how many versions it had to open.
    ///
    /// Versions for other keys stay sealed, and those of a locked key wait
    /// for a later call; a version whose state is malformed is left out and
    /// reported. While the vault is locked it does nothing.
    pub fn reindex(&mut self) -> Result<usize, VaultError> {
        Ok(self.reindex_report()?.indexed)
    }

    /// Like [`Vault::reindex`], and says which key it was waiting for when a locked passphrase
    /// left versions out, so the person can be asked for that one.
    pub fn reindex_report(&mut self) -> Result<Reindex, VaultError> {
        logged("reindex", self.try_reindex())
    }

    /// Encrypts and stores the index of each key that has changes. Only uses
    /// public keys, so it never asks for a passphrase. A key that fails does
    /// not stop the rest: its index is completed again when it opens.
    pub fn save_index(&mut self) -> Result<(), VaultError> {
        logged("save_index", self.try_save_index())
    }

    /// The stored index of `key`, encrypted: opening it proves access to the
    /// key and saves decrypting it twice.
    pub fn stored_index(&self, key: &KeyFingerprint) -> Result<Option<Vec<u8>>, VaultError> {
        logged("stored_index", Ok(self.store.stored_index(key)?))
    }

    /// Takes the index of `key` already decrypted. One that cannot be read is
    /// started anew, never a reason to keep the vault closed.
    pub fn accept_index(&self, key: &KeyFingerprint, plaintext: &[u8]) -> Result<(), VaultError> {
        logged("accept_index", self.try_accept_index(key, plaintext))
    }

    /// What the index shows of an item's content, if it was opened before.
    pub fn summary(&self, version: VersionId) -> Option<Summary> {
        self.store.summary(version)
    }

    /// Keeps what an opened item shows, for lists and search.
    pub fn put_summary(&self, version: VersionId, summary: Summary) {
        self.store.put_summary(version, summary);
    }

    /// Metadata of one item, without decrypting it.
    pub fn item_meta(&self, id: crate::domain::SecretId) -> Result<ItemMeta, VaultError> {
        logged(
            "item_meta",
            self.store
                .item_meta(id)
                .map_err(Into::into)
                .and_then(|meta| meta.ok_or(VaultError::ItemNotFound)),
        )
    }

    /// Every key that opens a readable item, known while the vault is locked.
    pub fn recipient_keys(&self) -> Result<Vec<KeyFingerprint>, VaultError> {
        logged("recipient_keys", Ok(self.store.recipient_keys()?))
    }

    /// Whether nothing was ever stored, known while the vault is locked.
    pub fn is_empty(&self) -> Result<bool, VaultError> {
        logged("is_empty", Ok(self.store.is_empty()?))
    }

    /// Items stored here none of whose current versions this device opens,
    /// shown as not readable on this device.
    pub fn opaque_items(&self) -> Result<Vec<OpaqueItem>, VaultError> {
        logged("opaque_items", Ok(self.store.opaque_items()?))
    }

    fn try_accept_index(&self, key: &KeyFingerprint, plaintext: &[u8]) -> Result<(), VaultError> {
        match self.store.load_index(key, plaintext) {
            Ok(()) => Ok(()),
            Err(StoreError::Rejected(reason)) => {
                tracing::warn!(reason, "the stored index is unreadable; rebuilding it");
                self.store.start_index(key);
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Opens the index of each key not loaded yet. Returns the locked ones.
    fn load_indexes(
        &self,
        keys: &HashSet<KeyFingerprint>,
    ) -> Result<HashSet<KeyFingerprint>, VaultError> {
        let mut locked = HashSet::new();
        for key in keys {
            if self.store.is_index_loaded(key) {
                continue;
            }
            let Some(message) = self.store.stored_index(key)? else {
                self.store.start_index(key);
                continue;
            };
            match self.cipher.decrypt_index(&message) {
                Ok(plaintext) => self.try_accept_index(key, plaintext.as_slice())?,
                Err(CipherError::KeyUnavailable | CipherError::Canceled) => {
                    locked.insert(key.clone());
                }
                Err(error) => {
                    tracing::warn!(%error, "the stored index did not open; rebuilding it");
                    self.store.start_index(key);
                }
            }
        }
        Ok(locked)
    }

    fn try_reindex(&mut self) -> Result<Reindex, VaultError> {
        if !self.store.is_index_open() {
            return Ok(Reindex::default());
        }
        let keys: HashSet<KeyFingerprint> = self.secret_keys()?.into_iter().collect();
        let mut locked = self.load_indexes(&keys)?;
        let mut report = Reindex::default();
        let mut corrupt = 0_usize;
        let sealed = self.store.unindexed()?;
        for batch in sealed.chunks(BATCH) {
            let mut items = Vec::new();
            let mut folders = Vec::new();
            for version in batch {
                let own: Vec<&KeyFingerprint> = version
                    .recipients
                    .as_slice()
                    .iter()
                    .filter(|key| keys.contains(*key))
                    .collect();
                if own.is_empty() {
                    continue;
                }
                if own.iter().all(|key| locked.contains(*key)) {
                    report.waiting_for.get_or_insert_with(|| own[0].clone());
                    continue;
                }
                let plaintext = match self.cipher.decrypt(&version.state) {
                    Ok(plaintext) => plaintext,
                    Err(CipherError::NotARecipient) => continue,
                    Err(CipherError::KeyUnavailable | CipherError::Canceled) => {
                        // Other keys may still be open; these are not asked for again.
                        report.waiting_for.get_or_insert_with(|| own[0].clone());
                        locked.extend(own.into_iter().cloned());
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let opened = match version.record {
                    SealedRecord::Item(item) => open_state(plaintext.as_slice()).map(|state| {
                        items.push(IndexedVersion {
                            id: version.id,
                            item,
                            state,
                        });
                    }),
                    SealedRecord::Folder(folder) => {
                        open_folder(plaintext.as_slice()).map(|state| {
                            folders.push(IndexedFolder {
                                id: version.id,
                                folder,
                                state,
                            });
                        })
                    }
                };
                if opened.is_err() {
                    corrupt += 1;
                }
            }
            report.indexed += items.len() + folders.len();
            // Folders first, so items indexed with them find their folder.
            if !folders.is_empty() {
                self.store.commit(Change::IndexFolders(folders))?;
            }
            if !items.is_empty() {
                self.store.commit(Change::Index(items))?;
            }
            self.try_save_index()?;
        }
        self.try_save_index()?;
        if corrupt > 0 {
            tracing::warn!(corrupt, "versions with an unreadable state left unindexed");
        }
        tracing::debug!(
            indexed = report.indexed,
            waiting = report.waiting_for.is_some(),
            "versions indexed"
        );
        Ok(report)
    }

    fn try_save_index(&mut self) -> Result<(), VaultError> {
        if !self.store.is_index_open() {
            return Ok(());
        }
        for key in self.secret_keys()? {
            let Some(draft) = self.store.index_draft(&key)? else {
                continue;
            };
            let message = match self.cipher.encrypt_index(draft.plaintext.as_slice(), &key) {
                Ok(message) => message,
                Err(error) => {
                    tracing::warn!(%error, "the index was not saved for a key");
                    continue;
                }
            };
            self.store.commit(Change::SaveIndex {
                key,
                message,
                change: draft.change,
            })?;
        }
        Ok(())
    }
}
