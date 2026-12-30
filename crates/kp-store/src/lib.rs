//! SQLite implementation of the vault's [`Store`] port.
//!
//! Items are stored as version graphs (see `schema`): writes add immutable
//! versions instead of overwriting, so concurrent edits from Sync or another
//! device stay side by side as heads until a merge joins them, and the common
//! ancestor of any two versions is always at hand as a merge base.
//!
//! Only ciphertext, ids, structure and flags are stored. Names are in the
//! index (`kp-index`), which the vault encrypts before the store keeps it; the
//! store never sees content or keys.

pub mod aliases;
mod convert;
mod filesystem;
mod graph;
mod open;
mod read;
mod schema;
mod sync;
pub mod trust;
pub(crate) mod write;

use kryptopass_core::vault::{
    Change, IndexDraft, ItemMeta, ItemRecord, ItemVersion, KeySettings, OpaqueItem, Recoverable,
    SealedVersion, Store, StoreError, Summary, VersionId, VersionInfo,
};
use kryptopass_core::{
    EntryIconAsset, Folder, FolderId, KeyFingerprint, RecipientSet, SecretId, SecretLink,
};
use kryptopass_identity::DeviceIdentity;
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use convert::{SqlResult, StoreResult};

pub use kryptopass_core::util::MAX_CIPHERTEXT_BYTES;
pub use kryptopass_index::OpenIndex;

/// The vault store on one SQLite file. It signs the versions and deletion
/// marks this device writes with `identity`, the device's Sync identity.
pub struct SqliteStore {
    connection: Connection,
    identity: Arc<DeviceIdentity>,
    index: Arc<OpenIndex>,
}

impl SqliteStore {
    /// Writes a consistent, compacted copy of the store to a new file.
    pub fn export_copy(&self, destination: &std::path::Path) -> anyhow::Result<()> {
        let destination = destination
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("the copy path is not valid text"))?;
        self.connection
            .execute("VACUUM INTO ?1", [destination])
            .map_err(|_| anyhow::anyhow!("could not copy the store"))?;
        // What another device deleted is only recoverable here, for a while.
        Connection::open(destination)
            .and_then(|copy| copy.execute_batch("DELETE FROM recoverable; VACUUM;"))
            .map_err(|_| anyhow::anyhow!("could not finish the store copy"))
    }

    /// Runs a read in one transaction, so it sees a single consistent state.
    fn read<T>(&self, query: impl FnOnce(&Connection) -> StoreResult<T>) -> StoreResult<T> {
        let transaction = self.connection.unchecked_transaction().sql()?;
        let result = query(&transaction)?;
        transaction.commit().sql()?;
        Ok(result)
    }
}

impl Store for SqliteStore {
    fn folders(&self) -> Result<Vec<Folder>, StoreError> {
        self.read(|connection| read::folders(connection, &self.index))
    }

    fn folder(&self, id: FolderId) -> Result<Option<Folder>, StoreError> {
        self.read(|connection| read::folder(connection, &self.index, id))
    }

    fn wanted_parent(&self, id: FolderId) -> Result<Option<FolderId>, StoreError> {
        self.read(|connection| read::wanted_parent(connection, id))
    }

    fn wanted_folder(&self, version: VersionId) -> Result<Option<FolderId>, StoreError> {
        self.read(|connection| read::wanted_folder(connection, version))
    }

    fn items(&self) -> Result<Vec<ItemMeta>, StoreError> {
        self.read(|connection| read::items(connection, &self.index))
    }

    fn items_added(&self) -> Result<HashMap<SecretId, u64>, StoreError> {
        self.read(read::items_added)
    }

    fn item_meta(&self, id: SecretId) -> Result<Option<ItemMeta>, StoreError> {
        self.read(|connection| read::item_meta(connection, &self.index, id))
    }

    fn item(&self, id: SecretId) -> Result<Option<ItemRecord>, StoreError> {
        self.read(|connection| read::item(connection, &self.index, id))
    }

    fn links(&self) -> Result<Vec<SecretLink>, StoreError> {
        self.read(read::links)
    }

    fn link_of(&self, id: SecretId) -> Result<Option<SecretId>, StoreError> {
        self.read(|connection| read::link_of(connection, id))
    }

    fn icon_asset(&self, id: uuid::Uuid) -> Result<Option<EntryIconAsset>, StoreError> {
        self.read(|connection| read::icon_asset(connection, id))
    }

    fn heads(&self, id: SecretId) -> Result<Vec<VersionInfo>, StoreError> {
        self.read(|connection| read::versions(connection, &self.index, id, read::Versions::Heads))
    }

    fn history(&self, id: SecretId) -> Result<Vec<VersionInfo>, StoreError> {
        self.read(|connection| read::versions(connection, &self.index, id, read::Versions::All))
    }

    fn version(&self, id: SecretId, version: VersionId) -> Result<Option<ItemVersion>, StoreError> {
        self.read(|connection| read::version(connection, &self.index, id, version))
    }

    fn merge_base(
        &self,
        id: SecretId,
        a: VersionId,
        b: VersionId,
    ) -> Result<Option<VersionId>, StoreError> {
        self.read(|connection| {
            for version in [a, b] {
                if !write::belongs(connection, id, version)? {
                    return Err(StoreError::Rejected("version is not part of the item"));
                }
            }
            let edges = read::parents_of(connection, id)?;
            Ok(graph::merge_base(&edges, a, b))
        })
    }

    fn default_recipients(&self) -> Result<Option<RecipientSet>, StoreError> {
        self.read(read::default_recipients)
    }

    fn key_settings(&self) -> Result<Vec<KeySettings>, StoreError> {
        self.read(read::key_settings)
    }

    fn unindexed(&self) -> Result<Vec<SealedVersion>, StoreError> {
        self.read(|connection| read::unindexed(connection, &self.index))
    }

    fn recipient_keys(&self) -> Result<Vec<KeyFingerprint>, StoreError> {
        self.read(read::recipient_keys)
    }

    fn is_empty(&self) -> Result<bool, StoreError> {
        self.read(read::is_empty)
    }

    fn is_index_open(&self) -> bool {
        self.index.is_open()
    }

    fn stored_index(&self, key: &KeyFingerprint) -> Result<Option<Vec<u8>>, StoreError> {
        self.read(|connection| read::sealed_index(connection, key))
    }

    fn is_index_loaded(&self, key: &KeyFingerprint) -> bool {
        self.index.is_loaded(key)
    }

    fn load_index(&self, key: &KeyFingerprint, plaintext: &[u8]) -> Result<(), StoreError> {
        let named = self
            .index
            .load(key, plaintext)
            .map_err(|_| StoreError::Rejected("the index is malformed"))?;
        let stored: HashSet<VersionId> = self
            .read(|connection| read::versions_for(connection, key))?
            .into_iter()
            .collect();
        if named.iter().any(|version| !stored.contains(version)) {
            // It names versions deleted since it was saved.
            self.index.touch();
        }
        Ok(())
    }

    fn start_index(&self, key: &KeyFingerprint) {
        self.index.start(key);
    }

    fn index_draft(&self, key: &KeyFingerprint) -> Result<Option<IndexDraft>, StoreError> {
        let versions = self.read(|connection| read::versions_for(connection, key))?;
        let draft = self
            .index
            .draft(key, &versions)
            .map_err(|_| StoreError::Rejected("the index is too large"))?;
        Ok(draft.map(|draft| IndexDraft {
            plaintext: draft.plaintext,
            change: draft.change,
        }))
    }

    fn summary(&self, version: VersionId) -> Option<Summary> {
        self.index.item(version)?.summary.clone()
    }

    fn put_summary(&self, version: VersionId, summary: Summary) {
        self.index.put_summary(version, summary);
    }

    fn opaque_items(&self) -> Result<Vec<OpaqueItem>, StoreError> {
        self.read(read::opaque_items)
    }

    fn recoverable(&self) -> Result<Vec<Recoverable>, StoreError> {
        self.read(sync::recoverable)
    }

    fn commit(&mut self, change: Change) -> Result<(), StoreError> {
        write::commit(&mut self.connection, &self.identity, &self.index, change)
    }
}

// A Sync session takes the store to its worker thread.
const _: fn() = || {
    fn send<T: Send>() {}
    send::<SqliteStore>();
};
