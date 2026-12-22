//! Feeding the private search index from the vault.
//!
//! The list's public metadata (titles) goes in as is; private values are
//! loaded in the background, only for fields a template marks
//! `search="index"` and that are not concealed. They come from the encrypted
//! index; an item it lacks is opened once, with a passphrase gpg-agent caches.

use std::path::PathBuf;
use std::sync::Arc;

use kp_template::{Field, SearchMode, Template};
use kryptopass_core::SecretId;
use kryptopass_core::vault::{ItemMeta, TemplateRegistry, VaultError};
use kryptopass_identity::DeviceIdentity;
use kryptopass_openpgp::Keyring;
use kryptopass_search::{CatalogRecord, Projection, RecordKey, SearchError, SearchSource};

use kryptopass_store::OpenIndex;

use crate::session::{AppVault, VaultSession, background_vault};
use crate::summary::summary_of;

/// Largest projection of one item, the index's per-field limit.
const MAX_PROJECTION_BYTES: usize = 64 * 1024;

/// The index catalog for the listed items: titles as public text, and which
/// items have private values worth loading.
pub fn catalog_records(items: &[ItemMeta], templates: &TemplateRegistry) -> Vec<CatalogRecord> {
    items
        .iter()
        .map(|meta| CatalogRecord {
            key: RecordKey {
                id: *meta.id.0.as_bytes(),
                revision: meta.revision,
            },
            public_fields: vec![meta.state.title.clone()],
            private_eligible: !meta.state.trashed
                && templates
                    .template(meta.state.template.as_str())
                    .is_ok_and(|template| indexed_fields(template).next().is_some()),
        })
        .collect()
}

pub(crate) fn indexed_fields(template: &Template) -> impl Iterator<Item = &Field> {
    template.fields().filter(|field| {
        field.search == SearchMode::Index && !field.field_type.is_concealed() && !field.conceal
    })
}

/// Loads projections for the search worker, on its own background
/// connection opened at first use.
pub struct VaultSearchSource {
    path: PathBuf,
    keyring: Keyring,
    templates: Arc<TemplateRegistry>,
    identity: Arc<DeviceIdentity>,
    index: Arc<OpenIndex>,
    vault: Option<AppVault>,
}

impl VaultSearchSource {
    /// A source over the vault `session` has open, through its own
    /// background connection opened on first use.
    pub fn new(session: &VaultSession) -> Self {
        Self {
            path: session.path().to_path_buf(),
            keyring: session.keyring().clone(),
            templates: Arc::clone(session.templates()),
            identity: Arc::clone(session.identity()),
            index: Arc::clone(session.index()),
            vault: None,
        }
    }

    fn vault(&mut self) -> Result<&AppVault, SearchError> {
        if self.vault.is_none() {
            let vault = background_vault(
                &self.path,
                &self.keyring,
                Arc::clone(&self.templates),
                Arc::clone(&self.identity),
                Arc::clone(&self.index),
            )
            .map_err(|_| SearchError::Unavailable)?;
            self.vault = Some(vault);
        }
        self.vault.as_ref().ok_or(SearchError::Unavailable)
    }
}

impl SearchSource for VaultSearchSource {
    fn load(&mut self, record: RecordKey) -> Result<Projection, SearchError> {
        let vault = self.vault()?;
        let meta = vault
            .item_meta(SecretId(uuid::Uuid::from_bytes(record.id)))
            .map_err(|error| match error {
                VaultError::ItemNotFound => SearchError::StaleRevision,
                _ => SearchError::Unavailable,
            })?;
        if meta.revision != record.revision || meta.state.trashed {
            return Err(SearchError::StaleRevision);
        }
        let summary = summary_of(vault, &meta).map_err(|_| SearchError::Unavailable)?;
        let texts: Vec<&str> = summary.texts().collect();
        // Streamed straight into protected memory, values separated by spaces.
        let characters = texts
            .iter()
            .enumerate()
            .flat_map(|(index, text)| (index > 0).then_some(' ').into_iter().chain(text.chars()))
            .map(Ok::<char, SearchError>);
        Projection::from_characters(characters, MAX_PROJECTION_BYTES)
    }
}
