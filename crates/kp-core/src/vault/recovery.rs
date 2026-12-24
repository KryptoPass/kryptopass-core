//! Getting back items another device deleted.

use super::cipher::CipherError;
use super::error::VaultError;
use super::item::{IconChoice, NewItem, Recipients};
use super::record::{ItemMeta, VersionId};
use super::state::open_state;
use super::store::{Change, Recoverable};
use super::{Cipher, Store, Vault, logged};

/// An item another device deleted that can still be restored here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedElsewhere {
    pub version: VersionId,
    pub title: String,
    /// The device that deleted it.
    pub deleted_by: [u8; 32],
    pub deleted_at_millis: u64,
}

impl<S: Store, C: Cipher> Vault<S, C> {
    /// What other devices deleted lately and this device can open.
    pub fn deleted_elsewhere(&self) -> Result<Vec<DeletedElsewhere>, VaultError> {
        logged("deleted_elsewhere", self.try_deleted_elsewhere())
    }

    /// Creates a new item with what `version` held. The deleted one stays
    /// deleted on every device.
    pub fn restore_deleted(&mut self, version: VersionId) -> Result<ItemMeta, VaultError> {
        logged("restore_deleted", self.try_restore(version))
    }

    /// Drops one for good before its time.
    pub fn forget_deleted(&mut self, version: VersionId) -> Result<(), VaultError> {
        logged(
            "forget_deleted",
            self.store
                .commit(Change::ForgetRecoverable(version))
                .map_err(Into::into),
        )
    }

    fn try_deleted_elsewhere(&self) -> Result<Vec<DeletedElsewhere>, VaultError> {
        let mut deleted = Vec::new();
        for kept in self.store.recoverable()? {
            let state = match self.cipher.decrypt(&kept.state) {
                Ok(plaintext) => open_state(plaintext.as_slice())?,
                Err(CipherError::NotARecipient) => continue,
                Err(error) => return Err(error.into()),
            };
            deleted.push(DeletedElsewhere {
                version: kept.version,
                title: state.title,
                deleted_by: kept.deleted_by,
                deleted_at_millis: kept.deleted_at_millis,
            });
        }
        Ok(deleted)
    }

    fn try_restore(&mut self, version: VersionId) -> Result<ItemMeta, VaultError> {
        let kept: Recoverable = self
            .store
            .recoverable()?
            .into_iter()
            .find(|kept| kept.version == version)
            .ok_or(VaultError::ItemNotFound)?;
        let opened = open_state(self.cipher.decrypt(&kept.state)?.as_slice())?;
        let folder = match opened.folder {
            Some(folder) => self.store.folder(folder)?.map(|folder| folder.id),
            None => None,
        };
        let title = opened.title.clone();
        let state = opened.with_recipients(kept.recipients.clone());
        let meta = ItemMeta {
            id: kept.item,
            head: version,
            revision: 0,
            conflicted: false,
            state,
        };
        let (content, _) = self.decrypt(&meta, &kept.ciphertext)?;
        let restored = self.try_create_item(NewItem {
            folder,
            title,
            content,
            recipients: Recipients::Explicit(kept.recipients),
            icon: IconChoice::Automatic,
            link: None,
        })?;
        self.store.commit(Change::ForgetRecoverable(version))?;
        tracing::info!(item = %restored.id.0, "item deleted by another device restored");
        Ok(restored)
    }
}
