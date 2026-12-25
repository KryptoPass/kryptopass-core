//! Who can decrypt an item.

use super::error::VaultError;
use super::item::ItemEdit;
use super::record::ItemMeta;
use super::{Cipher, Store, Vault, logged};
use crate::domain::{RecipientSet, SecretId};

impl<S: Store, C: Cipher> Vault<S, C> {
    /// Re-encrypts an item for a new recipient set, only at revision `base`.
    /// The same set writes nothing.
    ///
    /// To change the content too, use one [`ItemEdit`] with both: two writes
    /// would leave the new content readable by whoever loses access.
    pub fn change_recipients(
        &mut self,
        id: SecretId,
        base: u64,
        recipients: RecipientSet,
    ) -> Result<ItemMeta, VaultError> {
        let meta = logged("change_recipients", self.record(id))?.meta;
        if meta.revision == base && meta.state.recipients == recipients {
            return Ok(meta);
        }
        self.update_item(ItemEdit::new(id, base).recipients(recipients))
    }
}
