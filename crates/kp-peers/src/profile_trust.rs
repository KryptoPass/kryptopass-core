//! Which devices may hold a Sync session with this profile.

use kryptopass_identity::{DeviceId, PublicIdentity};
use kryptopass_store::trust::SqliteTrustStore;
use kryptopass_sync::{SyncError, TrustSource};
use std::path::PathBuf;

/// Trust for Sync: this device and the authorized peers.
pub struct ProfileTrust {
    pub(crate) local: PublicIdentity,
    pub(crate) directory: PathBuf,
}

impl ProfileTrust {
    /// Trust for `local`, the identity of the profile in `directory`.
    pub fn new(local: PublicIdentity, directory: PathBuf) -> Self {
        Self { local, directory }
    }
}

impl TrustSource for ProfileTrust {
    fn lookup(&self, device_id: DeviceId) -> Result<Option<PublicIdentity>, SyncError> {
        if device_id == self.local.device_id {
            return Ok(Some(self.local));
        }
        let store = SqliteTrustStore::open_existing(&self.directory, self.local.device_id)
            .map_err(|_| SyncError::Storage)?;
        store.lookup(device_id)
    }
}
