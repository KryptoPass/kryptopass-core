//! An unlocked vault: one file, the templates and the keyring.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use kryptopass_core::vault::{Cipher, TemplateRegistry, Vault};
use kryptopass_identity::DeviceIdentity;
use kryptopass_openpgp::{Fingerprint, Keyring, KeyringCipher, Unlock};
use kryptopass_store::{OpenIndex, SqliteStore};

use crate::error::AppError;

/// A vault on the SQLite store, encrypting with GnuPG.
pub type AppVault = Vault<SqliteStore, KeyringCipher>;

/// What the person has open. Its vault may ask for the passphrase in
/// pinentry; background work uses [`VaultSession::background`], which never
/// prompts.
pub struct VaultSession {
    path: PathBuf,
    keyring: Keyring,
    /// Signs the versions this device writes.
    identity: Arc<DeviceIdentity>,
    index: Arc<OpenIndex>,
    vault: AppVault,
}

impl VaultSession {
    /// Opens the vault at `path`, creating it if it is new. Versions written
    /// in it are signed with `identity`, this device's Sync identity. Names
    /// are listed once [`Vault::reindex`] opened the index.
    pub fn open(
        path: impl Into<PathBuf>,
        keyring: Keyring,
        templates: Arc<TemplateRegistry>,
        identity: Arc<DeviceIdentity>,
    ) -> Result<Self, AppError> {
        Self::open_shared(
            path,
            keyring,
            templates,
            identity,
            Arc::new(OpenIndex::new()),
        )
    }

    /// Like [`VaultSession::open`], with an index other sessions on the same
    /// vault share.
    pub fn open_shared(
        path: impl Into<PathBuf>,
        keyring: Keyring,
        templates: Arc<TemplateRegistry>,
        identity: Arc<DeviceIdentity>,
        index: Arc<OpenIndex>,
    ) -> Result<Self, AppError> {
        let path = path.into();
        upgrade_vault(&path, &keyring)?;
        let store = SqliteStore::open(&path, Arc::clone(&identity))
            .map_err(AppError::Store)?
            .with_index(Arc::clone(&index));
        let cipher = KeyringCipher::new(keyring.clone(), Unlock::Ask);
        tracing::info!("vault session opened");
        Ok(Self {
            path,
            keyring,
            identity,
            index,
            vault: Vault::new(store, cipher, templates),
        })
    }

    pub fn vault(&self) -> &AppVault {
        &self.vault
    }

    pub fn vault_mut(&mut self) -> &mut AppVault {
        &mut self.vault
    }

    pub fn templates(&self) -> &Arc<TemplateRegistry> {
        self.vault.templates()
    }

    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    pub fn identity(&self) -> &Arc<DeviceIdentity> {
        &self.identity
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A second connection to the same file that only decrypts with
    /// passphrases gpg-agent already caches, for search and Sync. SQLite's
    /// journal lets it read while the session writes.
    pub fn background(&self) -> Result<AppVault, AppError> {
        background_vault(
            &self.path,
            &self.keyring,
            Arc::clone(self.templates()),
            Arc::clone(&self.identity),
            Arc::clone(&self.index),
        )
    }

    pub fn index(&self) -> &Arc<OpenIndex> {
        &self.index
    }

    /// Saves and closes the index, closes the vault and makes gpg-agent forget the passphrase of every
    /// key set to forget on lock, so reopening asks again. The store closes
    /// even if reading the settings or forgetting fails.
    pub fn lock(self) -> Result<(), AppError> {
        let Self {
            keyring,
            mut vault,
            index,
            ..
        } = self;
        if let Err(error) = vault.save_index() {
            // What it lacks is opened again on unlock.
            tracing::warn!(code = error.code(), "the index was not saved on lock");
        }
        index.close();
        let settings = vault.key_settings();
        drop(vault.into_parts());
        let keys = settings?
            .into_iter()
            .filter(|settings| settings.forget_on_lock)
            .map(|settings| Fingerprint::parse(settings.fingerprint.as_str()))
            .map(|key| key.map_err(kryptopass_openpgp::Error::from))
            .collect::<Result<Vec<_>, _>>()?;
        for key in &keys {
            keyring.forget_passphrase(key)?;
        }
        tracing::info!(forgotten = keys.len(), "vault session locked");
        Ok(())
    }
}

pub(crate) fn background_vault(
    path: &Path,
    keyring: &Keyring,
    templates: Arc<TemplateRegistry>,
    identity: Arc<DeviceIdentity>,
    index: Arc<OpenIndex>,
) -> Result<AppVault, AppError> {
    let store = SqliteStore::open_existing(path, identity)
        .map_err(AppError::Store)?
        .with_index(index);
    let cipher = KeyringCipher::new(keyring.clone(), Unlock::Cached);
    Ok(Vault::new(store, cipher, templates))
}

/// Brings the store at `path` to the current version, if it is of the one
/// before. Its names are encrypted to this device's keys, which needs no
/// passphrase; a key that cannot be encrypted to gets its index rebuilt later.
pub fn upgrade_vault(path: &Path, keyring: &Keyring) -> Result<(), AppError> {
    if !kryptopass_store::needs_upgrade(path).map_err(AppError::Store)? {
        return Ok(());
    }
    let cipher = KeyringCipher::new(keyring.clone(), Unlock::Cached);
    let keys = cipher.secret_keys().unwrap_or_else(|error| {
        tracing::warn!(%error, "own keys unavailable; the index will be rebuilt");
        Vec::new()
    });
    kryptopass_store::upgrade(path, &keys, |key, plaintext| {
        cipher
            .encrypt_index(plaintext.as_slice(), key)
            .inspect_err(|error| tracing::warn!(%error, "the index was not encrypted to a key"))
            .ok()
    })
    .map_err(AppError::Store)
}
