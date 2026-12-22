//! Opening the vault: its file, the templates and the identity that signs what
//! this device writes.
//!
//! Every operation opens its own session on a worker thread, as SQLite
//! connections do not cross threads here. The identity and the templates live
//! for the process, and the index of the active vault while it is unlocked.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use kryptopass_app::{AppVault, VaultSession};
use kryptopass_core::vault::TemplateRegistry;
use kryptopass_identity::DeviceIdentity;
use kryptopass_openpgp::Keyring;
use kryptopass_store::{OpenIndex, SqliteStore};

use crate::storage::paths;

const PROFILE_DIRECTORY: &str = "peers-v1";

static IDENTITY: Mutex<Option<Arc<DeviceIdentity>>> = Mutex::new(None);
/// The index shared by every session on the vault at that path.
static INDEX: Mutex<Option<(PathBuf, Arc<OpenIndex>)>> = Mutex::new(None);
static TEMPLATES: OnceLock<Arc<TemplateRegistry>> = OnceLock::new();

fn app_id() -> &'static str {
    crate::app_info::APP_ID
}

/// The file of the active vault.
pub fn vault_path() -> Result<PathBuf> {
    paths::database_path(app_id())
}

/// The private directory of the device profile: identity and trust.
pub fn profile_directory() -> Result<PathBuf> {
    Ok(paths::browser_state_directory(app_id())?.join(PROFILE_DIRECTORY))
}

/// The templates items are built from.
pub fn templates() -> Result<&'static Arc<TemplateRegistry>> {
    if let Some(templates) = TEMPLATES.get() {
        return Ok(templates);
    }
    let templates =
        Arc::new(TemplateRegistry::builtin().context("built-in templates are invalid")?);
    Ok(TEMPLATES.get_or_init(|| templates))
}

/// The language templates are shown in.
pub fn language() -> String {
    std::env::var("LC_ALL")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("LC_MESSAGES")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .or_else(|| std::env::var("LANG").ok().filter(|value| !value.is_empty()))
        .and_then(|value| value.split(['_', '.', '@']).next().map(str::to_owned))
        .filter(|value| !value.is_empty() && value != "C" && value != "POSIX")
        .unwrap_or_else(|| "es".to_owned())
}

/// This device's identity, read once from the system keyring.
pub fn identity() -> Result<Arc<DeviceIdentity>> {
    let mut cached = IDENTITY.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(identity) = cached.as_ref() {
        return Ok(Arc::clone(identity));
    }
    let directory = profile_directory()?;
    let parent = directory
        .parent()
        .context("the device profile has no parent directory")?;
    std::fs::create_dir_all(parent).context("could not prepare the data directory")?;
    let identity = Arc::new(
        kryptopass_peers::PeerHost::signing_identity(&directory)
            .inspect_err(|error| tracing::warn!(%error, "device identity unavailable"))
            .context("the device identity is unavailable")?,
    );
    *cached = Some(Arc::clone(&identity));
    Ok(identity)
}

/// Drops the cached identity after the profile was reset.
pub fn forget_identity() {
    *IDENTITY.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
}

/// How long changes to the index gather before one write.
const INDEX_SAVE_DELAY: Duration = Duration::from_secs(1);

/// The index of the vault at `path`, closed until [`open_index`]. Another
/// path replaces it, and the names of the previous vault are wiped.
fn index_of(path: &Path) -> Arc<OpenIndex> {
    let mut slot = INDEX.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((active, index)) = slot.as_ref() {
        if active == path {
            return Arc::clone(index);
        }
        index.close();
    }
    let index = Arc::new(OpenIndex::closed());
    *slot = Some((path.to_path_buf(), Arc::clone(&index)));
    let saved = Arc::clone(&index);
    // It ends with the process: a replaced index never changes again.
    if let Err(error) = std::thread::Builder::new()
        .name("kp-index".into())
        .spawn(move || save_changes(&saved))
    {
        tracing::warn!(%error, "index changes will only be saved on lock");
    }
    index
}

fn save_changes(index: &OpenIndex) {
    let mut seen = 0;
    loop {
        seen = index.wait_change(seen);
        std::thread::sleep(INDEX_SAVE_DELAY);
        save_index(index);
    }
}

/// Failing loses nothing: what a stored index lacks is opened again.
fn save_index(index: &OpenIndex) {
    if !index.is_open() || !index.is_dirty() {
        return;
    }
    let saved = open_background().and_then(|mut vault| Ok(vault.save_index()?));
    if let Err(error) = saved {
        tracing::warn!(error = %format!("{error:#}"), "the index was not saved");
    }
}

/// Lets the active vault's names into memory. Only for an unlock that is
/// proving access; [`close_index`] if it does not finish.
pub fn open_index() -> Result<()> {
    index_of(&vault_path()?).open();
    Ok(())
}

/// Saves pending changes and wipes the names from memory.
pub fn close_index() {
    let active = INDEX
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|(_, index)| Arc::clone(index));
    if let Some(index) = active {
        save_index(&index);
        index.close();
    }
}

/// The person's keyring, telling the key timer about each decryption.
fn keyring() -> Keyring {
    Keyring::system().on_secret_use(crate::key_times::used)
}

/// A session that may ask for a passphrase, creating the default vault if new.
pub fn open_session() -> Result<VaultSession> {
    let path = vault_path()?;
    if let Some(active) = paths::active_vault_path(app_id())? {
        anyhow::ensure!(active.exists(), "the active vault no longer exists");
    }
    crate::infrastructure::entry_icons::bind_store(&path);
    let index = index_of(&path);
    VaultSession::open_shared(
        path,
        keyring(),
        Arc::clone(templates()?),
        identity()?,
        index,
    )
    .inspect_err(|error| tracing::warn!(code = error.code(), "vault did not open"))
    .context("could not open the vault")
}

/// A session on another vault file, which must already exist and be valid.
pub fn open_existing_session(path: PathBuf) -> Result<VaultSession> {
    // It is not the active vault yet, so it starts with nothing open.
    let index = Arc::new(OpenIndex::closed());
    SqliteStore::open_existing(&path, identity()?).context("not a valid vault")?;
    VaultSession::open_shared(
        path,
        keyring(),
        Arc::clone(templates()?),
        identity()?,
        index,
    )
    .context("could not open the vault")
}

/// A vault that only decrypts with passphrases gpg-agent already caches.
pub fn open_background() -> Result<AppVault> {
    Ok(open_session()?.background()?)
}

/// The store of the active vault, for a Sync session.
pub fn open_sync_store() -> Result<SqliteStore> {
    let path = vault_path()?;
    Ok(SqliteStore::open_existing(&path, identity()?)
        .context("could not open the vault store")?
        .with_index(index_of(&path)))
}
