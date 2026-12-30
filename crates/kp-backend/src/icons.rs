//! The icons of the active vault, open while it is.
//!
//! The only place of the desktop that opens `kp-icons`: it gives it the table
//! of the vault and OpenPGP, tells it which icons the items use, and passes on
//! when one changed. What to fetch, save or ask for is decided there.

mod exchange;

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};

use anyhow::{Result, ensure};
use kp_icons::{
    AddError, Host, IconRef, Icons, IconsConfig, IconsHandle, ImageId, KeyId, Observer, Parts,
    Usage,
};
use kryptopass_core::util::unix_millis;
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{EntryIcon, KeyFingerprint, SecretId};
use kryptopass_openpgp::{Keyring, KeyringSeal};
use kryptopass_store::IconTable;
use tokio::sync::watch;

use crate::vault_access;

pub use exchange::exchange;

/// Those of the open vault. `None` while it is locked.
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
/// When each icon last changed, so that who keeps its pixels asks again.
static CHANGES: Mutex<Option<Changes>> = Mutex::new(None);
static LISTENERS: RwLock<Vec<Listener>> = RwLock::new(Vec::new());

type Listener = Box<dyn Fn(&[IconRef]) + Send + Sync>;

struct Active {
    icons: Icons,
    vault: PathBuf,
    seen: Seen,
}

/// The list and the keys that the icons in use were last taken from.
#[derive(Default, PartialEq, Eq)]
struct Seen {
    items: Vec<(SecretId, u64)>,
    keys: Vec<KeyFingerprint>,
}

/// In milliseconds since the Unix epoch.
struct Changes {
    opened: u64,
    icons: HashMap<IconRef, u64>,
}

fn active() -> MutexGuard<'static, Option<Active>> {
    ACTIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn changes() -> MutexGuard<'static, Option<Changes>> {
    CHANGES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The vault unlocked. Failing leaves it without icons, never closed.
pub(crate) fn open() {
    if let Err(error) = try_open() {
        tracing::error!(error = %format!("{error:#}"), "the vault opens without icons");
    }
}

fn try_open() -> Result<()> {
    let vault = vault_access::vault_path()?;
    let mut active = active();
    if active.as_ref().is_some_and(|open| open.vault == vault) {
        return Ok(());
    }
    let parts = Parts {
        storage: Arc::new(IconTable::open(&vault)?),
        // Without the timer of the keys: reading icons is not using a key.
        seal: Arc::new(KeyringSeal::new(Keyring::system())),
        observer: Arc::new(Announcer),
    };
    let icons = Icons::open(IconsConfig::default(), parts);
    for key in vault_access::open_keys() {
        icons.open_key(KeyId(key.as_str().to_owned()));
    }
    *changes() = Some(Changes {
        opened: unix_millis(),
        icons: HashMap::new(),
    });
    *active = Some(Active {
        icons,
        vault,
        seen: Seen::default(),
    });
    Ok(())
}

/// Saves what is pending and wipes them from memory. Also before the program
/// ends, since nothing else would do it.
pub fn close() {
    // Out of the lock: saving takes a moment, and the observer may be waiting.
    let closing = active().take();
    drop(closing);
    *changes() = None;
}

/// Those of the open vault. After it locks, the handle gives nothing.
pub fn handle() -> Option<IconsHandle> {
    active().as_ref().map(|open| open.icons.handle())
}

/// Calls `changed` with the icons that came or changed, from another thread.
/// It must not wait.
pub fn on_change(changed: impl Fn(&[IconRef]) + Send + Sync + 'static) {
    LISTENERS
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Box::new(changed));
}

/// Changes with the image of `icon`.
pub fn revision(icon: &IconRef) -> u64 {
    changes().as_ref().map_or(0, |changes| {
        changes.icons.get(icon).copied().unwrap_or(changes.opened)
    })
}

/// The icon of an item, for `kp-icons`.
pub fn reference(icon: &EntryIcon) -> Option<IconRef> {
    match icon {
        EntryIcon::Site { host } => Host::parse(host).ok().map(IconRef::Site),
        EntryIcon::Custom { .. } => icon.image().map(|image| IconRef::Custom(ImageId(image))),
    }
}

/// Tells which icons the items use, if the list or the open keys changed.
/// `items` is the whole list, the trash included.
pub(crate) fn set_used(items: &[ItemMeta]) {
    let seen = Seen {
        items: items.iter().map(|meta| (meta.id, meta.revision)).collect(),
        keys: vault_access::open_keys(),
    };
    let mut active = active();
    let Some(open) = active.as_mut() else {
        return;
    };
    if open.seen == seen {
        return;
    }
    open.seen = seen;
    let keys = &open.seen.keys;
    for key in keys {
        open.icons.open_key(KeyId(key.as_str().to_owned()));
    }
    let used = usages(items, keys);
    tracing::debug!(icons = used.len(), keys = keys.len(), "icons in use");
    open.icons.handle().set_used(used);
    drop(active);
    asks().send_modify(|times| *times = times.wrapping_add(1));
}

fn usages(items: &[ItemMeta], keys: &[KeyFingerprint]) -> Vec<Usage> {
    let mut used: HashMap<IconRef, Vec<KeyId>> = HashMap::new();
    for meta in items {
        let Some(icon) = meta.state.icon.as_ref().and_then(reference) else {
            continue;
        };
        let known = used.entry(icon).or_default();
        for key in meta.state.recipients.as_slice() {
            if keys.contains(key) && !known.iter().any(|known| known.0 == key.as_str()) {
                known.push(KeyId(key.as_str().to_owned()));
            }
        }
    }
    used.into_iter()
        .map(|(icon, keys)| Usage { icon, keys })
        .collect()
}

/// Changes when it is worth asking the other devices for what is lacking.
fn asks() -> &'static watch::Sender<u64> {
    static ASKS: OnceLock<watch::Sender<u64>> = OnceLock::new();
    ASKS.get_or_init(|| watch::Sender::new(0))
}

/// Takes in an image file for an item that the keys in `recipients` open.
/// Waits until it is saved.
pub fn add_file(path: &Path, recipients: &[KeyFingerprint]) -> Result<EntryIcon> {
    let limit = IconsConfig::default().clean.custom_bytes;
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "the icon is not a file");
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "the image is too large");

    let open = vault_access::open_keys();
    let mut keys: Vec<_> = open.iter().filter(|key| recipients.contains(key)).collect();
    if keys.is_empty() {
        // The item has no key of this device yet: the list says later which ones.
        keys = open.iter().collect();
    }
    let keys = keys
        .into_iter()
        .map(|key| KeyId(key.as_str().to_owned()))
        .collect();
    let icons = handle().ok_or(AddError::Locked)?;
    let image = tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(icons.add(bytes, keys))?;
    Ok(EntryIcon::custom(image.0))
}

struct Announcer;

impl Observer for Announcer {
    fn changed(&self, icons: &[IconRef]) {
        let now = unix_millis();
        if let Some(changes) = changes().as_mut() {
            for icon in icons {
                changes.icons.insert(icon.clone(), now);
            }
        }
        for listener in LISTENERS
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            listener(icons);
        }
    }
}
