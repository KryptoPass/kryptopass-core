//! How long gpg-agent keeps the passphrase of each key of this device.
//!
//! Joins what the person chose for each key, the key of the active vault and
//! the subkeys in the keyring, and hands them to the timer of `kp-keystate`.
//! Without [`start`] nothing is counted nor forgotten.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use kryptopass_core::KeyFingerprint;
use kryptopass_keystate::{KeyTimer, Retention, TimedKey};
use kryptopass_openpgp::{Fingerprint, Keyring};

use crate::keyring::catalog;

/// Forgetting takes milliseconds; this only bounds a stuck gpg-agent on exit.
const FINISH_TIMEOUT: Duration = Duration::from_secs(3);

static TIMER: OnceLock<KeyTimer> = OnceLock::new();
static VAULT_KEY: Mutex<Option<KeyFingerprint>> = Mutex::new(None);

/// Starts counting. `failed` gets the fingerprint of a key gpg-agent does not
/// forget, from another thread.
pub fn start(failed: impl Fn(&str) + Send + 'static) {
    if TIMER.get().is_some() {
        return;
    }
    match KeyTimer::start(None, timed_keys, failed) {
        Ok(timer) => drop(TIMER.set(timer)),
        Err(error) => tracing::error!(%error, "passphrases will only expire as GnuPG decides"),
    }
}

/// The key that unlocks the active vault.
pub fn set_vault_key(key: Option<KeyFingerprint>) {
    let mut current = VAULT_KEY.lock().unwrap_or_else(PoisonError::into_inner);
    if *current == key {
        return;
    }
    *current = key;
    drop(current);
    reload();
}

/// The settings or the subkeys of some key changed.
pub fn reload() {
    with_timer(KeyTimer::reload);
}

pub(crate) fn typed(keygrip: &str) {
    with_timer(|timer| timer.typed(keygrip));
}

pub(crate) fn used() {
    with_timer(KeyTimer::used);
}

/// Forgets every key KryptoPass takes care of: the vault locked.
pub fn lock() {
    with_timer(KeyTimer::lock);
}

/// Forgets them before the program ends, since nobody would count any more.
pub fn finish() {
    with_timer(|timer| {
        timer.lock();
        if !timer.flush(FINISH_TIMEOUT) {
            tracing::warn!("some passphrases may stay in gpg-agent after closing");
        }
    });
}

/// Whether the person chose that GnuPG alone decides about all these vault keys.
pub(crate) fn left_to_gnupg(keys: &[KeyFingerprint]) -> bool {
    let Ok(catalog) = catalog::read() else {
        return false;
    };
    !keys.is_empty()
        && keys.iter().all(|key| {
            catalog
                .identities
                .get(key.as_str())
                .is_some_and(|identity| identity.retention(true) == Retention::GnuPg)
        })
}

fn with_timer(action: impl FnOnce(&KeyTimer)) {
    if let Some(timer) = TIMER.get() {
        action(timer);
    }
}

fn timed_keys() -> Option<Vec<TimedKey>> {
    let catalog = catalog::read()
        .inspect_err(|error| tracing::warn!(%error, "the passphrase times could not be read"))
        .ok()?;
    let vault_key = VAULT_KEY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|key| key.as_str().to_owned());
    let mut retentions: BTreeMap<&str, Retention> = catalog
        .identities
        .iter()
        .map(|(fingerprint, identity)| {
            let vault_key = vault_key.as_deref() == Some(fingerprint);
            (fingerprint.as_str(), identity.retention(vault_key))
        })
        .collect();
    if let Some(key) = &vault_key {
        retentions
            .entry(key)
            .or_insert_with(|| catalog::Identity::default().retention(true));
    }
    let keyring = Keyring::system();
    Some(
        retentions
            .into_iter()
            .filter(|(_, retention)| *retention != Retention::GnuPg)
            .map(|(fingerprint, retention)| TimedKey {
                fingerprint: fingerprint.to_owned(),
                keygrips: keygrips(&keyring, fingerprint),
                retention,
            })
            .collect(),
    )
}

fn keygrips(keyring: &Keyring, fingerprint: &str) -> Vec<String> {
    Fingerprint::parse(fingerprint)
        .map_err(kryptopass_openpgp::Error::from)
        .and_then(|fingerprint| keyring.keygrips(&fingerprint))
        .inspect_err(|error| tracing::warn!(%error, "the subkeys of a key could not be read"))
        .unwrap_or_default()
}
