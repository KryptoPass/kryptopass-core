//! The passwords that were generated here and used, beside the vault. A page
//! gets one only once it is here, and it stays after the vault has it.
//!
//! They do not sync. Whoever can write there could add one, so none reaches
//! the vault unless a page has just taken it or the person chooses it.

mod files;
mod log;

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use kryptopass_app::AppVault;
use kryptopass_bus::{KeptPassword, VaultError};
use kryptopass_core::{ItemContent, RecipientSet, SecretId};
use kryptopass_openpgp::{KeyringCipher, Unlock};
use kryptopass_sites::{Page, saved_address, saved_origin};
use zeroize::Zeroizing;

use crate::{bus_vault, saved_logins, vault_access};
use files::Files;
use log::Log;
pub use log::{GeneratedPassword, PasswordSource, PasswordState};

impl GeneratedPassword {
    /// Of its website, as it is shown; empty if there is none.
    pub fn address(&self) -> String {
        saved_address(&self.origin).unwrap_or_default()
    }
}

/// How [`save`] ended.
pub enum Saving {
    /// The UUID of the account that has it now.
    Saved(String),
    /// Nothing was written: the account with this title has another password.
    Replaces(String),
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or_default()
}

fn recipients(vault: &AppVault) -> Result<RecipientSet> {
    vault
        .default_recipients()?
        .context("the vault has no recipients")
}

fn files(recipients: &RecipientSet, unlock: Unlock) -> Result<Files<'_, KeyringCipher>> {
    Ok(Files {
        directory: vault_access::vault_path()?.with_extension("new-passwords"),
        cipher: KeyringCipher::new(vault_access::keyring(), unlock),
        recipients,
    })
}

fn open() -> Result<AppVault> {
    bus_vault::open().map_err(|error| anyhow::anyhow!("vault not available: {error:?}"))
}

fn read(unlock: Unlock) -> Result<Vec<GeneratedPassword>> {
    files(&recipients(&open()?)?, unlock)?.entries()
}

fn change<T: Default>(unlock: Unlock, change: impl FnOnce(&mut Log) -> T) -> Result<T> {
    files(&recipients(&open()?)?, unlock)?.update(now(), change)
}

/// It is on disk when this returns.
pub(crate) fn add(vault: &AppVault, kept: &KeptPassword) -> Result<()> {
    files(&recipients(vault)?, Unlock::Cached)?.add(&GeneratedPassword {
        id: kept.id.clone(),
        origin: kept.origin.clone(),
        user: kept.user.clone(),
        item: kept.item.clone(),
        created: kept.created,
        source: PasswordSource::Page,
        state: PasswordState::Unsaved,
        told: false,
        ended: 0,
        password: kept.password.clone(),
    })
}

/// Adds one taken from the generator window for `item`, which may not exist
/// yet, and the first of its `addresses` that is of a website.
pub fn add_from_window(
    password: Zeroizing<String>,
    addresses: &[String],
    item: Option<String>,
) -> Result<()> {
    let origin = addresses.iter().find_map(|address| saved_origin(address));
    files(&recipients(&open()?)?, Unlock::Cached)?.add(&GeneratedPassword {
        id: uuid::Uuid::new_v4().to_string(),
        origin: origin.unwrap_or_default(),
        user: String::new(),
        item,
        created: now(),
        source: PasswordSource::Window,
        state: PasswordState::Unsaved,
        told: false,
        ended: 0,
        password,
    })
}

/// All of them, the newest first. The person asked for them: it may ask for
/// the passphrase.
pub fn entries() -> Result<Vec<GeneratedPassword>> {
    read(Unlock::Ask)
}

/// Those written in `page` that nobody has saved, the newest first.
pub(crate) fn of_page(page: &Page) -> Result<Vec<KeptPassword>> {
    Ok(read(Unlock::Cached)?
        .into_iter()
        .filter(|entry| {
            entry.state == PasswordState::Unsaved
                && entry.source == PasswordSource::Page
                && entry.origin == page.origin()
        })
        .map(kept)
        .collect())
}

fn kept(entry: GeneratedPassword) -> KeptPassword {
    KeptPassword {
        id: entry.id,
        origin: entry.origin,
        user: entry.user,
        item: entry.item,
        created: entry.created,
        password: entry.password,
    }
}

/// Where those are from that the person does not know that are not saved. They
/// do from now on.
pub fn untold() -> Result<Vec<String>> {
    change(Unlock::Cached, |log| {
        log.tell().map(GeneratedPassword::address).collect()
    })
}

/// The vault has it, in `item`. If that is not noted, it is only offered again.
pub(crate) fn saved(id: &str, item: &str) {
    noted(change(Unlock::Cached, |log| log.save(id, item, now())));
}

/// Nobody needs it, as far as is known.
pub(crate) fn discard(id: &str) {
    noted(change(Unlock::Cached, |log| log.discard(id, now())));
}

/// The vault has in `item` any that `holds` says.
pub(crate) fn landed(item: &str, holds: impl Fn(&str) -> bool) {
    noted(change(Unlock::Cached, |log| {
        let ids: Vec<String> = log
            .entries()
            .iter()
            .filter(|entry| entry.state == PasswordState::Unsaved && holds(&entry.password))
            .map(|entry| entry.id.clone())
            .collect();
        ids.iter().for_each(|id| log.save(id, item, now()));
    }));
}

/// Notes which ones are in `content`, just saved in `item`. Does not block.
pub fn note_saved(item: SecretId, content: ItemContent) {
    let started = std::thread::Builder::new()
        .name("password-history".into())
        .spawn(move || {
            landed(&item.0.to_string(), |password| {
                let values = content.values().iter().flat_map(|one| one.value().texts());
                let custom = content.custom().iter().map(|one| &one.value);
                values.chain(custom).any(|text| text.as_str() == password)
            });
        });
    if let Err(error) = started {
        tracing::warn!(phase = "password", %error, "history not updated");
    }
}

fn noted(written: Result<()>) {
    if let Err(error) = written {
        tracing::warn!(phase = "password", error = %format!("{error:#}"), "history not updated");
    }
}

/// Puts it in the vault, over the password that its account has only if it
/// `replaces` it.
pub fn save(id: &str, replaces: bool) -> Result<Saving, VaultError> {
    let entry = entries()
        .map_err(|error| {
            tracing::warn!(phase = "password", error = %format!("{error:#}"), "history not read");
            VaultError::Unavailable
        })?
        .into_iter()
        .find(|entry| entry.id == id)
        .map(kept)
        .ok_or(VaultError::NotFound)?;
    if !replaces {
        if let Some(title) = saved_logins::replaced(&entry)? {
            return Ok(Saving::Replaces(title));
        }
    }
    let item = saved_logins::settle(&entry)?;
    saved(id, &item);
    Ok(Saving::Saved(item))
}

pub fn remove(id: &str) -> Result<()> {
    change(Unlock::Ask, |log| log.remove(id))
}
