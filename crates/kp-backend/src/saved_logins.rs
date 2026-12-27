//! Logins typed in the browser: what the vault already has of them, and
//! writing the ones the user accepts.

use kryptopass_app::{AppVault, Candidate, Credentials};
use kryptopass_bus::{KnownLogin, TypedLogin, VaultError};
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{SecretId, SensitiveText};
use kryptopass_sites::Closeness;

use crate::{bus_vault, opened_logins, summaries};

/// Only accounts of that same address count, except to notice that the login is
/// already saved under another host of its owner.
pub(crate) fn known(vault: &AppVault, login: &TypedLogin) -> Result<KnownLogin, VaultError> {
    let mut changed = Vec::new();
    for (candidate, closeness) in same_user(vault, login)? {
        let saved = open(vault, &candidate)?;
        if saved
            .password
            .is_some_and(|password| password.as_str() == login.password.as_str())
        {
            return Ok(KnownLogin::Saved);
        }
        if closeness == Closeness::Exact {
            changed.push(candidate);
        }
    }
    Ok(match changed.as_slice() {
        [] => KnownLogin::New,
        [only] => KnownLogin::Changed {
            id: only.id.0.to_string(),
            revision: only.revision,
        },
        _ => KnownLogin::Several,
    })
}

pub(crate) fn save(login: &TypedLogin, expected: &KnownLogin) -> Result<(), VaultError> {
    let mut vault = bus_vault::open()?;
    // The question may have been on screen for a while, and Sync writes too.
    if known(&vault, login)? != *expected {
        tracing::warn!(phase = "save", reason = "vault_changed", "login not saved");
        return Err(VaultError::Unavailable);
    }
    let password = SensitiveText::from(login.password.as_str().to_owned());
    let written = match expected {
        KnownLogin::New => kryptopass_app::new_login(
            &vault,
            &login.page.address(),
            SensitiveText::from(login.user.clone()),
            password,
            login.page.origin(),
        )
        .and_then(|item| Ok(vault.create_item(item)?)),
        KnownLogin::Changed { id, revision } => {
            let id = uuid::Uuid::parse_str(id)
                .map(SecretId)
                .map_err(|_| VaultError::NotFound)?;
            let candidate = Candidate {
                id,
                title: String::new(),
                revision: *revision,
            };
            kryptopass_app::with_password(&vault, &candidate, password)
                .and_then(|edit| Ok(vault.update_item(edit)?))
        }
        KnownLogin::Saved | KnownLogin::Several => return Err(VaultError::Unavailable),
    };
    written.map(|_| ()).map_err(|error| {
        tracing::warn!(phase = "save", code = error.code(), "login not written");
        VaultError::Unavailable
    })
}

/// Logins of the typed user that belong to the page, from their signed content.
fn same_user(
    vault: &AppVault,
    login: &TypedLogin,
) -> Result<Vec<(Candidate, Closeness)>, VaultError> {
    let items = vault.list_items().map_err(|_| VaultError::Unavailable)?;
    let logins = kryptopass_app::candidates(vault).map_err(|_| VaultError::Unavailable)?;
    summaries::complete(vault, bus_vault::logins_of(&items, &logins));
    let near: Vec<(&ItemMeta, &Candidate)> = logins
        .iter()
        .filter_map(|found| Some((items.iter().find(|meta| meta.id == found.id)?, found)))
        .filter(|(meta, found)| meta.revision == found.revision)
        .filter(|(meta, _)| {
            kryptopass_app::summary_of(vault, meta)
                .is_ok_and(|shown| shown.domains.iter().any(|host| login.page.may_match(host)))
        })
        .collect();
    let user = login.user.to_lowercase();
    let mut found = Vec::new();
    for ((_, candidate), opened) in near.iter().zip(opened_logins::open_all(vault, &near)) {
        // One that does not open could be this very account.
        let opened = opened.ok_or(VaultError::Unavailable)?;
        // Many sites accept either.
        let is_user = [&opened.username, &opened.email]
            .into_iter()
            .flatten()
            .any(|saved| saved.as_str().trim().to_lowercase() == user);
        let closeness = opened
            .urls
            .iter()
            .filter_map(|url| login.page.compare(url.as_str()))
            .max();
        if let (true, Some(closeness)) = (is_user, closeness) {
            found.push(((*candidate).clone(), closeness));
        }
    }
    Ok(found)
}

fn open(vault: &AppVault, login: &Candidate) -> Result<Credentials, VaultError> {
    kryptopass_app::credentials(vault, login).map_err(|error| {
        tracing::warn!(phase = "save", code = error.code(), "account not opened");
        VaultError::Unavailable
    })
}
