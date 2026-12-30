//! Logins typed in the browser: what the vault already has of them, and
//! writing the ones the user accepts, typed or generated.

use kryptopass_app::{AppError, AppVault, Candidate, Credentials};
use kryptopass_bus::{KeptPassword, KnownLogin, Page, TypedLogin, VaultError};
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{SecretId, SensitiveText};
use kryptopass_sites::Closeness;
use zeroize::Zeroizing;

use crate::{bus_vault, opened_logins, password_history, summaries};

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

pub(crate) fn save(login: &TypedLogin, expected: &KnownLogin) -> Result<String, VaultError> {
    let mut vault = bus_vault::open()?;
    // The question may have been on screen for a while, and Sync writes too.
    if known(&vault, login)? != *expected {
        tracing::warn!(phase = "save", reason = "vault_changed", "login not saved");
        return Err(VaultError::Unavailable);
    }
    let id = match expected {
        KnownLogin::New => create(&mut vault, login)?,
        KnownLogin::Changed { id, revision } => {
            let id = uuid::Uuid::parse_str(id)
                .map(SecretId)
                .map_err(|_| VaultError::NotFound)?;
            let candidate = Candidate {
                id,
                title: String::new(),
                revision: *revision,
            };
            let password = SensitiveText::from(login.password.as_str().to_owned());
            done(
                kryptopass_app::with_password(&vault, &candidate, password)
                    .and_then(|edit| Ok(vault.update_item(edit)?)),
            )?
        }
        KnownLogin::Saved | KnownLogin::Several => return Err(VaultError::Unavailable),
    };
    // Typed by hand from the panel of an earlier visit.
    password_history::landed(&id, |password| password == login.password.as_str());
    Ok(id)
}

fn typed(kept: &KeptPassword) -> Result<TypedLogin, VaultError> {
    Ok(TypedLogin {
        page: Page::parse(&kept.origin).ok_or(VaultError::NotFound)?,
        user: kept.user.clone(),
        password: kept.password.clone(),
    })
}

/// The account it is for, if it is still there.
fn account_of(vault: &AppVault, kept: &KeptPassword) -> Result<Option<Candidate>, VaultError> {
    let Some(id) = &kept.item else {
        return Ok(None);
    };
    Ok(kryptopass_app::candidates(vault)
        .map_err(|_| VaultError::Unavailable)?
        .into_iter()
        .find(|account| account.id.0.to_string() == *id))
}

fn has_password(
    vault: &AppVault,
    account: &Candidate,
    kept: &KeptPassword,
) -> Result<bool, VaultError> {
    Ok(open(vault, account)?
        .password
        .is_some_and(|saved| saved.as_str() == kept.password.as_str()))
}

/// The title of the account whose password [`settle`] would replace.
pub(crate) fn replaced(kept: &KeptPassword) -> Result<Option<String>, VaultError> {
    let vault = bus_vault::open()?;
    if let Some(account) = account_of(&vault, kept)? {
        let same = has_password(&vault, &account, kept)?;
        return Ok((!same).then_some(account.title));
    }
    let login = typed(kept)?;
    if login.user.is_empty() {
        return Ok(None);
    }
    let KnownLogin::Changed { id, .. } = known(&vault, &login)? else {
        return Ok(None);
    };
    Ok(kryptopass_app::candidates(&vault)
        .map_err(|_| VaultError::Unavailable)?
        .into_iter()
        .find(|account| account.id.0.to_string() == id)
        .map(|account| account.title))
}

/// Writes a generated password in the account it is for or, without one, in
/// that of its user. Returns the account.
pub(crate) fn settle(kept: &KeptPassword) -> Result<String, VaultError> {
    if kept.item.is_some() {
        let mut vault = bus_vault::open()?;
        // Without it, deleted meanwhile, the password still has to go somewhere.
        if let Some(account) = account_of(&vault, kept)? {
            if has_password(&vault, &account, kept)? {
                return Ok(account.id.0.to_string());
            }
            let password = SensitiveText::from(kept.password.as_str().to_owned());
            return done(
                kryptopass_app::with_password(&vault, &account, password)
                    .and_then(|edit| Ok(vault.update_item(edit)?)),
            );
        }
    }
    let login = typed(kept)?;
    // An account nobody named could be any of the ones without a user.
    if login.user.is_empty() {
        return create(&mut bus_vault::open()?, &login);
    }
    let known = known(&bus_vault::open()?, &login)?;
    match known {
        // Any of them has it already.
        KnownLogin::Saved => {
            let vault = bus_vault::open()?;
            for (candidate, _) in same_user(&vault, &login)? {
                if open(&vault, &candidate)?
                    .password
                    .is_some_and(|saved| saved.as_str() == login.password.as_str())
                {
                    return Ok(candidate.id.0.to_string());
                }
            }
            Err(VaultError::NotFound)
        }
        // Nobody can tell which: one of its own, and none is lost.
        KnownLogin::Several => create(&mut bus_vault::open()?, &login),
        known => save(&login, &known),
    }
}

/// Corrects a login that was just saved, whatever revision it has now.
pub(crate) fn edit(
    id: &str,
    user: Option<&str>,
    password: Option<&Zeroizing<String>>,
) -> Result<(), VaultError> {
    let id = uuid::Uuid::parse_str(id)
        .map(SecretId)
        .map_err(|_| VaultError::NotFound)?;
    let text = |value: &str| SensitiveText::from(value.to_owned());
    let mut vault = bus_vault::open()?;
    let edit = kryptopass_app::with_credentials(
        &vault,
        id,
        user.map(text),
        password.map(|password| text(password)),
    );
    done(edit.and_then(|edit| Ok(vault.update_item(edit)?))).map(|_| ())
}

fn create(vault: &mut AppVault, login: &TypedLogin) -> Result<String, VaultError> {
    let password = SensitiveText::from(login.password.as_str().to_owned());
    let item = kryptopass_app::new_login(
        vault,
        &login.page.address(),
        SensitiveText::from(login.user.clone()),
        password,
        login.page.origin(),
    );
    done(item.and_then(|item| Ok(vault.create_item(item)?)))
}

fn done(written: Result<ItemMeta, AppError>) -> Result<String, VaultError> {
    written.map(|meta| meta.id.0.to_string()).map_err(|error| {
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
