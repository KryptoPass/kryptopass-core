//! Read access to the open vault for `org.kryptopass.Vault.Items` (kp-bus).
//!
//! Runs on kp-bus's blocking threads, through the same background view as
//! the browser integration. Nothing is read while the vault is locked, and
//! only login items (the fillable ones) expose fields to copy.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kryptopass_app::{AppVault, Candidate};
use kryptopass_bus::{Item, VaultError};
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{FolderId, SecretId};
use zeroize::Zeroizing;

use crate::search::{self, VaultSearchSession};
use crate::vault_access;

pub struct BusVault {
    // Kept attached so the content index is built before the first search.
    index: Option<Arc<VaultSearchSession>>,
}

impl BusVault {
    pub fn new() -> Self {
        Self {
            index: search::attach(),
        }
    }
}

impl Default for BusVault {
    fn default() -> Self {
        Self::new()
    }
}

fn open() -> Result<AppVault, VaultError> {
    if !search::is_unlocked() {
        return Err(VaultError::Locked);
    }
    vault_access::open_background().map_err(|error| {
        tracing::warn!(phase = "bus", %error, "vault not available for the bus");
        VaultError::Unavailable
    })
}

fn listed(vault: &AppVault) -> Result<Vec<ItemMeta>, VaultError> {
    Ok(vault
        .list_items()
        .map_err(|_| VaultError::Unavailable)?
        .into_iter()
        .filter(|meta| !meta.state.trashed)
        .collect())
}

/// `Parent/Child` for every folder.
fn folder_paths(vault: &AppVault) -> HashMap<FolderId, String> {
    let folders = vault.list_folders().unwrap_or_default();
    let by_id: HashMap<FolderId, _> = folders.iter().map(|folder| (folder.id, folder)).collect();
    folders
        .iter()
        .map(|folder| {
            let mut names = vec![folder.name.clone()];
            let mut parent = folder.parent_id;
            // Bounded: a corrupt cycle cannot loop forever.
            for _ in 0..32 {
                let Some(next) = parent.and_then(|id| by_id.get(&id)) else {
                    break;
                };
                names.push(next.name.clone());
                parent = next.parent_id;
            }
            names.reverse();
            (folder.id, names.join("/"))
        })
        .collect()
}

fn candidate(vault: &AppVault, meta: &ItemMeta) -> Option<Candidate> {
    kryptopass_app::candidates(vault)
        .ok()?
        .into_iter()
        .find(|candidate| candidate.id == meta.id && candidate.revision == meta.revision)
}

fn summary(
    vault: &AppVault,
    meta: &ItemMeta,
    folders: &HashMap<FolderId, String>,
    logins: &[Candidate],
) -> Item {
    let mut item = Item {
        id: meta.id.0.to_string(),
        kind: meta.state.template.as_str().to_owned(),
        title: meta.state.title.clone(),
        folder: meta
            .state
            .folder
            .and_then(|id| folders.get(&id).cloned())
            .unwrap_or_default(),
        ..Item::default()
    };
    let Some(login) = logins.iter().find(|login| login.id == meta.id) else {
        return item;
    };
    let Ok(credentials) = kryptopass_app::credentials(vault, login) else {
        return item;
    };
    if let Some(user) = &credentials.username {
        item.user = user.as_str().to_owned();
        item.fields.push("username".into());
    }
    if credentials.password.is_some() {
        item.fields.push("password".into());
    }
    if credentials.totp.is_some() {
        item.fields.push("totp".into());
    }
    item.domain = credentials
        .urls
        .iter()
        .find_map(|address| {
            url::Url::parse(address.as_str())
                .ok()?
                .host_str()
                .map(str::to_owned)
        })
        .unwrap_or_default();
    item
}

fn parse_id(id: &str) -> Result<SecretId, VaultError> {
    uuid::Uuid::parse_str(id)
        .map(SecretId)
        .map_err(|_| VaultError::NotFound)
}

impl kryptopass_bus::Vault for BusVault {
    fn search(&self, query: &str, limit: usize) -> Result<Vec<Item>, VaultError> {
        let vault = open()?;
        let items = listed(&vault)?;
        let needle = query.trim().to_lowercase();
        let mut chosen: Vec<&ItemMeta> = items
            .iter()
            .filter(|meta| needle.is_empty() || meta.state.title.to_lowercase().contains(&needle))
            .collect();
        // Usernames, addresses and notes are in the protected content index.
        if !needle.is_empty()
            && let Some(index) = &self.index
            && let Ok(records) = index.search(query.trim())
        {
            for record in records {
                let id = SecretId(uuid::Uuid::from_bytes(record));
                if let Some(meta) = items.iter().find(|meta| meta.id == id)
                    && !chosen.iter().any(|known| known.id == id)
                {
                    chosen.push(meta);
                }
            }
        }
        chosen.truncate(limit);
        let folders = folder_paths(&vault);
        let logins = kryptopass_app::candidates(&vault).unwrap_or_default();
        Ok(chosen
            .into_iter()
            .map(|meta| summary(&vault, meta, &folders, &logins))
            .collect())
    }

    fn get(&self, id: &str) -> Result<Item, VaultError> {
        let id = parse_id(id)?;
        let vault = open()?;
        let items = listed(&vault)?;
        let meta = items
            .iter()
            .find(|meta| meta.id == id)
            .ok_or(VaultError::NotFound)?;
        let logins = kryptopass_app::candidates(&vault).unwrap_or_default();
        Ok(summary(&vault, meta, &folder_paths(&vault), &logins))
    }

    fn secret(&self, id: &str, field: &str) -> Result<Zeroizing<String>, VaultError> {
        let id = parse_id(id)?;
        let vault = open()?;
        let items = listed(&vault)?;
        let meta = items
            .iter()
            .find(|meta| meta.id == id)
            .ok_or(VaultError::NotFound)?;
        let login = candidate(&vault, meta).ok_or(VaultError::NotFound)?;
        let credentials =
            kryptopass_app::credentials(&vault, &login).map_err(|_| VaultError::NotFound)?;
        let value = match field {
            "password" => credentials
                .password
                .map(|text| Zeroizing::new(text.as_str().to_owned())),
            "username" => credentials
                .username
                .map(|text| Zeroizing::new(text.as_str().to_owned())),
            "totp" => credentials.totp.and_then(|uri| totp_code(uri.as_str())),
            _ => None,
        };
        value.ok_or(VaultError::NotFound)
    }
}

fn totp_code(uri: &str) -> Option<Zeroizing<String>> {
    let config = kryptopass_core::parse_totp_input(uri).ok().flatten()?;
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let mut snapshot = kryptopass_core::generate_totp(&config, seconds).ok()?;
    let code = std::mem::take(&mut snapshot.current);
    Some(Zeroizing::new(code.as_str().to_owned()))
}
