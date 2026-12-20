//! Read access to the open vault for `org.kryptopass.Vault.Items` (kp-bus).
//!
//! Runs on kp-bus's blocking threads, through the same background view as
//! the browser integration. Nothing is read while the vault is locked, and
//! only login items (the fillable ones) expose fields to copy.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kryptopass_app::{AppVault, Candidate};
use kryptopass_bus::{ICON_KIND_RASTER, ICON_KIND_THEME, Icon, Item, VaultError};
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{EntryIcon, FolderId, SecretId};
use zeroize::Zeroizing;

use crate::infrastructure::entry_icons;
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

fn fallback_theme_name(vault: &AppVault, meta: &ItemMeta) -> String {
    vault
        .templates()
        .template(meta.state.template.as_str())
        .map(|template| template.meta.icon.as_str().to_owned())
        .unwrap_or_else(|_| "org.kryptopass.desktop".to_owned())
}

fn favicon_key(host: &str, stamp: u64) -> String {
    format!("raster:favicon:{host}:{stamp:x}")
}

fn icon_key_for(vault: &AppVault, meta: &ItemMeta) -> String {
    match meta.state.icon.as_ref() {
        Some(EntryIcon::Theme { name }) => format!("theme:{name}"),
        Some(EntryIcon::Image { asset_id }) => format!("raster:image:{asset_id}"),
        Some(EntryIcon::Favicon { host }) => match entry_icons::cached_favicon_stamp(host) {
            Some(stamp) => favicon_key(host, stamp),
            None => format!("theme:{}", fallback_theme_name(vault, meta)),
        },
        None => format!("theme:{}", fallback_theme_name(vault, meta)),
    }
}

fn theme_icon(key: String, name: &str) -> Icon {
    Icon {
        key,
        kind: ICON_KIND_THEME.to_owned(),
        name: name.to_owned(),
        ..Icon::default()
    }
}

fn fallback_icon(vault: &AppVault, meta: &ItemMeta) -> Icon {
    let name = fallback_theme_name(vault, meta);
    theme_icon(format!("theme:{name}"), &name)
}

fn raster_icon(key: &str, png: &[u8]) -> Option<Icon> {
    let raster = entry_icons::rasterize_icon(png)?;
    Some(Icon {
        key: key.to_owned(),
        kind: ICON_KIND_RASTER.to_owned(),
        name: String::new(),
        width: raster.width,
        height: raster.height,
        row_stride: raster.width.checked_mul(4)?,
        rgba: raster.rgba,
    })
}

fn resolve_icon(vault: &AppVault, meta: &ItemMeta) -> Icon {
    match meta.state.icon.as_ref() {
        Some(EntryIcon::Theme { name }) => theme_icon(format!("theme:{name}"), name),
        Some(EntryIcon::Image { asset_id }) => {
            let key = format!("raster:image:{asset_id}");
            vault
                .icon_asset(*asset_id)
                .ok()
                .flatten()
                .and_then(|asset| raster_icon(&key, &asset.png))
                .unwrap_or_else(|| fallback_icon(vault, meta))
        }
        Some(EntryIcon::Favicon { host }) => {
            let stamp = entry_icons::cached_favicon_stamp(host);
            stamp
                .zip(entry_icons::cached_favicon_png(host))
                .and_then(|(stamp, png)| raster_icon(&favicon_key(host, stamp), &png))
                .unwrap_or_else(|| fallback_icon(vault, meta))
        }
        None => fallback_icon(vault, meta),
    }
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
        icon_key: icon_key_for(vault, meta),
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

    fn icon(&self, id: &str) -> Result<Icon, VaultError> {
        let id = parse_id(id)?;
        let vault = open()?;
        let items = listed(&vault)?;
        let meta = items
            .iter()
            .find(|meta| meta.id == id)
            .ok_or(VaultError::NotFound)?;
        Ok(resolve_icon(&vault, meta))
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
