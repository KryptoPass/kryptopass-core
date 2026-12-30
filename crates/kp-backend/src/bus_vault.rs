//! The open vault for `org.kryptopass.Vault` (kp-bus): `Items`, `Fill` and
//! `Save`.
//!
//! Runs on kp-bus's blocking threads, through a background view. Nothing is read while the vault is locked, and
//! only login items (the fillable ones) expose fields to copy.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use kp_icons::{CleanImage, Color, IconRef, Kind};
use kryptopass_app::{AppVault, Candidate};
use kryptopass_bus::{
    FillAccount, FillField, FillValues, ICON_KIND_RASTER, ICON_KIND_THEME, Icon, Item,
    KeptPassword, KnownLogin, MAX_ICON_DIMENSION, SearchOptions, TypedLogin, UserWanted,
    VaultError,
};
use kryptopass_core::vault::ItemMeta;
use kryptopass_core::{EntryIcon, FolderId, SecretId, SensitiveText};
use kryptopass_sites::{Closeness, Page, saved_address, saved_origin};
use zeroize::Zeroizing;

use crate::icons;
use crate::opened_logins::{self, OpenedLogin};
use crate::password_history;
use crate::saved_logins;
use crate::search::{self, SearchScope};
use crate::summaries;
use crate::usual_users;
use crate::vault_access;

#[derive(Default)]
pub struct BusVault;

pub(crate) fn open() -> Result<AppVault, VaultError> {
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

/// Those of `items` that are logins.
pub(crate) fn logins_of<'a>(
    items: &'a [ItemMeta],
    logins: &'a [Candidate],
) -> impl Iterator<Item = &'a ItemMeta> {
    items
        .iter()
        .filter(|meta| logins.iter().any(|login| login.id == meta.id))
}

fn folder_paths(vault: &AppVault) -> HashMap<FolderId, String> {
    search::folder_paths(&vault.list_folders().unwrap_or_default())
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

/// The image of an item and the key that names it, if it is here. One that is
/// lacking or expired comes meanwhile.
fn image_of(meta: &ItemMeta) -> Option<(String, CleanImage)> {
    let icon = icons::reference(meta.state.icon.as_ref()?)?;
    let image = icons::handle()?.get(&icon, Kind::Normal)?;
    let name = match &icon {
        IconRef::Site(host) => format!("site:{}", host.as_str()),
        IconRef::Custom(_) => match &meta.state.icon {
            Some(EntryIcon::Custom { image }) => format!("custom:{image}"),
            _ => return None,
        },
    };
    let revision = icons::revision(&icon);
    Some((format!("raster:{name}:{revision:x}"), image))
}

fn icon_key_for(vault: &AppVault, meta: &ItemMeta) -> String {
    image_of(meta).map_or_else(
        || format!("theme:{}", fallback_theme_name(vault, meta)),
        |(key, _)| key,
    )
}

fn theme_icon(vault: &AppVault, meta: &ItemMeta) -> Icon {
    let name = fallback_theme_name(vault, meta);
    Icon {
        key: format!("theme:{name}"),
        kind: ICON_KIND_THEME.to_owned(),
        name,
        ..Icon::default()
    }
}

/// Seen on a light and on a dark background: who asks does not say which it has.
const TEXT_ON_ANY: Color = Color {
    red: 0x7f,
    green: 0x8c,
    blue: 0x8d,
};

fn resolve_icon(vault: &AppVault, meta: &ItemMeta) -> Icon {
    let Some((key, image)) = image_of(meta) else {
        return theme_icon(vault, meta);
    };
    let mut pixels = image.draw(MAX_ICON_DIMENSION, TEXT_ON_ANY);
    unmultiply(&mut pixels.rgba);
    Icon {
        key,
        kind: ICON_KIND_RASTER.to_owned(),
        name: String::new(),
        width: pixels.width,
        height: pixels.height,
        row_stride: pixels.width * 4,
        rgba: pixels.rgba,
    }
}

/// The bus carries the colors as they are, not multiplied by the alpha.
fn unmultiply(rgba: &mut [u8]) {
    for pixel in rgba.chunks_exact_mut(4) {
        let alpha = u32::from(pixel[3]);
        if alpha == 0 || alpha == 255 {
            continue;
        }
        for color in &mut pixel[..3] {
            *color = ((u32::from(*color) * 255 + alpha / 2) / alpha).min(255) as u8;
        }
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
    if !logins.iter().any(|login| login.id == meta.id) {
        return item;
    }
    let Ok(shown) = kryptopass_app::summary_of(vault, meta) else {
        return item;
    };
    if let Some(user) = &shown.user {
        item.user.clone_from(user);
        item.fields.push("username".into());
    }
    if shown.password {
        item.fields.push("password".into());
    }
    if shown.totp {
        item.fields.push("totp".into());
    }
    item.domain = shown.domains.first().cloned().unwrap_or_default();
    item
}

fn parse_id(id: &str) -> Result<SecretId, VaultError> {
    uuid::Uuid::parse_str(id)
        .map(SecretId)
        .map_err(|_| VaultError::NotFound)
}

impl kryptopass_bus::Vault for BusVault {
    fn search(&self, query: &str, options: &SearchOptions) -> Result<Vec<Item>, VaultError> {
        let vault = open()?;
        let search = search::vault_search();
        // Also catches a change nobody announced.
        let items = search.refresh(&vault, "bus").map_err(|error| {
            tracing::warn!(phase = "bus", error = %format!("{error:#}"), "vault list not read");
            VaultError::Unavailable
        })?;
        let chosen = search.ranked(
            &vault,
            query,
            SearchScope {
                folders: options.folders,
                kinds: options.kinds,
            },
            items.iter().filter(|meta| !meta.state.trashed),
        );
        let matched = chosen.len();
        let folders = folder_paths(&vault);
        let logins = kryptopass_app::candidates(&vault).unwrap_or_default();
        let found: Vec<Item> = chosen
            .into_iter()
            .map(|meta| summary(&vault, meta, &folders, &logins))
            .filter(|item| !options.copyable || !item.fields.is_empty())
            .take(usize::try_from(options.limit).unwrap_or(usize::MAX))
            .collect();
        tracing::debug!(
            phase = "bus",
            listed = items.len(),
            matched,
            returned = found.len(),
            ?options,
            "vault search"
        );
        Ok(found)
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

    fn accounts(&self, page: &Page) -> Result<Vec<FillAccount>, VaultError> {
        let vault = open()?;
        let items = listed(&vault)?;
        let folders = folder_paths(&vault);
        let logins = kryptopass_app::candidates(&vault).map_err(|_| VaultError::Unavailable)?;
        summaries::complete(&vault, logins_of(&items, &logins));
        let near: Vec<(&ItemMeta, &Candidate)> = logins
            .iter()
            .filter_map(|login| Some((items.iter().find(|meta| meta.id == login.id)?, login)))
            // Two readings of the list: both must be of the same version.
            .filter(|(meta, login)| meta.revision == login.revision)
            .filter(|(meta, _)| {
                // The index only chooses what to open: it is not signed, and
                // it knows hosts, not whole addresses.
                kryptopass_app::summary_of(&vault, meta)
                    .is_ok_and(|shown| shown.domains.iter().any(|host| page.may_match(host)))
            })
            .collect();
        let opened = opened_logins::open_all(&vault, &near);
        Ok(near
            .iter()
            .zip(opened)
            .filter_map(|((meta, _), login)| {
                let login = login?;
                let (closeness, saved) = closest(page, &login.urls)?;
                Some(fill_account(
                    meta,
                    &login,
                    &folders,
                    Some(closeness),
                    Some(saved),
                ))
            })
            .collect())
    }

    fn account(&self, id: &str) -> Result<FillAccount, VaultError> {
        let id = parse_id(id)?;
        let vault = open()?;
        let items = listed(&vault)?;
        let meta = items
            .iter()
            .find(|meta| meta.id == id)
            .ok_or(VaultError::NotFound)?;
        let login = candidate(&vault, meta).ok_or(VaultError::NotFound)?;
        let opened = opened_logins::open_all(&vault, &[(meta, &login)])
            .pop()
            .flatten()
            .ok_or(VaultError::Unavailable)?;
        let saved = opened
            .urls
            .iter()
            .map(SensitiveText::as_str)
            .find(|url| saved_origin(url).is_some());
        Ok(fill_account(
            meta,
            &opened,
            &folder_paths(&vault),
            None,
            saved,
        ))
    }

    fn fill_values(
        &self,
        id: &str,
        page: &Page,
        approved: &str,
        closeness: Option<Closeness>,
        fields: &[FillField],
    ) -> Result<FillValues, VaultError> {
        let id = parse_id(id)?;
        let vault = open()?;
        let login = kryptopass_app::candidates(&vault)
            .map_err(|_| VaultError::Unavailable)?
            .into_iter()
            .find(|login| login.id == id)
            .ok_or(VaultError::NotFound)?;
        let credentials = kryptopass_app::credentials(&vault, &login).map_err(|error| {
            tracing::warn!(phase = "fill", %error, "account not opened");
            VaultError::Unavailable
        })?;
        let still_approved = if approved.is_empty() {
            // Approved by hand and without an address, for any site.
            closeness.is_none()
                && credentials
                    .urls
                    .iter()
                    .all(|url| saved_origin(url.as_str()).is_none())
        } else {
            credentials.urls.iter().any(|url| {
                saved_origin(url.as_str()).as_deref() == Some(approved)
                    && page.compare(url.as_str()) >= closeness
            })
        };
        if !still_approved {
            tracing::warn!(
                phase = "fill",
                reason = "address_changed",
                "values withheld"
            );
            return Err(VaultError::NotFound);
        }
        let plain = |text: SensitiveText| Zeroizing::new(text.as_str().to_owned());
        let mut values = FillValues::default();
        if fields.contains(&FillField::Username) {
            values.username = credentials.username.map(plain);
        }
        if fields.contains(&FillField::Password) {
            values.password = credentials.password.map(plain);
        }
        if fields.contains(&FillField::OneTimeCode) {
            values.one_time_code = credentials.totp.and_then(|uri| totp_code(uri.as_str()));
        }
        Ok(values)
    }

    fn known_login(&self, login: &TypedLogin) -> Result<KnownLogin, VaultError> {
        saved_logins::known(&open()?, login)
    }

    fn save_login(&self, login: &TypedLogin, known: &KnownLogin) -> Result<(), VaultError> {
        saved_logins::save(login, known).map(|_| ())
    }

    fn edit_login(
        &self,
        id: &str,
        user: Option<&str>,
        password: Option<&Zeroizing<String>>,
    ) -> Result<(), VaultError> {
        saved_logins::edit(id, user, password)
    }

    fn keep_password(&self, kept: &KeptPassword) -> Result<(), VaultError> {
        password_history::add(&open()?, kept).map_err(|error| {
            tracing::warn!(phase = "password", error = %format!("{error:#}"), "password not kept");
            VaultError::Unavailable
        })
    }

    fn usual_users(&self, wanted: UserWanted) -> Result<Vec<String>, VaultError> {
        let vault = open()?;
        let items = listed(&vault)?;
        summaries::complete(&vault, &items);
        let users = items
            .iter()
            .filter_map(|meta| kryptopass_app::summary_of(&vault, meta).ok()?.user.clone())
            .collect::<Vec<_>>();
        Ok(usual_users::ranked(users, wanted))
    }

    fn kept_passwords(&self, page: &Page) -> Result<Vec<KeptPassword>, VaultError> {
        if !search::is_unlocked() {
            return Err(VaultError::Locked);
        }
        password_history::of_page(page).map_err(|error| {
            tracing::warn!(phase = "password", error = %format!("{error:#}"), "kept passwords not read");
            VaultError::Unavailable
        })
    }

    fn settle_password(&self, kept: &KeptPassword) -> Result<String, VaultError> {
        let id = saved_logins::settle(kept)?;
        password_history::saved(&kept.id, &id);
        Ok(id)
    }

    fn discard_password(&self, id: &str) {
        password_history::discard(id);
    }
}

/// `saved` is the address to show and to approve.
fn fill_account(
    meta: &ItemMeta,
    login: &OpenedLogin,
    folders: &HashMap<FolderId, String>,
    closeness: Option<Closeness>,
    saved: Option<&str>,
) -> FillAccount {
    FillAccount {
        id: meta.id.0.to_string(),
        title: meta.state.title.clone(),
        user: login
            .username
            .as_ref()
            .map(|text| text.as_str().to_owned())
            .unwrap_or_default(),
        folder: meta
            .state
            .folder
            .and_then(|id| folders.get(&id).cloned())
            .unwrap_or_default(),
        address: saved.and_then(saved_address).unwrap_or_default(),
        origin: saved.and_then(saved_origin).unwrap_or_default(),
        closeness,
    }
}

/// The saved address closest to the page.
fn closest<'a>(page: &Page, urls: &'a [SensitiveText]) -> Option<(Closeness, &'a str)> {
    urls.iter()
        .filter_map(|url| Some((page.compare(url.as_str())?, url.as_str())))
        .max_by_key(|(closeness, _)| *closeness)
}

fn totp_code(uri: &str) -> Option<Zeroizing<String>> {
    let config = kryptopass_core::parse_totp_input(uri).ok().flatten()?;
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let mut snapshot = kryptopass_core::generate_totp(&config, seconds).ok()?;
    let code = std::mem::take(&mut snapshot.current);
    Some(Zeroizing::new(code.as_str().to_owned()))
}
