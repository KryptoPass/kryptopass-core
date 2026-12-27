//! Generated passwords that a web page has, or is about to have, and that are
//! not yet in the vault: one encrypted file each, beside it.
//!
//! They do not sync. Whoever can write there could add one, so none reaches
//! the vault unless a page has just taken it or the person chooses it.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use kryptopass_app::AppVault;
use kryptopass_bus::KeptPassword;
use kryptopass_core::RecipientSet;
use kryptopass_core::vault::Cipher;
use kryptopass_openpgp::{KeyringCipher, Unlock};
use kryptopass_sites::Page;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::vault_access;

const EXTENSION: &str = "pgp";
/// An account that was never used after this is not coming back.
const LONGEST: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Opening each one takes GnuPG about a tenth of a second.
const MOST: usize = 32;

/// What each file has inside.
#[derive(Serialize, Deserialize)]
struct Kept {
    origin: String,
    user: String,
    item: Option<String>,
    created: i64,
    password: Zeroizing<String>,
}

fn directory() -> Result<PathBuf> {
    Ok(vault_access::vault_path()?.with_extension("new-passwords"))
}

/// `None` unless it is one of our names: it becomes part of a path.
fn file_of(directory: &Path, id: &str) -> Option<PathBuf> {
    let id = uuid::Uuid::parse_str(id).ok()?;
    Some(directory.join(format!("{id}.{EXTENSION}")))
}

fn cipher(unlock: Unlock) -> KeyringCipher {
    KeyringCipher::new(vault_access::keyring(), unlock)
}

/// It is on disk when this returns.
pub(crate) fn keep(vault: &AppVault, kept: &KeptPassword) -> Result<()> {
    let recipients: RecipientSet = vault
        .default_recipients()?
        .context("the vault has no recipients")?;
    let inside = Kept {
        origin: kept.origin.clone(),
        user: kept.user.clone(),
        item: kept.item.clone(),
        created: kept.created,
        password: kept.password.clone(),
    };
    // Room for every escaped byte, so growing leaves no copies behind.
    let size = 1024 + 6 * (kept.password.len() + kept.user.len() + kept.origin.len());
    let mut plaintext = Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *plaintext, &inside)?;
    let ciphertext = cipher(Unlock::Cached).encrypt(&plaintext, &recipients)?;

    let directory = directory()?;
    match DirBuilder::new().mode(0o700).create(&directory) {
        Err(error) if error.kind() != ErrorKind::AlreadyExists => return Err(error.into()),
        _ => {}
    }
    let path = file_of(&directory, &kept.id).context("not a UUID")?;
    let temporary = path.with_extension("tmp");
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(&ciphertext)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, &path))
        .and_then(|()| fs::File::open(&directory)?.sync_all());
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written.context("could not write the password")
}

/// Those given to `page`, the newest first. Removes the ones that are too old.
pub(crate) fn of_page(page: &Page) -> Result<Vec<KeptPassword>> {
    let files = match fs::read_dir(directory()?) {
        Ok(files) => files,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut paths = Vec::new();
    for file in files.flatten() {
        let path = file.path();
        if path.extension().is_none_or(|found| found != EXTENSION) {
            continue;
        }
        let modified = file.metadata().and_then(|found| found.modified());
        let modified = modified.unwrap_or(SystemTime::UNIX_EPOCH);
        if modified.elapsed().is_ok_and(|age| age > LONGEST) {
            let removed = fs::remove_file(&path).is_ok();
            tracing::info!(phase = "password", removed, "kept password too old");
            continue;
        }
        paths.push((modified, path));
    }
    paths.sort_by(|(one, _), (other, _)| other.cmp(one));
    let cipher = cipher(Unlock::Cached);
    Ok(paths
        .into_iter()
        .take(MOST)
        .filter_map(|(_, path)| {
            open(&cipher, &path)
                .inspect_err(|error| {
                    tracing::warn!(phase = "password", error = %format!("{error:#}"), "kept password not opened");
                })
                .ok()
        })
        .filter(|kept| kept.origin == page.origin())
        .collect())
}

fn open(cipher: &KeyringCipher, path: &Path) -> Result<KeptPassword> {
    let id = path
        .file_stem()
        .and_then(|name| name.to_str())
        .and_then(|name| uuid::Uuid::parse_str(name).ok())
        .context("not a UUID")?;
    let plaintext = cipher.decrypt(&fs::read(path)?)?;
    let kept: Kept = serde_json::from_slice(plaintext.as_slice())?;
    Ok(KeptPassword {
        id: id.to_string(),
        origin: kept.origin,
        user: kept.user,
        item: kept.item,
        created: kept.created,
        password: kept.password,
    })
}

pub(crate) fn forget(id: &str) {
    let removed = directory()
        .ok()
        .and_then(|directory| file_of(&directory, id))
        .is_some_and(|path| fs::remove_file(path).is_ok());
    tracing::debug!(phase = "password", removed, "kept password forgotten");
}
