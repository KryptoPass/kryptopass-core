//! What a backup file says about itself before it is decrypted.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use kryptopass_openpgp::{Keyring, Recipients};

use super::MAX_BACKUP_CIPHERTEXT_BYTES;
use super::filesystem::prepare_existing_file;

/// The recipients come first in an OpenPGP message; this holds hundreds.
const HEADER_BYTES: u64 = 64 * 1024;

/// Size and recipients of a backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupInspection {
    pub bytes: u64,
    /// `None` when GnuPG could not tell, which is no reason to refuse the file.
    pub recipients: Option<Recipients>,
}

/// Reads the header of `input`. Decrypts nothing and never asks for a passphrase.
pub fn inspect_backup(input: &Path) -> Result<BackupInspection> {
    let input = prepare_existing_file(input)?;
    let metadata = fs::symlink_metadata(&input).context("backup file is unavailable")?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_BACKUP_CIPHERTEXT_BYTES as u64,
        "backup file exceeds the maximum size or is not regular"
    );
    let mut header = Vec::new();
    File::open(&input)
        .and_then(|file| file.take(HEADER_BYTES).read_to_end(&mut header))
        .context("could not read the backup")?;
    let recipients = Keyring::system()
        .message_recipients(&header)
        .inspect_err(|error| tracing::warn!(%error, "Backup: recipients could not be read"))
        .ok();
    Ok(BackupInspection {
        bytes: metadata.len(),
        recipients,
    })
}
