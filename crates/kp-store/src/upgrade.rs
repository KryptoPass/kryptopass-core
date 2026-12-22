//! Moving a version 2 store to version 3: names leave their columns for the
//! index, encrypted, in the same transaction.
//!
//! The signed versions are not touched. A key whose index could not be sealed
//! gets it rebuilt from them when the vault opens.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use kryptopass_core::vault::VersionId;
use kryptopass_core::{KeyFingerprint, SensitiveBytes};
use kryptopass_index::{FolderText, IconText, ItemText, OpenIndex};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use uuid::Uuid;

use crate::filesystem::{ensure_database_file_is_safe, ensure_existing_database_parent};
use crate::{open, read, schema};

const FROM_VERSION: i64 = 2;

const TO_VERSION_3: &str = "
CREATE TABLE item_index_3 (
    version_id TEXT PRIMARY KEY NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    wanted_folder TEXT,
    folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
    favorite INTEGER NOT NULL CHECK(favorite IN (0, 1)),
    trashed INTEGER NOT NULL CHECK(trashed IN (0, 1)),
    icon_asset_id TEXT REFERENCES entry_icon_assets(id) ON DELETE RESTRICT
);
INSERT INTO item_index_3
    SELECT version_id, wanted_folder, folder_id, favorite, trashed, icon_asset_id
    FROM item_index;
DROP TABLE item_index;
ALTER TABLE item_index_3 RENAME TO item_index;
CREATE INDEX item_index_by_folder ON item_index(folder_id);
CREATE INDEX item_index_by_wanted_folder ON item_index(wanted_folder);
CREATE INDEX item_index_by_icon ON item_index(icon_asset_id);
ALTER TABLE folder_index DROP COLUMN name;
ALTER TABLE folder_index DROP COLUMN icon;
ALTER TABLE folder_index DROP COLUMN color;
ALTER TABLE folders DROP COLUMN name;
ALTER TABLE folders DROP COLUMN icon;
ALTER TABLE folders DROP COLUMN color;
CREATE TABLE sealed_index (
    fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint) IN (40, 64)),
    message BLOB NOT NULL
        CHECK(typeof(message) = 'blob' AND length(message) BETWEEN 1 AND 67108864)
);
";

/// Whether the store at `path` has the version before this one.
pub fn needs_upgrade(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    ensure_database_file_is_safe(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| anyhow::anyhow!("existing file is not a readable KryptoPass store"))?;
    is_previous(&connection)
}

fn is_previous(connection: &Connection) -> Result<bool> {
    Ok(
        schema::pragma_i64(connection, "application_id")? == schema::APPLICATION_ID
            && schema::pragma_i64(connection, "user_version")? == FROM_VERSION,
    )
}

/// Upgrades the store at `path`. `seal` encrypts the index of each of `keys`,
/// this device's own; `None` leaves that key's index to be rebuilt.
///
/// Either the whole upgrade persists or the store stays as it was. Afterwards
/// the file is compacted, so the old columns do not linger in it.
pub fn upgrade(
    path: &Path,
    keys: &[KeyFingerprint],
    mut seal: impl FnMut(&KeyFingerprint, &SensitiveBytes) -> Option<Vec<u8>>,
) -> Result<()> {
    ensure_existing_database_parent(path)?;
    ensure_database_file_is_safe(path)?;
    let mut connection = open::connect(path, false)?;
    // Replacing a table others refer to; every reference is checked below.
    connection
        .pragma_update(None, "foreign_keys", false)
        .context("could not prepare the store upgrade")?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .context("could not start the store upgrade")?;
    if !is_previous(&transaction)? {
        // Another connection upgraded it first; opening checks the rest.
        return Ok(());
    }
    let index = OpenIndex::new();
    read_names(&transaction, &index)?;
    transaction
        .execute_batch(TO_VERSION_3)
        .context("could not upgrade the store schema")?;
    for key in keys {
        let versions = read::versions_for(&transaction, key)?;
        if versions.is_empty() {
            continue;
        }
        index.start(key);
        let sealed = index
            .draft(key, &versions)?
            .and_then(|draft| seal(key, &draft.plaintext));
        match sealed {
            Some(message) => {
                transaction
                    .execute(
                        "INSERT INTO sealed_index(fingerprint, message) VALUES (?1, ?2)",
                        params![key.as_str(), message],
                    )
                    .context("could not store the index")?;
            }
            None => tracing::warn!("the index of a key was not sealed; it will be rebuilt"),
        }
    }
    transaction
        .pragma_update(None, "user_version", schema::SCHEMA_VERSION)
        .context("could not version the store")?;
    let broken: i64 = transaction
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .context("could not check the upgraded store")?;
    ensure!(broken == 0, "the upgraded store has broken references");
    schema::verify(&transaction)?;
    transaction
        .commit()
        .context("could not finish the store upgrade")?;
    // Only cleaning: another open connection may refuse it.
    if let Err(error) = connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
    {
        tracing::warn!(%error, "the upgraded store was not compacted");
    }
    tracing::info!(schema = schema::SCHEMA_VERSION, "store upgraded");
    Ok(())
}

fn read_names(connection: &Connection, index: &OpenIndex) -> Result<()> {
    let mut statement = connection
        .prepare(
            "SELECT version_id, title, template, icon_theme, icon_favicon_host FROM item_index",
        )
        .context("could not read the stored names")?;
    let mut rows = statement
        .query([])
        .context("could not read the stored names")?;
    while let Some(row) = rows.next().context("could not read the stored names")? {
        let theme: Option<String> = row.get(3)?;
        let host: Option<String> = row.get(4)?;
        index.put_item(
            version(&row.get::<_, String>(0)?)?,
            ItemText {
                title: row.get(1)?,
                template: row.get(2)?,
                icon: theme.map(IconText::Theme).or(host.map(IconText::Favicon)),
                summary: None,
            },
        );
    }
    let mut statement = connection
        .prepare("SELECT version_id, name, icon, color FROM folder_index")
        .context("could not read the stored names")?;
    let mut rows = statement
        .query([])
        .context("could not read the stored names")?;
    while let Some(row) = rows.next().context("could not read the stored names")? {
        index.put_folder(
            version(&row.get::<_, String>(0)?)?,
            FolderText {
                name: row.get(1)?,
                icon: row.get(2)?,
                color: row.get(3)?,
            },
        );
    }
    Ok(())
}

fn version(raw: &str) -> Result<VersionId> {
    Uuid::parse_str(raw)
        .map(VersionId)
        .context("a stored version id is invalid")
}
