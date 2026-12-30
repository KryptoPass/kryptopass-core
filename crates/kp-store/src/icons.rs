//! The table of icons, for `kp-icons` and nobody else: opaque OpenPGP messages
//! by key. When to write and what a message holds is decided there.

use kp_icons::{BlobId, KeyId, Sealed, Storage, StorageError, StoredBlob};
use rusqlite::{Connection, Transaction, params};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use uuid::Uuid;

use crate::{open, schema};

/// The icons of one vault, through a connection of their own.
pub struct IconTable {
    connection: Mutex<Connection>,
}

impl IconTable {
    /// Opens the table of a vault that already exists.
    pub fn open(vault: &Path) -> anyhow::Result<Self> {
        schema::prevalidate(vault)?;
        Ok(Self {
            connection: Mutex::new(open::connect(vault, false)?),
        })
    }

    fn connection(&self) -> MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write<T>(
        &self,
        change: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StorageError> {
        let mut connection = self.connection();
        // It takes its turn at once: a session of Sync may be writing.
        let written = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .and_then(|transaction| {
                let result = change(&transaction)?;
                transaction.commit()?;
                Ok(result)
            });
        written.map_err(|error| failed("write", &error))
    }
}

impl Storage for IconTable {
    fn read(&self, key: &KeyId) -> Result<Vec<StoredBlob>, StorageError> {
        let connection = self.connection();
        let read = || {
            connection
                .prepare("SELECT id, message FROM icons WHERE fingerprint = ?1")?
                .query_map([&key.0], |row| {
                    Ok(StoredBlob {
                        id: BlobId(row.get(0)?),
                        message: row.get(1)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
        };
        read().map_err(|error| failed("read", &error))
    }

    fn add(&self, blob: &Sealed) -> Result<BlobId, StorageError> {
        self.write(|transaction| insert(transaction, blob))
    }

    fn replace(&self, pack: &Sealed, joined: &[BlobId]) -> Result<BlobId, StorageError> {
        self.write(|transaction| {
            for blob in joined {
                transaction.execute(
                    "DELETE FROM icons WHERE id = ?1 AND fingerprint = ?2",
                    params![blob.0, pack.key.0],
                )?;
            }
            insert(transaction, pack)
        })
    }
}

fn insert(transaction: &Transaction<'_>, blob: &Sealed) -> rusqlite::Result<BlobId> {
    let id = Uuid::new_v4().to_string();
    transaction.execute(
        "INSERT INTO icons(id, fingerprint, message) VALUES (?1, ?2, ?3)",
        params![id, blob.key.0, blob.message],
    )?;
    Ok(BlobId(id))
}

fn failed(operation: &'static str, error: &rusqlite::Error) -> StorageError {
    tracing::error!(operation, code = ?error.sqlite_error_code(), "the table of icons failed");
    StorageError
}
