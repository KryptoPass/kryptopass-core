//! What another device deleted, kept a while in this one: a stolen device can
//! delete everything it may write before it is revoked.

use kryptopass_core::util::unix_millis;
use kryptopass_core::vault::{Recoverable, VersionId};
use kryptopass_identity::DeviceId;
use kryptopass_sync::{Batch, RecordKind, SyncError, blob_hash, decode_batch, encode_batch};
use rusqlite::{Connection, OptionalExtension, params};

use super::{load_version, storage};
use crate::convert::{
    SqlResult, StoreResult, corrupt, fingerprint_text, item_id, recipients, text, version_id,
};
use crate::write;

const KEPT_MILLIS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Keeps an item's heads and their blobs as they are, encrypted. The rest of
/// its history goes with it. Folders are not kept: their items stay.
pub(super) fn keep(
    connection: &Connection,
    record: &str,
    deleted_by: &DeviceId,
) -> Result<(), SyncError> {
    for head in write::record_heads(connection, record).map_err(storage)? {
        let id = text(head.0);
        let version = load_version(connection, &id)
            .map_err(storage)?
            .ok_or(SyncError::InvalidStore)?;
        if version.record_kind != RecordKind::Item {
            return Ok(());
        }
        let mut blobs = Vec::new();
        for hash in version.blobs() {
            let blob: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT bytes FROM blobs WHERE hash = ?1",
                    [hash.as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| SyncError::Storage)?;
            blobs.push(blob.ok_or(SyncError::InvalidStore)?);
        }
        let object = encode_batch(&Batch {
            versions: vec![version],
            blobs,
            ..Batch::default()
        })?;
        connection
            .execute(
                "INSERT INTO recoverable(version_id, record_id, deleted_by, deleted_at_millis, \
                     object) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(version_id) DO NOTHING",
                params![id, record, deleted_by.as_bytes().as_slice(), now(), object],
            )
            .map_err(|_| SyncError::Storage)?;
    }
    Ok(())
}

pub(super) fn prune(connection: &Connection) -> StoreResult<()> {
    connection
        .execute(
            "DELETE FROM recoverable WHERE deleted_at_millis < ?1",
            [now().saturating_sub(KEPT_MILLIS)],
        )
        .map(drop)
        .sql()
}

pub(super) fn count(connection: &Connection) -> StoreResult<usize> {
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM recoverable WHERE deleted_at_millis >= ?1",
            [now().saturating_sub(KEPT_MILLIS)],
            |row| row.get(0),
        )
        .sql()?;
    usize::try_from(count).map_err(|_| corrupt("recoverable count"))
}

pub(crate) fn recoverable(connection: &Connection) -> StoreResult<Vec<Recoverable>> {
    let mut statement = connection
        .prepare(
            "SELECT version_id, record_id, deleted_by, deleted_at_millis, object FROM recoverable \
             WHERE deleted_at_millis >= ?1 ORDER BY deleted_at_millis DESC, version_id",
        )
        .sql()?;
    let rows = statement
        .query_map([now().saturating_sub(KEPT_MILLIS)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    let mut kept = Vec::new();
    for (version, record, deleted_by, deleted_at, object) in rows {
        let mut batch = decode_batch(&object).map_err(|_| corrupt("recoverable version"))?;
        let signed = batch
            .versions
            .pop()
            .ok_or_else(|| corrupt("recoverable version"))?;
        let ciphertext = signed
            .content_hash
            .and_then(|hash| batch.blobs.into_iter().find(|blob| blob_hash(blob) == hash))
            .ok_or_else(|| corrupt("recoverable content"))?;
        kept.push(Recoverable {
            version: version_id(&version)?,
            item: item_id(&record)?,
            deleted_by: deleted_by
                .try_into()
                .map_err(|_| corrupt("recoverable author"))?,
            deleted_at_millis: u64::try_from(deleted_at).map_err(|_| corrupt("deletion date"))?,
            recipients: recipients(
                signed
                    .recipients
                    .iter()
                    .map(|key| fingerprint_text(key.as_bytes()))
                    .collect::<StoreResult<_>>()?,
            )?,
            state: signed.state,
            ciphertext,
        });
    }
    Ok(kept)
}

pub(crate) fn forget(connection: &Connection, version: VersionId) -> StoreResult<()> {
    connection
        .execute(
            "DELETE FROM recoverable WHERE version_id = ?1",
            [text(version.0)],
        )
        .map(drop)
        .sql()
}

fn now() -> i64 {
    i64::try_from(unix_millis()).unwrap_or(i64::MAX)
}
