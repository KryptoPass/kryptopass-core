//! Objects received without proof or permission. They are in no other table,
//! so nothing shows, indexes or offers them by mistake.

use kryptopass_identity::DeviceId;
use kryptopass_sync::{Batch, Digest, Reason, SetAside, SyncError, decode_batch, encode_batch};
use rusqlite::{Connection, params};

use super::{digest, record_text};
use crate::convert::{SqlResult, StoreResult};

/// What one peer may have waiting here; past it, its oldest objects go.
const MAX_OBJECTS: i64 = 1_024;
const MAX_BYTES: i64 = 64 * 1024 * 1024;

pub(super) fn contains(connection: &Connection, hash: &Digest) -> StoreResult<bool> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM set_aside WHERE hash = ?1)",
            [hash.as_slice()],
            |row| row.get(0),
        )
        .sql()
}

pub(super) fn count(connection: &Connection, peer: &DeviceId) -> StoreResult<usize> {
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM set_aside WHERE peer = ?1",
            [peer.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .sql()?;
    usize::try_from(count).map_err(|_| crate::convert::corrupt("set aside count"))
}

/// Records with something waiting.
pub(super) fn records(connection: &Connection) -> StoreResult<Vec<String>> {
    let mut statement = connection
        .prepare("SELECT DISTINCT record_id FROM set_aside ORDER BY record_id")
        .sql()?;
    statement
        .query_map([], |row| row.get(0))
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()
}

pub(super) fn load(connection: &Connection, record: &str) -> Result<Vec<SetAside>, SyncError> {
    let mut statement = connection
        .prepare(
            "SELECT hash, reason, object FROM set_aside WHERE record_id = ?1 ORDER BY position",
        )
        .map_err(|_| SyncError::Storage)?;
    let rows = statement
        .query_map([record], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(|_| SyncError::Storage)?;
    rows.into_iter()
        .map(|(hash, reason, object)| {
            Ok(SetAside {
                hash: digest(&hash)?,
                object: decode_batch(&object).map_err(|_| SyncError::InvalidStore)?,
                reason: Reason::from_stored(reason).ok_or(SyncError::InvalidStore)?,
            })
        })
        .collect()
}

pub(super) fn insert(
    connection: &Connection,
    peer: &DeviceId,
    objects: &[SetAside],
) -> Result<(), SyncError> {
    if objects.is_empty() {
        return Ok(());
    }
    for object in objects {
        let record = record_of(&object.object).ok_or(SyncError::InvalidObject)?;
        tracing::warn!(reason = object.reason.code(), "Sync object set aside");
        connection
            .execute(
                "INSERT INTO set_aside(hash, record_id, peer, reason, object) \
                 VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(hash) DO NOTHING",
                params![
                    object.hash.as_slice(),
                    record,
                    peer.as_bytes().as_slice(),
                    object.reason as i64,
                    encode_batch(&object.object)?,
                ],
            )
            .map_err(|_| SyncError::Storage)?;
    }
    let dropped = connection
        .execute(
            "DELETE FROM set_aside WHERE position IN ( \
                 SELECT position FROM ( \
                     SELECT position, \
                         COUNT(*) OVER newest AS objects, \
                         SUM(length(object)) OVER newest AS bytes \
                     FROM set_aside WHERE peer = ?1 \
                     WINDOW newest AS (ORDER BY position DESC)) \
                 WHERE objects > ?2 OR bytes > ?3)",
            params![peer.as_bytes().as_slice(), MAX_OBJECTS, MAX_BYTES],
        )
        .map_err(|_| SyncError::Storage)?;
    if dropped > 0 {
        tracing::warn!(dropped, reason = "limit", "Sync objects set aside dropped");
    }
    Ok(())
}

pub(super) fn release(connection: &Connection, hashes: &[Digest]) -> StoreResult<()> {
    for hash in hashes {
        connection
            .execute("DELETE FROM set_aside WHERE hash = ?1", [hash.as_slice()])
            .sql()?;
    }
    Ok(())
}

pub(super) fn update(connection: &Connection, reasons: &[(Digest, Reason)]) -> StoreResult<()> {
    for (hash, reason) in reasons {
        connection
            .execute(
                "UPDATE set_aside SET reason = ?2 WHERE hash = ?1",
                params![hash.as_slice(), *reason as i64],
            )
            .sql()?;
    }
    Ok(())
}

fn record_of(object: &Batch) -> Option<String> {
    let record = object
        .versions
        .first()
        .map(|version| &version.record_id)
        .or_else(|| object.deletions.first().map(|mark| &mark.record_id))?;
    record_text(record).ok()
}
