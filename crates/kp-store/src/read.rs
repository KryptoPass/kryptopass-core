//! Queries behind the read half of the port.
//!
//! Lists load recipients and parents with one query per table and join them
//! in memory, instead of one query per row. Names come from the index in
//! memory: lists leave out what it lacks, and reads of one record fail with
//! `StoreError::Locked`.

use std::collections::{HashMap, HashSet};

use kryptopass_core::vault::{
    ItemMeta, ItemRecord, ItemState, ItemVersion, KeySettings, OpaqueItem, SealedRecord,
    SealedVersion, StoreError, VersionId, VersionInfo,
};
use kryptopass_core::{
    EntryIconAsset, Folder, FolderAppearance, FolderId, KeyFingerprint, MAX_ENTRY_ICON_BYTES,
    RecipientSet, SecretId, SecretLink,
};
use kryptopass_index::{FolderText, ItemText, OpenIndex};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, params};
use uuid::Uuid;

use crate::convert::{
    self, SqlResult, StoreResult, corrupt, flag, folder_id, item_id, revision, text, version_id,
};
use kryptopass_core::util::MAX_CIPHERTEXT_BYTES;

/// A folder without its name, as stored.
pub(crate) struct FolderRow {
    pub id: FolderId,
    pub head: VersionId,
    pub parent: Option<FolderId>,
    pub position: i64,
}

/// The whole tree, readable now or not, siblings in stored order.
pub(crate) fn folder_rows(connection: &Connection) -> StoreResult<Vec<FolderRow>> {
    let mut statement = connection
        .prepare(
            "SELECT id, head, parent_id, sort_position FROM folders ORDER BY sort_position, id",
        )
        .sql()?;
    let rows = statement
        .query_map([], raw_folder)
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    rows.into_iter().map(folder_row).collect()
}

/// Folders whose names are open. One under a folder that is not shows at the
/// root.
pub(crate) fn folders(connection: &Connection, index: &OpenIndex) -> StoreResult<Vec<Folder>> {
    let mut recipients = fingerprints_by(
        connection,
        "SELECT folder_id, fingerprint FROM folder_recipients ORDER BY folder_id, fingerprint",
        [],
    )?;
    let rows = folder_rows(connection)?;
    let mut folders = index.read(|texts| {
        rows.into_iter()
            .filter_map(|row| texts.folders.get(&row.head).map(|text| (row, text)))
            .map(|(row, text)| {
                let fingerprints = recipients.remove(&self::text(row.id.0)).unwrap_or_default();
                build_folder(row, text, fingerprints)
            })
            .collect::<StoreResult<Vec<_>>>()
    })?;
    let shown: HashSet<FolderId> = folders.iter().map(|folder| folder.id).collect();
    for folder in &mut folders {
        folder.parent_id = folder.parent_id.filter(|parent| shown.contains(parent));
    }
    folders.sort_by_cached_key(|folder| {
        (
            folder.sort_position,
            folder.name.to_lowercase(),
            folder.id.0,
        )
    });
    Ok(folders)
}

pub(crate) fn folder(
    connection: &Connection,
    index: &OpenIndex,
    id: FolderId,
) -> StoreResult<Option<Folder>> {
    let key = text(id.0);
    let Some(raw) = connection
        .query_row(
            "SELECT id, head, parent_id, sort_position FROM folders WHERE id = ?1",
            [&key],
            raw_folder,
        )
        .optional()
        .sql()?
    else {
        return Ok(None);
    };
    let row = folder_row(raw)?;
    let names = index.folder(row.head).ok_or(StoreError::Locked)?;
    let mut recipients = fingerprints_by(
        connection,
        "SELECT folder_id, fingerprint FROM folder_recipients WHERE folder_id = ?1 \
         ORDER BY fingerprint",
        [&key],
    )?;
    let fingerprints = recipients.remove(&key).unwrap_or_default();
    build_folder(row, &names, fingerprints).map(Some)
}

/// The parent a folder at the root names but is not under; not a deleted one.
pub(crate) fn wanted_parent(
    connection: &Connection,
    id: FolderId,
) -> StoreResult<Option<FolderId>> {
    connection
        .query_row(
            "SELECT x.parent FROM folders f JOIN folder_index x ON x.version_id = f.head \
             WHERE f.id = ?1 AND f.parent_id IS NULL AND x.parent IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM deletions d WHERE d.record_id = x.parent)",
            [text(id.0)],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .sql()?
        .map(|parent| folder_id(&parent))
        .transpose()
}

/// The folder an item version names but is not in; not a deleted one.
pub(crate) fn wanted_folder(
    connection: &Connection,
    version: VersionId,
) -> StoreResult<Option<FolderId>> {
    connection
        .query_row(
            "SELECT x.wanted_folder FROM item_index x \
             WHERE x.version_id = ?1 AND x.folder_id IS NULL AND x.wanted_folder IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM deletions d WHERE d.record_id = x.wanted_folder)",
            [text(version.0)],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .sql()?
        .map(|folder| folder_id(&folder))
        .transpose()
}

type RawFolder = (String, String, Option<String>, i64);

fn raw_folder(row: &Row<'_>) -> rusqlite::Result<RawFolder> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn folder_row((id, head, parent, position): RawFolder) -> StoreResult<FolderRow> {
    Ok(FolderRow {
        id: folder_id(&id)?,
        head: version_id(&head)?,
        parent: parent.as_deref().map(folder_id).transpose()?,
        position,
    })
}

fn build_folder(
    row: FolderRow,
    text: &FolderText,
    fingerprints: Vec<String>,
) -> StoreResult<Folder> {
    Ok(Folder {
        id: row.id,
        parent_id: row.parent,
        sort_position: row.position,
        name: text.name.clone(),
        appearance: FolderAppearance::new(text.icon.clone(), text.color.clone())
            .map_err(|_| corrupt("folder appearance"))?,
        default_recipients: if fingerprints.is_empty() {
            None
        } else {
            Some(convert::recipients(fingerprints)?)
        },
    })
}

/// Head state columns, shared by the item queries. `x` is the head's index
/// row; the count is of every head of the graph, readable here or not.
const HEAD_COLUMNS: &str = "i.id, i.head, i.revision, \
     (SELECT COUNT(*) FROM versions h WHERE h.record_id = i.id AND NOT EXISTS \
         (SELECT 1 FROM version_parents p WHERE p.parent_id = h.id)), \
     x.folder_id, x.favorite, x.trashed, x.icon_asset_id";

/// Whether item `i` is shown. One whose head has a child received a version
/// this device has not read: its row only keeps its revision, so an editor that
/// opened it before is still stale once that version is indexed.
pub(crate) const IS_SHOWN: &str =
    "NOT EXISTS (SELECT 1 FROM version_parents c WHERE c.parent_id = i.head)";

/// Every readable item whose name is open, by title.
pub(crate) fn items(connection: &Connection, index: &OpenIndex) -> StoreResult<Vec<ItemMeta>> {
    let mut recipients = fingerprints_by(
        connection,
        "SELECT r.version_id, r.fingerprint FROM version_recipients r \
         JOIN items i ON i.head = r.version_id ORDER BY r.version_id, r.fingerprint",
        [],
    )?;
    let sql = format!(
        "SELECT {HEAD_COLUMNS} FROM items i JOIN item_index x ON x.version_id = i.head \
             WHERE {IS_SHOWN}"
    );
    let mut statement = connection.prepare(&sql).sql()?;
    let rows = statement
        .query_map([], raw_meta)
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    let rows = rows
        .into_iter()
        .map(|raw| Ok((version_id(&raw.head)?, raw)))
        .collect::<StoreResult<Vec<_>>>()?;
    let mut items = index.read(|texts| {
        rows.into_iter()
            .filter_map(|(head, raw)| texts.items.get(&head).map(|text| (raw, text)))
            .map(|(raw, text)| {
                let fingerprints = recipients.remove(&raw.head).unwrap_or_default();
                meta(raw, text, fingerprints)
            })
            .collect::<StoreResult<Vec<_>>>()
    })?;
    items.sort_by_cached_key(|item| (item.state.title.to_lowercase(), item.id.0));
    Ok(items)
}

/// When the first version of each item was written. A version's clock is later
/// than its parents', so the first one has the lowest.
pub(crate) fn items_added(connection: &Connection) -> StoreResult<HashMap<SecretId, u64>> {
    let mut statement = connection
        .prepare(
            "SELECT record_id, MIN(clock_millis) FROM versions WHERE record_kind = 1 \
             GROUP BY record_id",
        )
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    rows.into_iter()
        .map(|(record, added)| {
            let added = u64::try_from(added).map_err(|_| corrupt("version clock"))?;
            Ok((item_id(&record)?, added))
        })
        .collect()
}

pub(crate) fn item_meta(
    connection: &Connection,
    index: &OpenIndex,
    id: SecretId,
) -> StoreResult<Option<ItemMeta>> {
    let sql = format!(
        "SELECT {HEAD_COLUMNS} FROM items i JOIN item_index x ON x.version_id = i.head \
         WHERE i.id = ?1 AND {IS_SHOWN}"
    );
    let Some(raw) = connection
        .query_row(&sql, [text(id.0)], raw_meta)
        .optional()
        .sql()?
    else {
        return Ok(None);
    };
    let names = index
        .item(version_id(&raw.head)?)
        .ok_or(StoreError::Locked)?;
    let fingerprints = version_fingerprints(connection, &raw.head)?;
    meta(raw, &names, fingerprints).map(Some)
}

pub(crate) fn item(
    connection: &Connection,
    index: &OpenIndex,
    id: SecretId,
) -> StoreResult<Option<ItemRecord>> {
    let Some(meta) = item_meta(connection, index, id)? else {
        return Ok(None);
    };
    let ciphertext = payload(connection, meta.head)?;
    Ok(Some(ItemRecord { meta, ciphertext }))
}

struct RawMeta {
    id: String,
    head: String,
    revision: i64,
    heads: i64,
    state: RawState,
}

struct RawState {
    folder: Option<String>,
    favorite: i64,
    trashed: i64,
    image: Option<String>,
}

fn raw_meta(row: &Row<'_>) -> rusqlite::Result<RawMeta> {
    Ok(RawMeta {
        id: row.get(0)?,
        head: row.get(1)?,
        revision: row.get(2)?,
        heads: row.get(3)?,
        state: raw_state(row, 4)?.ok_or(rusqlite::Error::InvalidColumnType(
            4,
            "state".into(),
            rusqlite::types::Type::Null,
        ))?,
    })
}

/// Four state columns starting at `at`: folder, favorite, trashed and icon
/// image. `None` when the version is not indexed.
fn raw_state(row: &Row<'_>, at: usize) -> rusqlite::Result<Option<RawState>> {
    let Some(favorite) = row.get::<_, Option<i64>>(at + 1)? else {
        return Ok(None);
    };
    Ok(Some(RawState {
        folder: row.get(at)?,
        favorite,
        trashed: row.get(at + 2)?,
        image: row.get(at + 3)?,
    }))
}

fn meta(raw: RawMeta, text: &ItemText, fingerprints: Vec<String>) -> StoreResult<ItemMeta> {
    if raw.heads < 1 {
        return Err(corrupt("item heads"));
    }
    Ok(ItemMeta {
        id: item_id(&raw.id)?,
        head: version_id(&raw.head)?,
        revision: revision(raw.revision)?,
        conflicted: raw.heads > 1,
        state: state(raw.state, text, convert::recipients(fingerprints)?)?,
    })
}

fn state(raw: RawState, text: &ItemText, recipients: RecipientSet) -> StoreResult<ItemState> {
    Ok(ItemState {
        folder: raw.folder.as_deref().map(folder_id).transpose()?,
        title: text.title.clone(),
        template: convert::template(&text.template)?,
        recipients,
        icon: convert::icon(raw.image.as_deref(), text.icon.as_ref())?,
        favorite: flag(raw.favorite)?,
        trashed: flag(raw.trashed)?,
    })
}

/// The encrypted content of a version, bounded before it is copied out.
pub(crate) fn payload(connection: &Connection, version: VersionId) -> StoreResult<Vec<u8>> {
    connection
        .query_row(
            "SELECT b.bytes FROM versions v JOIN blobs b ON b.hash = v.content_hash \
             WHERE v.id = ?1",
            [text(version.0)],
            |row| match row.get_ref(0)? {
                ValueRef::Blob(bytes)
                    if !bytes.is_empty() && bytes.len() <= MAX_CIPHERTEXT_BYTES =>
                {
                    Ok(Some(bytes.to_vec()))
                }
                _ => Ok(None),
            },
        )
        .optional()
        .sql()?
        .flatten()
        .ok_or_else(|| corrupt("payload"))
}

pub(crate) fn links(connection: &Connection) -> StoreResult<Vec<SecretLink>> {
    let mut statement = connection
        .prepare("SELECT first_item_id, second_item_id FROM item_links ORDER BY first_item_id")
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    rows.into_iter()
        .map(|(first, second)| {
            let (first, second) = (item_id(&first)?, item_id(&second)?);
            match SecretLink::new(first, second) {
                Some(link) if link.first == first => Ok(link),
                _ => Err(corrupt("link")),
            }
        })
        .collect()
}

pub(crate) fn link_of(connection: &Connection, id: SecretId) -> StoreResult<Option<SecretId>> {
    let key = text(id.0);
    connection
        .query_row(
            "SELECT CASE WHEN first_item_id = ?1 THEN second_item_id ELSE first_item_id END \
             FROM item_links WHERE first_item_id = ?1 OR second_item_id = ?1",
            [&key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .sql()?
        .map(|other| item_id(&other))
        .transpose()
}

/// A stored icon image, bounded before it is copied and validated after.
pub(crate) fn icon_asset(connection: &Connection, id: Uuid) -> StoreResult<Option<EntryIconAsset>> {
    let png = connection
        .query_row(
            "SELECT png FROM entry_icon_assets WHERE id = ?1",
            [text(id)],
            |row| match row.get_ref(0)? {
                ValueRef::Blob(bytes) if bytes.len() <= MAX_ENTRY_ICON_BYTES => {
                    Ok(Some(bytes.to_vec()))
                }
                _ => Ok(None),
            },
        )
        .optional()
        .sql()?;
    match png {
        None => Ok(None),
        Some(None) => Err(corrupt("icon image")),
        Some(Some(png)) => {
            let asset = EntryIconAsset { id, png };
            asset.validate().map_err(|_| corrupt("icon image"))?;
            Ok(Some(asset))
        }
    }
}

/// Which versions of an item to load.
pub(crate) enum Versions {
    All,
    Heads,
    One(VersionId),
}

/// Versions of an item, readable here or not, newest first by storage order.
pub(crate) fn versions(
    connection: &Connection,
    index: &OpenIndex,
    id: SecretId,
    which: Versions,
) -> StoreResult<Vec<VersionInfo>> {
    let item = text(id.0);
    let (filter, extra) = match which {
        Versions::All => ("", None),
        Versions::Heads => (
            "AND NOT EXISTS (SELECT 1 FROM version_parents p WHERE p.parent_id = v.id)",
            None,
        ),
        Versions::One(version) => ("AND v.id = ?2", Some(text(version.0))),
    };
    let sql = format!(
        "SELECT v.id, v.author, v.clock_millis, v.clock_counter, x.folder_id, x.favorite, \
                x.trashed, x.icon_asset_id \
         FROM versions v LEFT JOIN item_index x ON x.version_id = v.id \
         WHERE v.record_id = ?1 AND v.record_kind = 1 {filter} ORDER BY v.rowid DESC"
    );
    let mut statement = connection.prepare(&sql).sql()?;
    let map = |row: &Row<'_>| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            (row.get::<_, i64>(2)?, row.get::<_, i64>(3)?),
            raw_state(row, 4)?,
        ))
    };
    let rows = match &extra {
        Some(version) => statement.query_map(params![item, version], map),
        None => statement.query_map(params![item], map),
    }
    .sql()?
    .collect::<rusqlite::Result<Vec<_>>>()
    .sql()?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut recipients = fingerprints_by(
        connection,
        "SELECT r.version_id, r.fingerprint FROM version_recipients r \
         JOIN versions v ON v.id = r.version_id WHERE v.record_id = ?1 \
         ORDER BY r.version_id, r.fingerprint",
        [&item],
    )?;
    let mut parents = parents_of(connection, id)?;
    rows.into_iter()
        .map(|(version, author, (millis, counter), raw)| {
            let recipients = convert::recipients(recipients.remove(&version).unwrap_or_default())?;
            let id_value = version_id(&version)?;
            Ok(VersionInfo {
                id: id_value,
                item: id,
                parents: parents.remove(&id_value).unwrap_or_default(),
                state: raw
                    .zip(index.item(id_value))
                    .map(|(raw, text)| state(raw, &text, recipients.clone()))
                    .transpose()?,
                recipients,
                author: convert::author(&author)?,
                clock: convert::clock(millis, counter)?,
            })
        })
        .collect()
}

pub(crate) fn version(
    connection: &Connection,
    index: &OpenIndex,
    id: SecretId,
    version: VersionId,
) -> StoreResult<Option<ItemVersion>> {
    let Some(info) = versions(connection, index, id, Versions::One(version))?.pop() else {
        return Ok(None);
    };
    let ciphertext = payload(connection, version)?;
    Ok(Some(ItemVersion { info, ciphertext }))
}

/// Parent edges of every version of an item, parents sorted.
pub(crate) fn parents_of(
    connection: &Connection,
    id: SecretId,
) -> StoreResult<HashMap<VersionId, Vec<VersionId>>> {
    let mut statement = connection
        .prepare(
            "SELECT p.version_id, p.parent_id FROM version_parents p \
             JOIN versions v ON v.id = p.version_id WHERE v.record_id = ?1",
        )
        .sql()?;
    let rows = statement
        .query_map([text(id.0)], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    let mut edges: HashMap<VersionId, Vec<VersionId>> = HashMap::new();
    for (child, parent) in rows {
        edges
            .entry(version_id(&child)?)
            .or_default()
            .push(version_id(&parent)?);
    }
    edges.values_mut().for_each(|list| list.sort_unstable());
    Ok(edges)
}

pub(crate) fn version_fingerprints(
    connection: &Connection,
    version: &str,
) -> StoreResult<Vec<String>> {
    Ok(fingerprints_by(
        connection,
        "SELECT version_id, fingerprint FROM version_recipients WHERE version_id = ?1 \
         ORDER BY fingerprint",
        [version],
    )?
    .remove(version)
    .unwrap_or_default())
}

/// Item and folder versions without an index row or whose names are not open,
/// with their encrypted state.
pub(crate) fn unindexed(
    connection: &Connection,
    index: &OpenIndex,
) -> StoreResult<Vec<SealedVersion>> {
    let mut statement = connection
        .prepare(
            "SELECT v.id, v.record_kind, v.record_id, \
                 EXISTS (SELECT 1 FROM item_index x WHERE x.version_id = v.id) \
                 OR EXISTS (SELECT 1 FROM folder_index f WHERE f.version_id = v.id) \
             FROM versions v ORDER BY v.rowid",
        )
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    let rows = rows
        .into_iter()
        .map(|(version, kind, record, indexed)| {
            Ok((version_id(&version)?, version, kind, record, indexed))
        })
        .collect::<StoreResult<Vec<_>>>()?;
    let missing: Vec<_> = index.read(|texts| {
        rows.into_iter()
            .filter(|(id, _, _, _, indexed)| {
                !indexed || !(texts.items.contains_key(id) || texts.folders.contains_key(id))
            })
            .collect()
    });
    missing
        .into_iter()
        .map(|(id, version, kind, record, _)| {
            let state = connection
                .query_row(
                    "SELECT state FROM versions WHERE id = ?1",
                    [&version],
                    |row| row.get(0),
                )
                .sql()?;
            Ok(SealedVersion {
                id,
                record: match kind {
                    1 => SealedRecord::Item(item_id(&record)?),
                    2 => SealedRecord::Folder(folder_id(&record)?),
                    _ => return Err(corrupt("record kind")),
                },
                recipients: convert::recipients(version_fingerprints(connection, &version)?)?,
                state,
            })
        })
        .collect()
}

/// Items with versions but no readable head, each with its newest head's
/// recipients.
pub(crate) fn opaque_items(connection: &Connection) -> StoreResult<Vec<OpaqueItem>> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT v.record_id, v.id FROM versions v WHERE v.record_kind = 1 \
             AND NOT EXISTS (SELECT 1 FROM items i WHERE i.id = v.record_id AND {IS_SHOWN}) \
             AND NOT EXISTS (SELECT 1 FROM version_parents p WHERE p.parent_id = v.id) \
             ORDER BY v.record_id, v.clock_millis DESC, v.clock_counter DESC, v.id DESC",
        ))
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    let mut opaque: Vec<OpaqueItem> = Vec::new();
    for (record, version) in rows {
        let id = item_id(&record)?;
        if opaque.last().is_some_and(|last| last.id == id) {
            continue;
        }
        opaque.push(OpaqueItem {
            id,
            recipients: convert::recipients(version_fingerprints(connection, &version)?)?,
        });
    }
    Ok(opaque)
}

/// Rows of `(owner, fingerprint)` grouped by owner.
fn fingerprints_by<P: rusqlite::Params>(
    connection: &Connection,
    sql: &str,
    params: P,
) -> StoreResult<HashMap<String, Vec<String>>> {
    let mut statement = connection.prepare(sql).sql()?;
    let rows = statement
        .query_map(params, |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .sql()?;
    let mut grouped: HashMap<String, Vec<String>> = HashMap::new();
    for row in rows {
        let (owner, fingerprint) = row.sql()?;
        grouped.entry(owner).or_default().push(fingerprint);
    }
    Ok(grouped)
}

pub(crate) fn default_recipients(connection: &Connection) -> StoreResult<Option<RecipientSet>> {
    let mut statement = connection
        .prepare("SELECT fingerprint FROM default_recipients ORDER BY fingerprint")
        .sql()?;
    let fingerprints = statement
        .query_map([], |row| row.get::<_, String>(0))
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    if fingerprints.is_empty() {
        return Ok(None);
    }
    convert::recipients(fingerprints).map(Some)
}

pub(crate) fn key_settings(connection: &Connection) -> StoreResult<Vec<KeySettings>> {
    let mut statement = connection
        .prepare("SELECT fingerprint, forget_on_lock FROM key_settings ORDER BY fingerprint")
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    rows.into_iter()
        .map(|(fingerprint, forget_on_lock)| {
            Ok(KeySettings {
                fingerprint: KeyFingerprint::parse(&fingerprint)
                    .map_err(|_| corrupt("key settings fingerprint"))?,
                forget_on_lock: flag(forget_on_lock)?,
            })
        })
        .collect()
}

/// Every recipient of a head shown, whether its name is open or not.
pub(crate) fn recipient_keys(connection: &Connection) -> StoreResult<Vec<KeyFingerprint>> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT DISTINCT r.fingerprint FROM version_recipients r \
             JOIN items i ON i.head = r.version_id WHERE {IS_SHOWN} ORDER BY r.fingerprint",
        ))
        .sql()?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    rows.iter()
        .map(|raw| KeyFingerprint::parse(raw).map_err(|_| corrupt("recipient fingerprint")))
        .collect()
}

pub(crate) fn is_empty(connection: &Connection) -> StoreResult<bool> {
    connection
        .query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM versions) AND NOT EXISTS(SELECT 1 FROM deletions)",
            [],
            |row| row.get(0),
        )
        .sql()
}

pub(crate) fn sealed_index(
    connection: &Connection,
    key: &KeyFingerprint,
) -> StoreResult<Option<Vec<u8>>> {
    connection
        .query_row(
            "SELECT message FROM sealed_index WHERE fingerprint = ?1",
            [key.as_str()],
            |row| row.get(0),
        )
        .optional()
        .sql()
}

/// Versions encrypted to `key`, the ones its index names.
pub(crate) fn versions_for(
    connection: &Connection,
    key: &KeyFingerprint,
) -> StoreResult<Vec<VersionId>> {
    let mut statement = connection
        .prepare("SELECT version_id FROM version_recipients WHERE fingerprint = ?1")
        .sql()?;
    let rows = statement
        .query_map([key.as_str()], |row| row.get::<_, String>(0))
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    rows.iter().map(|raw| version_id(raw)).collect()
}
