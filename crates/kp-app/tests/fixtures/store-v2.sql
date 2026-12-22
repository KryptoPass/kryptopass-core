-- Schema version 2 of the vault store, as released before the index was encrypted.
-- Folders as this device shows them: each one's newest readable version,
-- with a parent known here and its own sibling order.
CREATE TABLE folders (
    id TEXT PRIMARY KEY NOT NULL,
    head TEXT NOT NULL REFERENCES folder_index(version_id) DEFERRABLE INITIALLY DEFERRED,
    parent_id TEXT REFERENCES folders(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK(length(trim(name)) > 0),
    icon TEXT NOT NULL DEFAULT 'folder',
    color TEXT NOT NULL DEFAULT 'transparent',
    sort_position INTEGER NOT NULL DEFAULT 0
        CHECK(sort_position >= 0 AND typeof(sort_position) = 'integer'),
    CHECK(parent_id IS NULL OR parent_id <> id)
);
CREATE TABLE folder_recipients (
    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    PRIMARY KEY(folder_id, fingerprint)
);
CREATE TABLE entry_icon_assets (
    id TEXT PRIMARY KEY NOT NULL,
    png BLOB NOT NULL CHECK(typeof(png) = 'blob' AND length(png) BETWEEN 45 AND 524288)
);
-- Signed versions of items and folders, as Sync carries them.
CREATE TABLE versions (
    id TEXT PRIMARY KEY NOT NULL,
    record_kind INTEGER NOT NULL CHECK(record_kind IN (1, 2)),
    record_id TEXT NOT NULL,
    author BLOB NOT NULL CHECK(typeof(author) = 'blob' AND length(author) = 32),
    -- Hybrid logical clock: wall-clock milliseconds and a tie counter.
    clock_millis INTEGER NOT NULL CHECK(clock_millis >= 0 AND typeof(clock_millis) = 'integer'),
    clock_counter INTEGER NOT NULL
        CHECK(clock_counter BETWEEN 0 AND 4294967295 AND typeof(clock_counter) = 'integer'),
    state BLOB NOT NULL CHECK(typeof(state) = 'blob' AND length(state) BETWEEN 1 AND 262144),
    content_hash BLOB CHECK(content_hash IS NULL
        OR (typeof(content_hash) = 'blob' AND length(content_hash) = 32)),
    signature BLOB NOT NULL CHECK(typeof(signature) = 'blob' AND length(signature) = 64),
    hash BLOB NOT NULL UNIQUE CHECK(typeof(hash) = 'blob' AND length(hash) = 32),
    CHECK((record_kind = 1) = (content_hash IS NOT NULL))
);
CREATE TABLE version_parents (
    version_id TEXT NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    parent_id TEXT NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    PRIMARY KEY(version_id, parent_id),
    CHECK(version_id <> parent_id)
);
CREATE TABLE version_recipients (
    version_id TEXT NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL CHECK(length(fingerprint) IN (40, 64)),
    PRIMARY KEY(version_id, fingerprint)
);
CREATE TABLE version_attachments (
    version_id TEXT NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    hash BLOB NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 32),
    PRIMARY KEY(version_id, hash)
);
-- Encrypted content and attachments, by SHA-256.
CREATE TABLE blobs (
    hash BLOB PRIMARY KEY NOT NULL CHECK(typeof(hash) = 'blob' AND length(hash) = 32),
    bytes BLOB NOT NULL CHECK(typeof(bytes) = 'blob' AND length(bytes) BETWEEN 1 AND 2359296)
);
-- What stays of a record deleted for good.
CREATE TABLE deletions (
    record_id TEXT PRIMARY KEY NOT NULL,
    record_kind INTEGER NOT NULL CHECK(record_kind IN (1, 2)),
    author BLOB NOT NULL CHECK(typeof(author) = 'blob' AND length(author) = 32),
    clock_millis INTEGER NOT NULL CHECK(clock_millis >= 0 AND typeof(clock_millis) = 'integer'),
    clock_counter INTEGER NOT NULL
        CHECK(clock_counter BETWEEN 0 AND 4294967295 AND typeof(clock_counter) = 'integer'),
    signature BLOB NOT NULL CHECK(typeof(signature) = 'blob' AND length(signature) = 64),
    hash BLOB NOT NULL UNIQUE CHECK(typeof(hash) = 'blob' AND length(hash) = 32)
);
CREATE TABLE deletion_recipients (
    record_id TEXT NOT NULL REFERENCES deletions(record_id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL CHECK(length(fingerprint) IN (40, 64)),
    PRIMARY KEY(record_id, fingerprint)
);
-- Records exchanged with each peer; they keep going to it.
CREATE TABLE peer_records (
    peer BLOB NOT NULL CHECK(typeof(peer) = 'blob' AND length(peer) = 32),
    record_id TEXT NOT NULL,
    PRIMARY KEY(peer, record_id)
);
-- The state of folder versions this device opened.
CREATE TABLE folder_index (
    version_id TEXT PRIMARY KEY NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK(length(trim(name)) > 0),
    -- The parent its writer chose; it may not be known here.
    parent TEXT,
    icon TEXT NOT NULL,
    color TEXT NOT NULL
);
CREATE TABLE folder_index_recipients (
    version_id TEXT NOT NULL REFERENCES folder_index(version_id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL CHECK(length(fingerprint) IN (40, 64)),
    PRIMARY KEY(version_id, fingerprint)
);
-- The state of item versions this device opened.
CREATE TABLE item_index (
    version_id TEXT PRIMARY KEY NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
    -- The folder the state names, and the same folder once it is known here;
    -- until then, or once it is gone, the item shows at the root.
    wanted_folder TEXT,
    folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    template TEXT NOT NULL CHECK(length(template) > 0),
    favorite INTEGER NOT NULL CHECK(favorite IN (0, 1)),
    trashed INTEGER NOT NULL CHECK(trashed IN (0, 1)),
    icon_theme TEXT,
    icon_asset_id TEXT REFERENCES entry_icon_assets(id) ON DELETE RESTRICT,
    icon_favicon_host TEXT,
    CHECK((icon_theme IS NOT NULL) + (icon_asset_id IS NOT NULL)
          + (icon_favicon_host IS NOT NULL) <= 1)
);
-- Readable items: the head shown and the local revision.
CREATE TABLE items (
    id TEXT PRIMARY KEY NOT NULL,
    head TEXT NOT NULL REFERENCES item_index(version_id) DEFERRABLE INITIALLY DEFERRED,
    revision INTEGER NOT NULL CHECK(revision >= 0 AND typeof(revision) = 'integer')
);
-- Local only: a link relates two items, not two versions.
CREATE TABLE item_links (
    first_item_id TEXT PRIMARY KEY NOT NULL,
    second_item_id TEXT NOT NULL UNIQUE,
    CHECK(first_item_id < second_item_id)
);
CREATE TRIGGER item_links_unique_endpoints_insert
BEFORE INSERT ON item_links
WHEN EXISTS (
    SELECT 1 FROM item_links
    WHERE first_item_id IN (NEW.first_item_id, NEW.second_item_id)
       OR second_item_id IN (NEW.first_item_id, NEW.second_item_id)
)
BEGIN
    SELECT RAISE(ABORT, 'item endpoint is already paired');
END;
-- Recipients of new items outside a folder with defaults. No key is the
-- vault's: these are only a starting selection.
CREATE TABLE default_recipients (
    fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint) IN (40, 64))
);
-- Only keys whose settings differ from the defaults have a row.
CREATE TABLE key_settings (
    fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint) IN (40, 64)),
    forget_on_lock INTEGER NOT NULL CHECK(forget_on_lock IN (0, 1))
);
CREATE INDEX folders_by_parent ON folders(parent_id);
CREATE INDEX versions_by_record ON versions(record_id);
CREATE INDEX versions_by_content ON versions(content_hash);
CREATE INDEX version_parents_by_parent ON version_parents(parent_id);
CREATE INDEX version_recipients_by_fingerprint ON version_recipients(fingerprint);
CREATE INDEX version_attachments_by_hash ON version_attachments(hash);
CREATE INDEX item_index_by_folder ON item_index(folder_id);
CREATE INDEX item_index_by_wanted_folder ON item_index(wanted_folder);
CREATE INDEX folders_by_head ON folders(head);
CREATE INDEX item_index_by_icon ON item_index(icon_asset_id);
CREATE INDEX items_by_head ON items(head);
