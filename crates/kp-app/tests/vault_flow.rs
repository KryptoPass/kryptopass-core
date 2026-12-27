//! The vault from the application layer down: real SQLite store, real GnuPG,
//! real signatures. Only the person typing the passphrase is scripted.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test fixtures")]

#[path = "../../kp-openpgp/tests/gpgme/support/mod.rs"]
mod support;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use kryptopass_app::{
    KeyringTrust, VaultSession, candidates, catalog_records, certify_device, credentials,
    prepare_import, qr_payload, revoke_device, store_import, summary_of,
};
use kryptopass_core::vault::{
    Change, FolderContents, FolderEdit, IconChoice, ImportBatch, ImportItem, IndexedFolder,
    ItemEdit, NewFolder, NewItem, OpenedFolder, Recipients, SealedRecord, TemplateRegistry,
    VaultError,
};
use kryptopass_core::{
    DiffTarget, EntryIcon, EntryIconAsset, FieldValue, FolderAppearance, FolderId, ItemContent,
    KeyFingerprint, RecipientSet, SecretId, SensitiveText, Side,
};
use kryptopass_identity::{DeviceId, DeviceIdentity};
use kryptopass_import::{Entry, EntryContent, ImportLimits, ImportedEntries, LoginEntry};
use kryptopass_openpgp::Fingerprint;
use kryptopass_store::{OpenIndex, SqliteStore};
use kryptopass_sync::{Authority, Batch, SyncStore};
use support::GnupgHome;
use tempfile::TempDir;

/// The store refuses a directory other accounts can read.
fn private_directory() -> TempDir {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

struct Device {
    home: GnupgHome,
    key: Fingerprint,
    files: TempDir,
    identity: Arc<DeviceIdentity>,
    templates: Arc<TemplateRegistry>,
}

impl Device {
    fn new() -> Self {
        let home = GnupgHome::new();
        let key = home.create("Ada <ada@example.org>");
        Self::with(home, key)
    }

    fn with(home: GnupgHome, key: Fingerprint) -> Self {
        Self {
            home,
            key,
            files: private_directory(),
            identity: Arc::new(DeviceIdentity::generate().unwrap()),
            templates: Arc::new(TemplateRegistry::builtin().unwrap()),
        }
    }

    fn path(&self) -> PathBuf {
        self.files.path().join("vault.sqlite")
    }

    fn session(&self) -> VaultSession {
        VaultSession::open(
            self.path(),
            self.home.keyring(),
            Arc::clone(&self.templates),
            Arc::clone(&self.identity),
        )
        .unwrap()
    }

    fn store(&self) -> SqliteStore {
        SqliteStore::open_existing(self.path(), Arc::clone(&self.identity)).unwrap()
    }

    fn sync_key(&self) -> kryptopass_sync::Fingerprint {
        let hex = self.key.as_ref().as_bytes();
        let bytes = hex
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        kryptopass_sync::Fingerprint::new(bytes).unwrap()
    }

    /// Certifies this device with its own key, as when Sync is turned on.
    fn certify(&self) {
        certify_device(
            &self.home.keyring(),
            &mut self.store(),
            &self.identity,
            &self.sync_key(),
        )
        .unwrap();
    }

    fn recipients(&self) -> RecipientSet {
        RecipientSet::new(vec![KeyFingerprint::parse(self.key.as_ref()).unwrap()]).unwrap()
    }

    fn content(&self, template: &str, fields: &[(&str, &str)]) -> ItemContent {
        let template = self.templates.template(template).unwrap();
        let mut content = ItemContent::new(template);
        for (name, value) in fields {
            let field = template.field(name).unwrap();
            let value = SensitiveText::from((*value).to_owned());
            let value = if matches!(field.multiplicity, kp_template::Multiplicity::Single) {
                FieldValue::One(value)
            } else {
                FieldValue::Many(vec![value])
            };
            content.set(field.id.clone(), value);
        }
        content
    }

    fn create(&self, session: &mut VaultSession, title: &str, fields: &[(&str, &str)]) -> SecretId {
        let template = if fields.iter().any(|(name, _)| *name == "body") {
            "note"
        } else {
            "login"
        };
        session
            .vault_mut()
            .create_item(NewItem {
                folder: None,
                title: title.to_owned(),
                content: self.content(template, fields),
                recipients: Recipients::Explicit(self.recipients()),
                icon: IconChoice::Automatic,
                link: None,
            })
            .unwrap()
            .id
    }
}

fn text(content: &ItemContent, field: &str) -> String {
    content
        .value(field)
        .and_then(FieldValue::first)
        .map_or_else(String::new, |value| value.as_str().to_owned())
}

/// Hands every object `from` holds to `to`, as a Sync session would.
fn exchange(from: &Device, to: &Device) {
    from.certify();
    let source = from.store();
    let mut target = to.store();
    let trust = KeyringTrust::new(to.home.keyring(), Vec::new());
    let news = source
        .statements()
        .unwrap()
        .verified_news(&target.statements().unwrap(), &trust)
        .unwrap();
    target.add_statements(&news).unwrap();
    let authority = Authority::new(&target.statements().unwrap(), &trust).unwrap();
    let index = source.index().unwrap();
    let mut pending: Vec<_> = index.versions.into_iter().collect();
    while !pending.is_empty() {
        let before = pending.len();
        let mut later = Vec::new();
        for meta in pending {
            let ready = meta
                .parents
                .iter()
                .all(|parent| target.version(parent).unwrap().is_some());
            if !ready {
                later.push(meta);
                continue;
            }
            let version = source.version(&meta.version_id).unwrap().unwrap();
            let blobs = version
                .blobs()
                .filter_map(|hash| source.blob(hash).unwrap())
                .collect();
            target
                .apply(
                    Batch {
                        deletions: Vec::new(),
                        versions: vec![version],
                        blobs,
                    },
                    &DeviceId::from_bytes([0x99; 32]),
                    &authority,
                )
                .unwrap();
        }
        assert!(later.len() < before, "parents must arrive first");
        pending = later;
    }
    for mark in source.index().unwrap().deletions {
        let deletion = source.deletion(&mark.record_id).unwrap().unwrap();
        target
            .apply(
                Batch {
                    deletions: vec![deletion],
                    ..Batch::default()
                },
                &DeviceId::from_bytes([0x99; 32]),
                &authority,
            )
            .unwrap();
    }
}

/// A second device with the same key, as after sending it to a phone.
fn second_device(first: &Device) -> Device {
    let home = GnupgHome::new();
    let secret = first.files.path().join("key.asc");
    first
        .home
        .keyring()
        .backup_secret_to(&first.key, &secret)
        .unwrap();
    home.keyring().import_file(&secret).unwrap();
    home.keyring().mark_as_own(&first.key).unwrap();
    Device::with(home, first.key.clone())
}

#[test]
fn an_item_is_created_read_edited_and_keeps_its_earlier_versions() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(
        &mut session,
        "Correo",
        &[("username", "ada"), ("password", "uno")],
    );

    let opened = session.vault().open_item(id).unwrap();
    assert_eq!(opened.meta.state.title, "Correo");
    assert_eq!(text(&opened.content, "password"), "uno");
    assert_eq!(opened.meta.revision, 0);

    let edited = session
        .vault_mut()
        .update_item(
            ItemEdit::new(id, 0)
                .title("Correo personal")
                .content(device.content("login", &[("username", "ada"), ("password", "dos")])),
        )
        .unwrap();
    assert_eq!(edited.revision, 1);
    assert!(!edited.conflicted);

    let history = session.vault().item_history(id).unwrap();
    assert_eq!(history.len(), 2);
    let oldest = history
        .iter()
        .find(|version| version.parents.is_empty())
        .unwrap();
    let old = session.vault().open_version(id, oldest.id).unwrap();
    assert_eq!(text(&old.content, "password"), "uno");
    assert_eq!(old.meta.state.title, "Correo");
}

#[test]
fn an_edit_of_an_older_revision_is_refused() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(&mut session, "Correo", &[("password", "uno")]);
    session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).favorite(true))
        .unwrap();
    let stale = session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).title("Otro"));
    assert!(matches!(stale, Err(VaultError::StaleRevision)));
}

#[test]
fn title_and_content_never_reach_the_signed_objects_in_clear() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(
        &mut session,
        "TituloSecreto",
        &[("password", "ClaveSecreta")],
    );
    let store = device.store();
    let version = store.version(id.0.as_bytes()).unwrap();
    assert!(version.is_none(), "a record id is not a version id");
    let meta = store.index().unwrap().versions.remove(0);
    let version = store.version(&meta.version_id).unwrap().unwrap();
    let contains = |haystack: &[u8], needle: &[u8]| {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    };
    assert!(!contains(&version.state, b"TituloSecreto"));
    let blob = store.blob(&version.content_hash.unwrap()).unwrap().unwrap();
    assert!(!contains(&blob, b"ClaveSecreta"));
}

#[test]
fn changing_only_the_state_does_not_rewrite_the_content() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(&mut session, "Correo", &[("password", "uno")]);
    session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).favorite(true).title("Renombrado"))
        .unwrap();
    let store = device.store();
    let hashes: Vec<_> = store
        .index()
        .unwrap()
        .versions
        .into_iter()
        .map(|meta| meta.blobs)
        .collect();
    assert_eq!(hashes.len(), 2);
    assert_eq!(hashes[0], hashes[1]);
}

#[test]
fn deleting_for_good_leaves_only_a_mark_and_old_versions_cannot_return() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(&mut session, "Correo", &[("password", "uno")]);
    let keep = device.create(&mut session, "Otro", &[("password", "dos")]);
    let copy = {
        let store = device.store();
        let meta = store
            .index()
            .unwrap()
            .versions
            .into_iter()
            .find(|meta| meta.record_id == *id.0.as_bytes())
            .unwrap();
        let version = store.version(&meta.version_id).unwrap().unwrap();
        let blob = store.blob(&version.content_hash.unwrap()).unwrap().unwrap();
        (version, blob)
    };
    session.vault_mut().remove_item(id, 0).unwrap();

    assert!(matches!(
        session.vault().open_item(id),
        Err(VaultError::ItemNotFound)
    ));
    assert!(session.vault().open_item(keep).is_ok());
    let mut store = device.store();
    assert!(store.deletion(id.0.as_bytes()).unwrap().is_some());
    assert!(store.blob(&copy.0.content_hash.unwrap()).unwrap().is_none());

    let outcome = store
        .apply(
            Batch {
                deletions: Vec::new(),
                versions: vec![copy.0],
                blobs: vec![copy.1],
            },
            &DeviceId::from_bytes([0x99; 32]),
            &Authority::default(),
        )
        .unwrap();
    assert_eq!(outcome.inserted, 0);
    assert_eq!(outcome.skipped, 1);
}

#[test]
fn revoking_a_device_keeps_what_it_wrote_and_always_asks_for_the_passphrase() {
    let laptop = Device::new();
    let phone = second_device(&laptop);
    let mut laptop_session = laptop.session();
    let id = {
        let mut session = phone.session();
        phone.create(&mut session, "Correo", &[("password", "uno")])
    };
    exchange(&phone, &laptop);
    laptop_session.vault_mut().reindex().unwrap();

    // gpg-agent has the passphrase, and the person dismisses the prompt.
    let script = laptop.home.path().join("pinentry.sh");
    let answering = std::fs::read_to_string(&script).unwrap();
    let revoke = || {
        revoke_device(
            &laptop.home.keyring(),
            &mut laptop.store(),
            phone.identity.device_id(),
            &laptop.sync_key(),
        )
    };
    std::fs::write(
        &script,
        "#!/bin/sh\necho OK\nwhile read -r line; do case \"$line\" in \
         GETPIN*) echo 'ERR 83886179 Operation cancelled';; *) echo OK;; esac; done\n",
    )
    .unwrap();
    assert!(revoke().is_err());
    assert!(laptop.store().statements().unwrap().revocations.is_empty());

    std::fs::write(&script, answering).unwrap();
    revoke().unwrap();
    laptop_session.vault_mut().reindex().unwrap();
    let opened = laptop_session.vault().open_item(id).unwrap();
    assert_eq!(text(&opened.content, "password"), "uno");
    let written_here = laptop
        .store()
        .index()
        .unwrap()
        .versions
        .iter()
        .filter(|meta| meta.author == laptop.identity.device_id())
        .count();
    assert_eq!(written_here, 1, "signed again by the laptop");
}

#[test]
fn an_item_another_device_deleted_is_restored_as_a_new_one() {
    let laptop = Device::new();
    let phone = second_device(&laptop);
    let mut session = laptop.session();
    let id = laptop.create(&mut session, "Correo", &[("password", "uno")]);
    let mut other = phone.session();
    exchange(&laptop, &phone);
    other.vault_mut().reindex().unwrap();
    other.vault_mut().remove_item(id, 0).unwrap();
    exchange(&phone, &laptop);
    session.vault_mut().reindex().unwrap();
    assert!(session.vault().open_item(id).is_err());

    let deleted = session.vault().deleted_elsewhere().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].title, "Correo");
    assert_eq!(
        &deleted[0].deleted_by,
        phone.identity.device_id().as_bytes()
    );
    let restored = session
        .vault_mut()
        .restore_deleted(deleted[0].version)
        .unwrap();

    assert_ne!(restored.id, id);
    let opened = session.vault().open_item(restored.id).unwrap();
    assert_eq!(text(&opened.content, "password"), "uno");
    assert!(session.vault().deleted_elsewhere().unwrap().is_empty());
}

#[test]
fn folders_nest_rename_and_hand_their_contents_to_the_parent() {
    let device = Device::new();
    let mut session = device.session();
    session
        .vault_mut()
        .set_default_recipients(Some(device.recipients()))
        .unwrap();
    let appearance =
        || FolderAppearance::new("folder".to_owned(), "transparent".to_owned()).unwrap();
    let parent = session
        .vault_mut()
        .create_folder(NewFolder {
            name: "Trabajo".to_owned(),
            parent: None,
            appearance: appearance(),
            default_recipients: None,
        })
        .unwrap()
        .id;
    let child = session
        .vault_mut()
        .create_folder(NewFolder {
            name: "Clientes".to_owned(),
            parent: Some(parent),
            appearance: appearance(),
            default_recipients: None,
        })
        .unwrap()
        .id;
    let id = device.create(&mut session, "Correo", &[("password", "uno")]);
    session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).folder(Some(child)))
        .unwrap();
    session
        .vault_mut()
        .update_folder(FolderEdit::new(child).name("Cuentas"))
        .unwrap();
    assert!(matches!(
        session.vault_mut().move_folder(parent, Some(child), None),
        Err(VaultError::FolderCycle)
    ));

    session
        .vault_mut()
        .remove_folder(child, FolderContents::Reparent)
        .unwrap();
    let item = session.vault().open_item(id).unwrap();
    assert_eq!(item.meta.state.folder, Some(parent));
    assert_eq!(session.vault().list_folders().unwrap().len(), 1);
}

#[test]
fn another_device_with_the_key_reads_what_it_receives() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    let id = first.create(&mut session, "Correo", &[("password", "uno")]);

    let mut other = second.session();
    let trust_free = other.vault().list_items().unwrap();
    assert!(trust_free.is_empty());
    exchange(&first, &second);
    assert_eq!(other.vault_mut().reindex().unwrap(), 1);

    let item = other.vault().open_item(id).unwrap();
    assert_eq!(item.meta.state.title, "Correo");
    assert_eq!(text(&item.content, "password"), "uno");
}

#[test]
fn an_item_for_a_key_nobody_accepted_waits_until_the_person_accepts_it() {
    let first = Device::new();
    let stranger = Device::new();
    let mut session = first.session();
    let id = first.create(&mut session, "Correo", &[("password", "uno")]);
    let mut other = stranger.session();
    exchange(&first, &stranger);
    assert!(other.vault().opaque_items().unwrap().is_empty());
    assert_eq!(stranger.store().object_count().unwrap(), 0);

    let public = first.home.keyring().public_key_armored(&first.key).unwrap();
    stranger.home.keyring().import(public.as_bytes()).unwrap();
    let trust = KeyringTrust::new(stranger.home.keyring(), vec![first.sync_key()]);
    let mut store = stranger.store();
    let news = first
        .store()
        .statements()
        .unwrap()
        .verified_news(&store.statements().unwrap(), &trust)
        .unwrap();
    store.add_statements(&news).unwrap();
    let authority = Authority::new(&store.statements().unwrap(), &trust).unwrap();
    assert_eq!(store.reconsider(&authority).unwrap().inserted, 1);

    // Still sealed: the secret key is not here.
    assert_eq!(other.vault_mut().reindex().unwrap(), 0);
    assert!(other.vault().list_items().unwrap().is_empty());
    let opaque = other.vault().opaque_items().unwrap();
    assert_eq!(opaque.len(), 1);
    assert_eq!(opaque[0].id, id);
}

#[test]
fn diverging_edits_become_a_conflict_the_person_settles_field_by_field() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    let id = first.create(
        &mut session,
        "Correo",
        &[("username", "ada"), ("password", "uno")],
    );
    let mut other = second.session();
    exchange(&first, &second);
    other.vault_mut().reindex().unwrap();

    session
        .vault_mut()
        .update_item(
            ItemEdit::new(id, 0)
                .content(first.content("login", &[("username", "ada"), ("password", "aqui")])),
        )
        .unwrap();
    other
        .vault_mut()
        .update_item(
            ItemEdit::new(id, 0)
                .title("Renombrado")
                .content(first.content("login", &[("username", "ada"), ("password", "alla")])),
        )
        .unwrap();
    exchange(&second, &first);
    session.vault_mut().reindex().unwrap();

    let conflict = session
        .vault()
        .open_conflict(id)
        .unwrap()
        .expect("conflict");
    let password = conflict
        .differences
        .iter()
        .find(|difference| matches!(&difference.target, DiffTarget::Field(field) if field.as_str() == "password"))
        .expect("the password differs");
    assert!(
        password.suggested.is_none(),
        "a concealed conflict is never preselected"
    );

    let refused = session
        .vault_mut()
        .resolve_conflict(&conflict, &HashMap::new());
    assert!(matches!(refused, Err(VaultError::ConflictUnresolved)));

    let choices = HashMap::from([(password.target.clone(), Side::Theirs)]);
    let merged = session
        .vault_mut()
        .resolve_conflict(&conflict, &choices)
        .unwrap();
    assert!(!merged.conflicted);
    assert_eq!(
        merged.state.title, "Renombrado",
        "a one-sided change is taken"
    );
    let item = session.vault().open_item(id).unwrap();
    assert_eq!(text(&item.content, "password"), "alla");
    assert_eq!(session.vault().item_heads(id).unwrap().len(), 1);
    assert!(session.vault().open_conflict(id).unwrap().is_none());
}

#[test]
fn only_fillable_logins_are_offered_and_read_at_that_revision() {
    let device = Device::new();
    let mut session = device.session();
    let login = device.create(
        &mut session,
        "Correo",
        &[
            ("username", "ada"),
            ("password", "uno"),
            ("urls", "https://example.org"),
        ],
    );
    device.create(&mut session, "Nota", &[("body", "texto")]);
    let trashed = device.create(
        &mut session,
        "Vieja",
        &[("password", "dos"), ("urls", "https://a.example")],
    );
    session
        .vault_mut()
        .update_item(ItemEdit::new(trashed, 0).trashed(true))
        .unwrap();

    let offered = candidates(session.vault()).unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].id, login);
    let values = credentials(session.vault(), &offered[0]).unwrap();
    assert_eq!(values.username.unwrap().as_str(), "ada");
    assert_eq!(values.password.unwrap().as_str(), "uno");
    assert_eq!(values.urls[0].as_str(), "https://example.org");

    session
        .vault_mut()
        .update_item(ItemEdit::new(login, 0).favorite(true))
        .unwrap();
    assert!(credentials(session.vault(), &offered[0]).is_err());
}

#[test]
fn search_lists_titles_and_only_loads_what_a_template_indexes() {
    let device = Device::new();
    let mut session = device.session();
    device.create(
        &mut session,
        "Correo",
        &[("username", "ada"), ("password", "uno")],
    );
    let items = session.vault().list_items().unwrap();
    let records = catalog_records(&items, session.templates());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].public_fields, vec!["Correo".to_owned()]);
    assert!(records[0].private_eligible);
}

#[test]
fn a_wifi_item_offers_its_qr_and_a_login_does_not() {
    let device = Device::new();
    let wifi = device.content(
        "wifi",
        &[
            ("ssid", "Casa"),
            ("security", "wpa"),
            ("password", "clave-larga"),
        ],
    );
    let template = device.templates.template("wifi").unwrap();
    let payload = qr_payload(template, &wifi).unwrap().unwrap();
    assert!(payload.as_str().starts_with("WIFI:"));
    let login = device.templates.template("login").unwrap();
    assert!(
        qr_payload(login, &device.content("login", &[]))
            .unwrap()
            .is_none()
    );
}

#[test]
fn locking_forgets_the_passphrase_of_keys_set_to_forget() {
    let device = Device::new();
    let mut session = device.session();
    let key = KeyFingerprint::parse(device.key.as_ref()).unwrap();
    let mut settings = session.vault().settings_of(&key).unwrap();
    settings.forget_on_lock = true;
    session.vault_mut().set_key_settings(settings).unwrap();
    session.lock().unwrap();
    let session = device.session();
    assert!(session.vault().settings_of(&key).unwrap().forget_on_lock);
}

fn titles(session: &VaultSession) -> Vec<String> {
    session
        .vault()
        .list_items()
        .unwrap()
        .into_iter()
        .map(|meta| meta.state.title)
        .collect()
}

/// Every byte of the vault on disk, its journal included.
fn stored_bytes(device: &Device) -> Vec<u8> {
    std::fs::read_dir(device.files.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("vault.sqlite"))
        .flat_map(|path| std::fs::read(path).unwrap())
        .collect()
}

fn holds(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|window| window == text.as_bytes())
}

fn sql(device: &Device) -> rusqlite::Connection {
    rusqlite::Connection::open(device.path()).unwrap()
}

#[test]
fn the_index_reopens_the_list_without_opening_any_version() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(
        &mut session,
        "Correo",
        &[
            ("username", "ada"),
            ("password", "uno"),
            ("urls", "https://mail.example.org/in?token=secreto"),
        ],
    );
    session
        .vault_mut()
        .create_folder(NewFolder {
            name: "Trabajo".into(),
            parent: None,
            appearance: FolderAppearance::default(),
            default_recipients: None,
        })
        .unwrap();
    session.vault_mut().reindex().unwrap();
    let meta = session.vault().item_meta(id).unwrap();
    summary_of(session.vault(), &meta).unwrap();
    session.lock().unwrap();

    let mut session = device.session();
    assert!(titles(&session).is_empty(), "nothing is listed before");
    assert_eq!(session.vault_mut().reindex().unwrap(), 0);
    assert_eq!(titles(&session), ["Correo"]);
    assert_eq!(session.vault().list_folders().unwrap()[0].name, "Trabajo");
    let summary = session.vault().summary(meta.head).unwrap();
    assert_eq!(summary.user.as_deref(), Some("ada"));
    assert_eq!(summary.domains, ["mail.example.org"]);
    assert!(summary.password && !summary.totp);
}

#[test]
fn names_are_never_in_clear_on_disk() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(
        &mut session,
        "TituloSecreto",
        &[
            ("username", "usuariosecreto"),
            ("password", "ClaveSecreta"),
            ("urls", "https://dominio-secreto.example"),
        ],
    );
    session
        .vault_mut()
        .create_folder(NewFolder {
            name: "CarpetaSecreta".into(),
            parent: None,
            appearance: FolderAppearance::default(),
            default_recipients: None,
        })
        .unwrap();
    session.vault_mut().reindex().unwrap();
    let meta = session.vault().item_meta(id).unwrap();
    summary_of(session.vault(), &meta).unwrap();
    session.vault_mut().save_index().unwrap();
    let bytes = stored_bytes(&device);
    for text in [
        "TituloSecreto",
        "usuariosecreto",
        "ClaveSecreta",
        "dominio-secreto",
        "CarpetaSecreta",
    ] {
        assert!(!holds(&bytes, text), "{text} is on disk");
    }

    // The index names what the list shows, never the password.
    let index = device
        .home
        .keyring()
        .decrypt(
            &session
                .vault()
                .stored_index(&KeyFingerprint::parse(device.key.as_ref()).unwrap())
                .unwrap()
                .unwrap(),
            kryptopass_openpgp::Unlock::Ask,
            1024 * 1024,
        )
        .unwrap();
    assert!(holds(index.as_slice(), "TituloSecreto"));
    assert!(!holds(index.as_slice(), "ClaveSecreta"));
}

#[test]
fn a_damaged_or_foreign_index_is_rebuilt() {
    let device = Device::new();
    let mut session = device.session();
    device.create(&mut session, "Correo", &[("password", "uno")]);
    session.lock().unwrap();
    let key = KeyFingerprint::parse(device.key.as_ref()).unwrap();
    let forged = device
        .home
        .keyring()
        .encrypt(
            b"{\"format\":99}",
            std::slice::from_ref(&device.key),
            1024 * 1024,
        )
        .unwrap();
    for message in [b"not OpenPGP".to_vec(), forged] {
        sql(&device)
            .execute(
                "UPDATE sealed_index SET message = ?1 WHERE fingerprint = ?2",
                rusqlite::params![message, key.as_str()],
            )
            .unwrap();
        let mut session = device.session();
        assert_eq!(session.vault_mut().reindex().unwrap(), 1);
        assert_eq!(titles(&session), ["Correo"]);
        session.lock().unwrap();
        let mut session = device.session();
        assert_eq!(session.vault_mut().reindex().unwrap(), 0, "it was saved");
    }
}

#[test]
fn an_index_that_is_behind_only_opens_what_it_lacks() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    first.create(&mut session, "Uno", &[("password", "uno")]);
    let mut other = second.session();
    exchange(&first, &second);
    assert_eq!(other.vault_mut().reindex().unwrap(), 1);
    other.lock().unwrap();

    // Received while locked.
    first.create(&mut session, "Dos", &[("password", "dos")]);
    exchange(&first, &second);
    let mut other = second.session();
    let revision = |session: &VaultSession, title: &str| {
        session
            .vault()
            .list_items()
            .unwrap()
            .into_iter()
            .find(|meta| meta.state.title == title)
            .unwrap()
            .revision
    };
    assert_eq!(other.vault_mut().reindex().unwrap(), 1);
    assert_eq!(titles(&other), ["Dos", "Uno"]);
    let before = revision(&other, "Uno");

    // Losing the index costs time, not changes: no item becomes stale.
    sql(&second)
        .execute("DELETE FROM sealed_index", [])
        .unwrap();
    let mut other = second.session();
    assert_eq!(other.vault_mut().reindex().unwrap(), 2);
    assert_eq!(revision(&other, "Uno"), before);
}

#[test]
fn a_closed_index_takes_no_names_and_opens_nothing() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    first.create(&mut session, "Correo", &[("password", "uno")]);
    let index = Arc::new(OpenIndex::closed());
    let mut other = VaultSession::open_shared(
        second.path(),
        second.home.keyring(),
        Arc::clone(&second.templates),
        Arc::clone(&second.identity),
        Arc::clone(&index),
    )
    .unwrap();
    exchange(&first, &second);
    assert_eq!(other.vault_mut().reindex().unwrap(), 0);
    assert!(titles(&other).is_empty());
    index.open();
    assert_eq!(other.vault_mut().reindex().unwrap(), 1);
    // Another connection to the vault sees them at once.
    let shared = other.background().unwrap();
    assert_eq!(shared.list_items().unwrap().len(), 1);
    index.close();
    assert!(shared.list_items().unwrap().is_empty());
    assert!(!shared.is_empty().unwrap());
}

#[test]
fn the_index_of_a_key_never_names_items_of_another() {
    let device = Device::new();
    let work = device.home.create("Ada (work) <ada@work.example>");
    let work = KeyFingerprint::parse(work.as_ref()).unwrap();
    let personal = KeyFingerprint::parse(device.key.as_ref()).unwrap();
    let mut session = device.session();
    device.create(&mut session, "Personal", &[("password", "uno")]);
    for (title, keys) in [
        ("Trabajo", vec![work.clone()]),
        ("Compartido", vec![work.clone(), personal.clone()]),
    ] {
        session
            .vault_mut()
            .create_item(NewItem {
                folder: None,
                title: title.into(),
                content: device.content("login", &[("password", "dos")]),
                recipients: Recipients::Explicit(RecipientSet::new(keys).unwrap()),
                icon: IconChoice::Automatic,
                link: None,
            })
            .unwrap();
    }
    session.vault_mut().reindex().unwrap();
    let read = |key: &KeyFingerprint| {
        let message = session.vault().stored_index(key).unwrap().unwrap();
        device
            .home
            .keyring()
            .decrypt(&message, kryptopass_openpgp::Unlock::Ask, 1024 * 1024)
            .unwrap()
    };
    let (own, other) = (read(&personal), read(&work));
    assert!(holds(own.as_slice(), "Personal") && holds(own.as_slice(), "Compartido"));
    assert!(!holds(own.as_slice(), "Trabajo"));
    assert!(holds(other.as_slice(), "Trabajo") && holds(other.as_slice(), "Compartido"));
    assert!(!holds(other.as_slice(), "Personal"));
}

#[test]
fn a_locked_key_only_hides_what_is_its_own() {
    let device = Device::new();
    // Another passphrase: gpg-agent tries the last one it used on every key.
    let pinentry = device.home.path().join("pinentry.sh");
    let script = std::fs::read_to_string(&pinentry).unwrap();
    std::fs::write(
        &pinentry,
        script.replace(support::PASSPHRASE, "another long passphrase"),
    )
    .unwrap();
    let work_key = device.home.create("Ada (work) <ada@work.example>");
    let work = KeyFingerprint::parse(work_key.as_ref()).unwrap();
    let mut session = device.session();
    for (title, keys) in [
        ("Trabajo", RecipientSet::new(vec![work.clone()]).unwrap()),
        ("Personal", device.recipients()),
    ] {
        session
            .vault_mut()
            .create_item(NewItem {
                folder: None,
                title: title.into(),
                content: device.content("login", &[("password", "uno")]),
                recipients: Recipients::Explicit(keys),
                icon: IconChoice::Automatic,
                link: None,
            })
            .unwrap();
    }
    session.vault_mut().reindex().unwrap();
    // One more for the open key that its stored index lacks, after the locked one's.
    session.vault_mut().save_index().unwrap();
    let stored = session.vault().stored_index(&work).unwrap();
    drop(session);
    let mut late = device.session();
    device.create(&mut late, "Tarde", &[("password", "dos")]);
    drop(late);

    let personal = device.home.keyring();
    let session = device.session();
    std::fs::write(&pinentry, script).unwrap();
    // The open key's passphrase is cached; the other's is not.
    let own = KeyFingerprint::parse(device.key.as_ref()).unwrap();
    let message = session.vault().stored_index(&own).unwrap().unwrap();
    personal
        .decrypt(&message, kryptopass_openpgp::Unlock::Ask, 1024 * 1024)
        .unwrap();
    kryptopass_keystate::KeyCache::open(personal.home())
        .unwrap()
        .forget(&personal.keygrips(&work_key).unwrap())
        .unwrap();
    let mut background = session.background().unwrap();
    let report = background.reindex_report().unwrap();
    assert_eq!(report.indexed, 1);
    assert_eq!(report.waiting_for, Some(work.clone()));
    let listed: Vec<_> = background
        .list_items()
        .unwrap()
        .into_iter()
        .map(|meta| meta.state.title)
        .collect();
    assert_eq!(listed, ["Personal", "Tarde"]);
    // What could not be read was not replaced.
    assert_eq!(background.stored_index(&work).unwrap(), stored);
}

#[test]
fn a_deleted_item_leaves_the_stored_index() {
    let device = Device::new();
    let mut session = device.session();
    let id = device.create(&mut session, "Correo", &[("password", "uno")]);
    session.vault_mut().reindex().unwrap();
    session.vault_mut().remove_item(id, 0).unwrap();
    session.vault_mut().save_index().unwrap();
    let message = session
        .vault()
        .stored_index(&KeyFingerprint::parse(device.key.as_ref()).unwrap())
        .unwrap()
        .unwrap();
    let index = device
        .home
        .keyring()
        .decrypt(&message, kryptopass_openpgp::Unlock::Ask, 1024 * 1024)
        .unwrap();
    assert!(!holds(index.as_slice(), "Correo"));
}

#[test]
fn a_backup_holding_only_the_signed_objects_lists_its_names_once_opened() {
    let phone = Device::new();
    let mut session = phone.session();
    let mut folder = |name: &str, parent| {
        session
            .vault_mut()
            .create_folder(NewFolder {
                name: name.into(),
                parent,
                appearance: FolderAppearance::default(),
                default_recipients: None,
            })
            .unwrap()
            .id
    };
    let parent = folder("Trabajo", None);
    let child = folder("Clientes", Some(parent));
    let id = phone.create(&mut session, "Correo", &[("password", "uno")]);
    session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).folder(Some(child)).favorite(true))
        .unwrap();
    drop(session);

    // As Android writes it: the signed objects, without anything derived.
    let desktop = second_device(&phone);
    phone.store().export_copy(&desktop.path()).unwrap();
    let connection = sql(&desktop);
    connection
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             DELETE FROM items;
             DELETE FROM item_links;
             DELETE FROM folders;
             DELETE FROM item_index;
             DELETE FROM folder_index;
             DELETE FROM sealed_index;
             DELETE FROM entry_icon_assets;
             DELETE FROM key_settings;",
        )
        .unwrap();
    drop(connection);

    // A restore validates the file first, then the vault is opened.
    drop(desktop.store());
    let mut session = desktop.session();
    assert!(session.vault_mut().reindex().unwrap() > 0);
    assert_eq!(titles(&session), ["Correo"]);
    let meta = session.vault().item_meta(id).unwrap();
    assert_eq!(meta.state.folder, Some(child));
    assert!(meta.state.favorite);
    assert_eq!(
        text(&session.vault().open_item(id).unwrap().content, "password"),
        "uno"
    );
    let folders = session.vault().list_folders().unwrap();
    let listed = |id| folders.iter().find(|folder| folder.id == id).unwrap();
    assert_eq!(folders.len(), 2);
    assert_eq!(listed(parent).name, "Trabajo");
    assert_eq!(listed(child).name, "Clientes");
    assert_eq!(listed(child).parent_id, Some(parent));
    drop(session);

    // And the rebuilt index was saved: reopening opens no version.
    let mut session = desktop.session();
    assert_eq!(session.vault_mut().reindex().unwrap(), 0);
    assert_eq!(titles(&session), ["Correo"]);
}

#[test]
fn a_store_of_another_version_is_refused_and_left_unchanged() {
    let device = Device::new();
    let mut session = device.session();
    device.create(&mut session, "Correo", &[("password", "uno")]);
    drop(session);
    let connection = sql(&device);
    connection
        .execute_batch("PRAGMA user_version = 3; PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(connection);
    let before = std::fs::read(device.path()).unwrap();

    assert!(SqliteStore::open_existing(device.path(), Arc::clone(&device.identity)).is_err());
    assert!(
        VaultSession::open(
            device.path(),
            device.home.keyring(),
            Arc::clone(&device.templates),
            Arc::clone(&device.identity),
        )
        .is_err()
    );
    assert_eq!(std::fs::read(device.path()).unwrap(), before);
}

fn add_folder(session: &mut VaultSession, name: &str, parent: Option<FolderId>) -> FolderId {
    session
        .vault_mut()
        .create_folder(NewFolder {
            name: name.to_owned(),
            parent,
            appearance: FolderAppearance::default(),
            default_recipients: None,
        })
        .unwrap()
        .id
}

/// Makes new folders of `session` readable only with `key`.
fn seal_folders_to(session: &mut VaultSession, key: &Fingerprint) {
    let key = KeyFingerprint::parse(key.as_ref()).unwrap();
    session
        .vault_mut()
        .set_default_recipients(Some(RecipientSet::new(vec![key]).unwrap()))
        .unwrap();
}

#[test]
fn a_folder_whose_newest_version_is_still_sealed_keeps_its_history() {
    use kryptopass_core::vault::Store as _;
    let first = Device::new();
    let second = second_device(&first);
    drop(second.session());
    let mut session = first.session();
    let folder = add_folder(&mut session, "Trabajo", None);
    let id = first.create(&mut session, "Correo", &[("password", "uno")]);
    session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).folder(Some(folder)))
        .unwrap();
    session
        .vault_mut()
        .update_folder(FolderEdit::new(folder).name("Oficina"))
        .unwrap();
    exchange(&first, &second);

    // The first version is indexed in one batch, the second one in a later one.
    let mut store = second.store();
    let stored = store.object_count().unwrap();
    let oldest = store
        .unindexed()
        .unwrap()
        .into_iter()
        .find(|version| matches!(version.record, SealedRecord::Folder(_)))
        .unwrap();
    store
        .commit(Change::IndexFolders(vec![IndexedFolder {
            id: oldest.id,
            folder,
            state: OpenedFolder {
                name: "Trabajo".to_owned(),
                parent: None,
                appearance: FolderAppearance::default(),
                default_recipients: None,
            },
        }]))
        .unwrap();
    assert_eq!(store.object_count().unwrap(), stored);

    let mut other = second.session();
    other.vault_mut().reindex().unwrap();
    let folders = other.vault().list_folders().unwrap();
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].name, "Oficina");
    assert_eq!(
        other.vault().item_meta(id).unwrap().state.folder,
        Some(folder)
    );
}

#[test]
fn an_edit_begun_before_a_received_change_is_refused() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    let id = first.create(&mut session, "Correo", &[("password", "uno")]);
    let mut other = second.session();
    exchange(&first, &second);
    other.vault_mut().reindex().unwrap();
    // Someone opens it here, at this revision, and starts typing.
    let opened = other.vault().open_item(id).unwrap().meta.revision;

    session
        .vault_mut()
        .update_item(ItemEdit::new(id, 0).content(first.content("login", &[("password", "dos")])))
        .unwrap();
    exchange(&first, &second);
    // Until it is indexed it is neither shown as it was nor as unknown content.
    assert!(other.vault().list_items().unwrap().is_empty());
    assert_eq!(other.vault().opaque_items().unwrap().len(), 1);
    other.vault_mut().reindex().unwrap();
    assert!(other.vault().opaque_items().unwrap().is_empty());

    let saved = other.vault_mut().update_item(
        ItemEdit::new(id, opened).content(second.content("login", &[("password", "tres")])),
    );
    assert!(matches!(saved, Err(VaultError::StaleRevision)));
    let item = other.vault().open_item(id).unwrap();
    assert!(item.meta.revision > opened);
    assert_eq!(text(&item.content, "password"), "dos");
}

#[test]
fn an_item_is_deleted_while_the_one_linked_to_it_waits_to_be_read() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    let gone = first.create(&mut session, "Correo", &[("password", "uno")]);
    let kept = first.create(&mut session, "Clave", &[("password", "uno")]);
    let mut other = second.session();
    exchange(&first, &second);
    other.vault_mut().reindex().unwrap();
    other
        .vault_mut()
        .update_item(ItemEdit::new(gone, 0).link(Some(kept)))
        .unwrap();
    exchange(&second, &first);
    session.vault_mut().reindex().unwrap();

    let revision = session.vault().item_meta(kept).unwrap().revision;
    session
        .vault_mut()
        .update_item(ItemEdit::new(kept, revision).title("Clave nueva"))
        .unwrap();
    let revision = session.vault().item_meta(gone).unwrap().revision;
    session.vault_mut().remove_item(gone, revision).unwrap();
    exchange(&first, &second);

    other.vault_mut().reindex().unwrap();
    assert_eq!(titles(&other), ["Clave nueva"]);
    assert!(other.vault().list_links().unwrap().is_empty());
}

#[test]
fn an_edit_keeps_the_folder_and_the_picture_this_device_does_not_have() {
    let first = Device::new();
    let second = second_device(&first);
    drop(second.session());
    let work = first.home.create("Ada (work) <ada@work.example>");
    let mut session = first.session();
    seal_folders_to(&mut session, &work);
    let folder = add_folder(&mut session, "Trabajo", None);
    let picture = EntryIconAsset {
        id: uuid::Uuid::new_v4(),
        png: vec![
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1,
            8, 6, 0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 11, 73, 68, 65, 84, 120, 156, 99, 96, 0, 2,
            0, 0, 5, 0, 1, 122, 94, 171, 63, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
        ],
    };
    let icon = Some(EntryIcon::Image {
        asset_id: picture.id,
    });
    let id = first.create(&mut session, "Correo", &[("password", "uno")]);
    session
        .vault_mut()
        .update_item(
            ItemEdit::new(id, 0)
                .folder(Some(folder))
                .icon(IconChoice::Image(picture)),
        )
        .unwrap();
    exchange(&first, &second);

    let mut other = second.session();
    other.vault_mut().reindex().unwrap();
    // The saved index remembers them too.
    drop(other);
    let mut other = second.session();
    other.vault_mut().reindex().unwrap();
    let meta = other.vault().item_meta(id).unwrap();
    assert_eq!(meta.state.folder, None, "it shows at the root");
    // As the editor saves: always with the folder it showed.
    other
        .vault_mut()
        .update_item(
            ItemEdit::new(id, meta.revision)
                .folder(None)
                .content(second.content("login", &[("password", "dos")])),
        )
        .unwrap();
    let revision = other.vault().item_meta(id).unwrap().revision;
    other
        .vault_mut()
        .update_item(ItemEdit::new(id, revision).favorite(true))
        .unwrap();
    exchange(&second, &first);

    session.vault_mut().reindex().unwrap();
    let meta = session.vault().item_meta(id).unwrap();
    assert!(meta.state.favorite);
    assert_eq!(meta.state.folder, Some(folder));
    assert_eq!(meta.state.icon, icon);
}

#[test]
fn renaming_a_folder_keeps_the_parent_this_device_does_not_have() {
    let first = Device::new();
    let second = second_device(&first);
    drop(second.session());
    let work = first.home.create("Ada (work) <ada@work.example>");
    let mut session = first.session();
    seal_folders_to(&mut session, &work);
    let parent = add_folder(&mut session, "Trabajo", None);
    seal_folders_to(&mut session, &first.key);
    let child = add_folder(&mut session, "Clientes", Some(parent));
    exchange(&first, &second);

    let mut other = second.session();
    other.vault_mut().reindex().unwrap();
    let renamed = other
        .vault_mut()
        .update_folder(FolderEdit::new(child).name("Cuentas"))
        .unwrap();
    assert_eq!(renamed.parent_id, None, "it shows at the root");
    exchange(&second, &first);

    session.vault_mut().reindex().unwrap();
    let folders = session.vault().list_folders().unwrap();
    let folder = folders.iter().find(|folder| folder.id == child).unwrap();
    assert_eq!(folder.name, "Cuentas");
    assert_eq!(folder.parent_id, Some(parent));
}

#[test]
fn folders_that_swap_places_elsewhere_swap_here_whatever_their_ids() {
    let first = Device::new();
    let second = second_device(&first);
    let mut session = first.session();
    // One pair in each order of ids.
    let mut pairs = Vec::new();
    for ascending in [true, false] {
        let mut ids = [
            add_folder(&mut session, "Una", None),
            add_folder(&mut session, "Otra", None),
        ];
        ids.sort_by_key(|id| id.0);
        if !ascending {
            ids.reverse();
        }
        let [outer, inner] = ids;
        session
            .vault_mut()
            .move_folder(inner, Some(outer), None)
            .unwrap();
        pairs.push((outer, inner));
    }
    let mut other = second.session();
    exchange(&first, &second);
    other.vault_mut().reindex().unwrap();

    for (outer, inner) in &pairs {
        let vault = session.vault_mut();
        vault.move_folder(*inner, None, None).unwrap();
        vault.move_folder(*outer, Some(*inner), None).unwrap();
    }
    exchange(&first, &second);
    other.vault_mut().reindex().unwrap();
    let folders = other.vault().list_folders().unwrap();
    let parent = |id: FolderId| {
        folders
            .iter()
            .find(|folder| folder.id == id)
            .unwrap()
            .parent_id
    };
    for (outer, inner) in pairs {
        assert_eq!(parent(inner), None);
        assert_eq!(parent(outer), Some(inner));
    }
}

#[test]
fn an_imported_login_without_a_current_password_keeps_everything_else() {
    let device = Device::new();
    let secret = |value: &str| SensitiveText::from(value.to_owned());
    let entry = Entry {
        title: secret("Correo"),
        folder: None,
        content: EntryContent::Login(LoginEntry {
            username: secret("ada"),
            notes: secret("solo con passkey"),
            password_history: vec![secret("vieja"), secret("menos vieja")],
            ..LoginEntry::default()
        }),
        favorite: false,
        trashed: false,
        created_at: None,
        modified_at: None,
        additional_fields: Vec::new(),
    };
    let entries = ImportedEntries::new(
        Vec::new(),
        vec![entry],
        Vec::new(),
        1,
        1,
        &ImportLimits::default(),
    )
    .unwrap();
    let prepared = prepare_import(entries, &device.templates, "es").unwrap();
    assert_eq!(prepared.adaptations.rejected, 0);
    let [item] = prepared.batch.items.as_slice() else {
        panic!("the login was left out");
    };
    let values: Vec<_> = item
        .content
        .custom()
        .iter()
        .map(|field| (field.value.as_str().to_owned(), field.concealed))
        .collect();
    for expected in [
        ("ada", false),
        ("solo con passkey", false),
        ("vieja", true),
        ("menos vieja", true),
    ] {
        assert!(
            values.contains(&(expected.0.to_owned(), expected.1)),
            "missing {expected:?}"
        );
    }
}

#[test]
fn an_import_leaves_nothing_to_open_for_the_list() {
    let device = Device::new();
    let mut session = device.session();
    let login = |user: &str, previous: Vec<ItemContent>| ImportItem {
        folder: None,
        title: "Correo".into(),
        content: device.content(
            "login",
            &[
                ("username", user),
                ("password", "uno"),
                ("urls", " https://mail.example.org/in?token=secreto "),
            ],
        ),
        previous_contents: previous,
        favorite: false,
        trashed: false,
        written_millis: None,
    };
    let old = device.content("login", &[("username", "antes"), ("password", "cero")]);
    let batch = ImportBatch {
        folders: Vec::new(),
        items: vec![login("ada", Vec::new()), login("bea", vec![old])],
    };
    let recipients = Recipients::Explicit(device.recipients());
    let receipt = store_import(session.vault_mut(), batch, recipients, None).unwrap();
    for (id, user) in receipt.items.iter().zip(["ada", "bea"]) {
        let meta = session.vault().item_meta(*id).unwrap();
        let kept = session.vault().summary(meta.head).unwrap();
        assert_eq!(kept.user.as_deref(), Some(user));
        assert_eq!(kept.domains, ["mail.example.org"]);
        assert!(kept.password && !kept.totp);
    }
}

#[test]
fn a_password_changed_while_removing_someone_is_never_encrypted_to_them() {
    let device = Device::new();
    let bob = device.home.create("Bob <bob@example.org>");
    let bob = KeyFingerprint::parse(bob.as_ref()).unwrap();
    let mut session = device.session();
    let id = device.create(&mut session, "Correo", &[("password", "uno")]);
    let mut shared = device.recipients().as_slice().to_vec();
    shared.push(bob.clone());
    session
        .vault_mut()
        .change_recipients(id, 0, RecipientSet::new(shared).unwrap())
        .unwrap();

    let saved = session
        .vault_mut()
        .update_item(
            ItemEdit::new(id, 1)
                .content(device.content("login", &[("password", "dos")]))
                .recipients(device.recipients()),
        )
        .unwrap();
    assert_eq!(saved.revision, 2, "one save is one version");
    assert_eq!(saved.state.recipients, device.recipients());
    let history = session.vault().item_history(id).unwrap();
    assert_eq!(history.len(), 3);
    for version in history {
        let item = session.vault().open_version(id, version.id).unwrap();
        let readable = version.recipients.as_slice().contains(&bob);
        assert!(!(readable && text(&item.content, "password") == "dos"));
    }

    // Someone without a usable key refuses the whole save, content included.
    let unknown = KeyFingerprint::parse(&"A".repeat(40)).unwrap();
    let refused = session.vault_mut().update_item(
        ItemEdit::new(id, 2)
            .content(device.content("login", &[("password", "tres")]))
            .recipients(RecipientSet::new(vec![unknown]).unwrap()),
    );
    assert!(refused.is_err());
    let item = session.vault().open_item(id).unwrap();
    assert_eq!(item.meta.revision, 2);
    assert_eq!(text(&item.content, "password"), "dos");
}
