//! Two devices with real stores, and OpenPGP keys that only sign here.

#![allow(clippy::expect_used, reason = "fixture setup in a test")]
#![allow(dead_code, reason = "each test file uses a part")]

use kryptopass_identity::{DeviceId, DeviceIdentity, PublicIdentity};
use kryptopass_store::SqliteStore;
use kryptopass_sync::{
    ApplyOutcome, Authority, Batch, Certificate, Clock, Deletion, DeletionDraft, Fingerprint,
    KeyTrust, Parent, RecordKind, Revocation, Statements, SyncError, SyncSession, SyncStore,
    TrustSource, Version, VersionDraft, blob_hash,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub struct Peers(Vec<PublicIdentity>);

impl TrustSource for Peers {
    fn lookup(&self, device_id: DeviceId) -> Result<Option<PublicIdentity>, SyncError> {
        Ok(self
            .0
            .iter()
            .find(|peer| peer.device_id == device_id)
            .copied())
    }
}

pub struct Node {
    pub identity: Arc<DeviceIdentity>,
    pub path: PathBuf,
    pub store: SqliteStore,
    pub keys: Keys,
}

pub struct Lab {
    directory: PathBuf,
    pub a: Node,
    pub b: Node,
    pub trust: Peers,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

pub fn node(directory: &Path, name: &str, seed: u8) -> Node {
    let identity = Arc::new(DeviceIdentity::from_seed_material(
        &[seed; 32],
        &[seed + 1; 32],
    ));
    let path = directory.join(name);
    let store = SqliteStore::open(&path, Arc::clone(&identity)).expect("open store");
    Node {
        identity,
        path,
        store,
        keys: Keys::default(),
    }
}

pub fn lab(name: &str) -> Lab {
    let directory =
        std::env::temp_dir().join(format!("kp-sync-rounds-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("create directory");
    // The store refuses a directory other accounts can read.
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
        .expect("restrict directory");
    let a = node(&directory, "a.sqlite", 0x10);
    let b = node(&directory, "b.sqlite", 0x20);
    let trust = Peers(vec![
        a.identity.public_identity(),
        b.identity.public_identity(),
    ]);
    let mut lab = Lab {
        directory,
        a,
        b,
        trust,
    };
    for node in [&mut lab.a, &mut lab.b] {
        node.keys = Keys::all();
        let own = [0xe1, 0xe2].map(|fill| certificate(&node.identity, fill));
        learn(node, own.to_vec(), Vec::new());
    }
    lab
}

pub fn key(fill: u8) -> Fingerprint {
    Fingerprint::new(vec![fill; 20]).expect("valid fingerprint")
}

pub fn version(
    author: &DeviceIdentity,
    record: u8,
    id: u8,
    parents: &[&Version],
    keys: &[u8],
) -> (Version, Vec<u8>) {
    let content = format!("sealed content {id}").into_bytes();
    let signed = Version::sign(
        VersionDraft {
            record_kind: RecordKind::Item,
            record_id: [record; 16],
            version_id: [id; 16],
            parents: parents.iter().map(|parent| named(parent)).collect(),
            clock: Clock {
                millis: 1_000 + u64::from(id),
                counter: 0,
            },
            recipients: keys.iter().map(|fill| key(*fill)).collect(),
            state: vec![id; 32],
            content_hash: Some(blob_hash(&content)),
            attachments: Vec::new(),
        },
        author,
    )
    .expect("sign version");
    (signed, content)
}

/// How a child names `version`.
pub fn named(version: &Version) -> Parent {
    Parent {
        version_id: version.version_id,
        object_hash: version.hash().expect("hash"),
    }
}

pub fn deletion(author: &DeviceIdentity, record: u8, keys: &[u8]) -> Deletion {
    Deletion::sign(
        DeletionDraft {
            record_kind: RecordKind::Item,
            record_id: [record; 16],
            clock: Clock {
                millis: 9_000,
                counter: 0,
            },
            recipients: keys.iter().map(|fill| key(*fill)).collect(),
        },
        author,
    )
    .expect("sign deletion")
}

pub fn batch(objects: Vec<(Version, Vec<u8>)>) -> Batch {
    let (versions, blobs) = objects.into_iter().unzip();
    Batch {
        versions,
        blobs,
        ..Batch::default()
    }
}

/// A keyring where a "signature" is a hash with the key's name: enough to tell
/// who signed what, as nobody here forges one but the tests that say so.
#[derive(Clone, Default)]
pub struct Keys {
    pub known: BTreeSet<Fingerprint>,
    pub accepted: BTreeSet<Fingerprint>,
    pub revoked: BTreeSet<Fingerprint>,
}

impl Keys {
    fn all() -> Self {
        let keys = BTreeSet::from([key(0xe1), key(0xe2)]);
        Self {
            known: keys.clone(),
            accepted: keys,
            revoked: BTreeSet::new(),
        }
    }
}

impl KeyTrust for Keys {
    fn verify(
        &self,
        key: &Fingerprint,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, SyncError> {
        Ok(self.known.contains(key) && signature == sign(key, message))
    }

    fn is_revoked(&self, key: &Fingerprint) -> Result<bool, SyncError> {
        Ok(self.revoked.contains(key))
    }

    fn is_accepted(&self, key: &Fingerprint) -> Result<bool, SyncError> {
        Ok(self.accepted.contains(key))
    }
}

fn sign(key: &Fingerprint, message: &[u8]) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(key.as_bytes());
    hash.update(message);
    hash.finalize().to_vec()
}

pub fn certificate(device: &DeviceIdentity, fill: u8) -> Certificate {
    let device = device.public_identity();
    let message = Certificate::message(&device, &key(fill), 1);
    Certificate {
        device,
        key: key(fill),
        created_at_millis: 1,
        signature: sign(&key(fill), &message),
    }
}

pub fn revocation(device: &DeviceIdentity, fill: u8) -> Revocation {
    let device = device.device_id();
    let message = Revocation::message(&device, &key(fill), 2);
    Revocation {
        device,
        key: key(fill),
        created_at_millis: 2,
        signature: sign(&key(fill), &message),
    }
}

/// Stores what a node's keyring verifies, as a session does.
pub fn learn(node: &mut Node, certificates: Vec<Certificate>, revocations: Vec<Revocation>) {
    let known = node.store.statements().expect("statements");
    let news = Statements {
        certificates,
        revocations,
    }
    .verified_news(&known, &node.keys)
    .expect("verify statements");
    node.store.add_statements(&news).expect("store statements");
}

pub fn authority(node: &Node) -> Authority {
    let statements = node.store.statements().expect("statements");
    Authority::new(&statements, &node.keys).expect("authority")
}

/// Hands `batch` to `node` as a session with `peer` does.
pub fn receive(
    node: &mut Node,
    batch: Batch,
    peer: &DeviceIdentity,
) -> Result<ApplyOutcome, SyncError> {
    let authority = authority(node);
    kryptopass_sync::verify_batch(&batch, &authority)?;
    node.store.apply(batch, &peer.device_id(), &authority)
}

/// Stores `objects` as if a third device had sent them, so no peer is marked
/// as shared. Whoever signed them is allowed to.
pub fn seed(node: &mut Node, objects: Vec<(Version, Vec<u8>)>, authors: &[&DeviceIdentity]) {
    let statements = Statements {
        certificates: authors
            .iter()
            .flat_map(|author| [0xe1, 0xe2].map(|fill| certificate(author, fill)))
            .collect(),
        ..Statements::default()
    };
    let authority = Authority::new(&statements, &Keys::all()).expect("authority");
    let expected = objects.len();
    let outcome = node
        .store
        .apply(
            batch(objects),
            &DeviceId::from_bytes([0x99; 32]),
            &authority,
        )
        .expect("seed store");
    assert_eq!(outcome.inserted + outcome.skipped, expected);
}

/// Opens both ends of a session, each on its own handle of its store.
fn open(lab: &Lab, a_keys: &[u8], b_keys: &[u8]) -> (SyncSession, SyncSession) {
    let open = |node: &Node, peer: &Node, keys: &[u8]| {
        SyncSession::new(
            Box::new(
                SqliteStore::open_existing(&node.path, Arc::clone(&node.identity)).expect("open"),
            ),
            Box::new(lab.trust.clone()),
            Box::new(node.keys.clone()),
            node.identity.device_id(),
            peer.identity.public_identity(),
            keys.iter().map(|fill| key(*fill)).collect(),
            Instant::now(),
        )
        .expect("start session")
    };
    (open(&lab.a, &lab.b, a_keys), open(&lab.b, &lab.a, b_keys))
}

/// Both ends of a session that keeps running rounds.
pub fn live(lab: &Lab, keys: &[u8]) -> (SyncSession, SyncSession) {
    let (mut first, mut second) = open(lab, keys, keys);
    first.enable_continuous_rounds().expect("continuous");
    second.enable_continuous_rounds().expect("continuous");
    (first, second)
}

/// Runs one round to completion, handing each message to the other side.
pub fn round(lab: &Lab, a_keys: &[u8], b_keys: &[u8]) {
    let (mut first, mut second) = open(lab, a_keys, b_keys);
    settle(&mut first, &mut second, Instant::now());
}

/// Hands messages over until neither side has more to say.
pub fn settle(first: &mut SyncSession, second: &mut SyncSession, now: Instant) {
    for _ in 0..10_000 {
        let mut moved = false;
        while let Some(message) = first.poll_output(now).expect("first output") {
            let (kind, payload) = message.into_message();
            second
                .handle_message(kind, payload, now)
                .expect("second accepts");
            moved = true;
        }
        while let Some(message) = second.poll_output(now).expect("second output") {
            let (kind, payload) = message.into_message();
            first
                .handle_message(kind, payload, now)
                .expect("first accepts");
            moved = true;
        }
        if !moved {
            return;
        }
    }
    panic!("the round did not settle");
}
