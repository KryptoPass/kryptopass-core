//! What Sync needs from storage, and the rules every store applies.
//!
//! A store keeps versions, deletion marks and blobs, and remembers which
//! records it exchanged with each peer, the device certificates and the
//! objects set aside. It has no Sync logic of its own: [`crate::verify_batch`]
//! checks what needs no stored data and [`crate::plan_apply`] decides, against
//! what is stored, what a batch adds. A store runs `plan_apply` inside the
//! transaction that writes its result, so the decision and the write see the
//! same data.

use crate::model::{Deletion, Digest, Fingerprint, Head, Id, RecordKind, SyncError, Version};
use crate::trust::{Authority, Statements};
use crate::wire::Batch;
use kryptopass_identity::DeviceId;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A stored version without its state or blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMeta {
    pub record_kind: RecordKind,
    pub record_id: Id,
    pub version_id: Id,
    pub author: DeviceId,
    pub hash: Digest,
    pub parents: Vec<Id>,
    pub recipients: Vec<Fingerprint>,
    /// Content hash first, then attachments.
    pub blobs: Vec<Digest>,
}

/// A stored deletion mark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletionMeta {
    pub record_kind: RecordKind,
    pub record_id: Id,
    pub author: DeviceId,
    pub hash: Digest,
    pub recipients: Vec<Fingerprint>,
}

/// Everything a store holds, without payloads, as of one moment.
#[derive(Clone, Debug, Default)]
pub struct Index {
    pub versions: Vec<VersionMeta>,
    pub deletions: Vec<DeletionMeta>,
}

/// What applying a batch did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// Versions and deletion marks stored for the first time.
    pub inserted: usize,
    /// Objects already stored, or versions of records already deleted.
    pub skipped: usize,
    /// Objects kept out of the graph for lack of proof or permission.
    pub set_aside: usize,
    /// How many of `inserted` are deletion marks.
    pub deletions: usize,
    /// Versions the deletion marks took out.
    pub removed: usize,
}

/// Storage for Sync. Every method sees one consistent state.
pub trait SyncStore {
    /// Every stored version and deletion mark.
    fn index(&self) -> Result<Index, SyncError>;

    /// How many versions and deletion marks are stored.
    fn object_count(&self) -> Result<usize, SyncError>;

    /// How many of them are deletion marks.
    fn deletion_count(&self) -> Result<usize, SyncError>;

    fn version(&self, id: &Id) -> Result<Option<Version>, SyncError>;

    /// The deletion mark of a record, if it was deleted.
    fn deletion(&self, record: &Id) -> Result<Option<Deletion>, SyncError>;

    fn blob(&self, hash: &Digest) -> Result<Option<Vec<u8>>, SyncError>;

    /// Records exchanged with `peer` before. They keep going to it whatever
    /// their recipients, so it learns when it loses access.
    fn shared_records(&self, peer: &DeviceId) -> Result<BTreeSet<Id>, SyncError>;

    /// Every certificate and revocation stored, all verified.
    fn statements(&self) -> Result<Statements, SyncError>;

    /// Stores statements already verified. A certificate or revocation of the
    /// same device and key that is stored stays as it is.
    fn add_statements(&mut self, news: &Statements) -> Result<(), SyncError>;

    /// Whether the object with this hash was set aside.
    fn is_set_aside(&self, hash: &Digest) -> Result<bool, SyncError>;

    /// Applies a batch verified with [`crate::verify_batch`] in one
    /// transaction: runs [`crate::plan_apply`] inside it, deletes what each new
    /// deletion mark deletes, stores the new versions and the blobs they need,
    /// keeps the rest aside, and records what the plan says was exchanged as
    /// shared with `peer`. Nothing persists on error.
    fn apply(
        &mut self,
        batch: Batch,
        peer: &DeviceId,
        authority: &Authority,
    ) -> Result<ApplyOutcome, SyncError>;

    /// Decides again everything set aside, after `authority` changed.
    fn reconsider(&mut self, authority: &Authority) -> Result<ApplyOutcome, SyncError>;

    /// Records that `records` were sent to `peer`.
    fn mark_shared(&mut self, peer: &DeviceId, records: &[Id]) -> Result<(), SyncError>;
}

/// What one peer may receive from an index: records whose head is encrypted
/// to one of `keys`, or that were shared with it before, with all their
/// versions; and deletion marks routed the same way.
pub struct Routed {
    pub heads: Vec<Head>,
    pub versions: BTreeMap<Id, VersionMeta>,
    /// Version ids in topological order, parents first.
    pub order: Vec<Id>,
}

pub fn route(
    index: Index,
    keys: &[Fingerprint],
    shared: &BTreeSet<Id>,
) -> Result<Routed, SyncError> {
    let to_peer = |recipients: &[Fingerprint], record: &Id| {
        shared.contains(record) || recipients.iter().any(|key| keys.contains(key))
    };
    let parents: HashSet<Id> = index
        .versions
        .iter()
        .flat_map(|meta| meta.parents.iter().copied())
        .collect();
    let routed_records: HashSet<Id> = index
        .versions
        .iter()
        .filter(|meta| !parents.contains(&meta.version_id))
        .filter(|meta| to_peer(&meta.recipients, &meta.record_id))
        .map(|meta| meta.record_id)
        .collect();

    let mut heads = Vec::new();
    for deletion in &index.deletions {
        if to_peer(&deletion.recipients, &deletion.record_id) {
            heads.push(Head {
                record_kind: deletion.record_kind,
                record_id: deletion.record_id,
                version_id: None,
                object_hash: deletion.hash,
            });
        }
    }
    let mut versions = BTreeMap::new();
    for meta in index.versions {
        if !routed_records.contains(&meta.record_id) {
            continue;
        }
        if !parents.contains(&meta.version_id) {
            heads.push(Head {
                record_kind: meta.record_kind,
                record_id: meta.record_id,
                version_id: Some(meta.version_id),
                object_hash: meta.hash,
            });
        }
        if versions.insert(meta.version_id, meta).is_some() {
            return Err(SyncError::InvalidStore);
        }
    }
    heads.sort_by_key(|head| (head.record_id, head.version_id));
    let order = topological_order(&versions)?;
    Ok(Routed {
        heads,
        versions,
        order,
    })
}

/// Version ids with every parent before its children. A parent outside
/// `versions` is the store's inconsistency, and so is a cycle.
pub fn topological_order(versions: &BTreeMap<Id, VersionMeta>) -> Result<Vec<Id>, SyncError> {
    let mut pending: HashMap<Id, usize> = HashMap::with_capacity(versions.len());
    let mut children: HashMap<Id, Vec<Id>> = HashMap::new();
    for (id, meta) in versions {
        for parent in &meta.parents {
            let parent_meta = versions.get(parent).ok_or(SyncError::InvalidStore)?;
            if parent_meta.record_id != meta.record_id {
                return Err(SyncError::InvalidStore);
            }
            children.entry(*parent).or_default().push(*id);
        }
        pending.insert(*id, meta.parents.len());
    }
    let mut ready: Vec<Id> = pending
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(id, _)| *id)
        .collect();
    ready.sort_unstable_by(|a, b| b.cmp(a));
    let mut order = Vec::with_capacity(versions.len());
    while let Some(id) = ready.pop() {
        order.push(id);
        let mut released = Vec::new();
        for child in children.get(&id).into_iter().flatten() {
            let count = pending.get_mut(child).ok_or(SyncError::InvalidStore)?;
            *count -= 1;
            if *count == 0 {
                released.push(*child);
            }
        }
        ready.extend(released);
        ready.sort_unstable_by(|a, b| b.cmp(a));
    }
    if order.len() == versions.len() {
        Ok(order)
    } else {
        Err(SyncError::Cycle)
    }
}

/// Leaves out what a peer would only set aside: versions of a revoked device
/// that no other device's version descends from, and its deletion marks.
pub fn vouched(index: Index, authority: &Authority) -> Result<Index, SyncError> {
    let versions: BTreeMap<Id, VersionMeta> = index
        .versions
        .into_iter()
        .map(|meta| (meta.version_id, meta))
        .collect();
    let mut kept = HashSet::new();
    for id in topological_order(&versions)?.iter().rev() {
        let meta = versions.get(id).ok_or(SyncError::InvalidStore)?;
        if kept.contains(id) || !authority.is_revoked(&meta.author) {
            kept.insert(*id);
            kept.extend(meta.parents.iter().copied());
        }
    }
    Ok(Index {
        versions: versions
            .into_values()
            .filter(|meta| kept.contains(&meta.version_id))
            .collect(),
        deletions: index
            .deletions
            .into_iter()
            .filter(|mark| !authority.is_revoked(&mark.author))
            .collect(),
    })
}
