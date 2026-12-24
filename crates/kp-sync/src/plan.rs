//! What a received batch adds to a store: the rules of `docs/sync/contrato.md`,
//! §4.3, against what is stored and what was set aside before.
//!
//! Every object ends applied, skipped or set aside. Only malformed input is an
//! error, and only when it is in the batch: an object that waits since an
//! earlier batch never makes this one fail.

use crate::model::{Deletion, Digest, Fingerprint, Id, Parent, SyncError, Version, blob_hash};
use crate::trust::{Authority, Permission, Reason};
use crate::wire::Batch;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Reads [`plan_apply`] needs, made inside the store's write transaction.
pub trait StoreView {
    /// The record and hash of a stored version.
    fn version_meta(&self, id: &Id) -> Result<Option<(Id, Digest)>, SyncError>;

    /// The keys a stored version is encrypted to.
    fn recipients(&self, version: &Id) -> Result<Vec<Fingerprint>, SyncError>;

    /// The stored versions of a record without children; none if it is unknown.
    fn heads(&self, record: &Id) -> Result<Vec<Id>, SyncError>;

    /// The hash of a record's deletion mark, if it was deleted.
    fn deletion_hash(&self, record: &Id) -> Result<Option<Digest>, SyncError>;

    fn has_blob(&self, hash: &Digest) -> Result<bool, SyncError>;
}

/// An object kept out of the graph: a batch with that object and the blobs that
/// came with it.
pub struct SetAside {
    /// The hash of the object.
    pub hash: Digest,
    pub object: Batch,
    pub reason: Reason,
}

/// What a batch adds to a store.
#[derive(Default)]
pub struct ApplyPlan {
    /// New deletion marks; each deletes its record's versions first.
    pub deletions: Vec<Deletion>,
    /// New versions, parents first.
    pub versions: Vec<Version>,
    /// Blobs of the new versions not stored yet, by hash.
    pub blobs: BTreeMap<Digest, Vec<u8>>,
    /// Objects already stored or versions of deleted records.
    pub skipped: usize,
    /// Objects of the batch to keep out of the graph.
    pub set_aside: Vec<SetAside>,
    /// Objects that waited and no longer do.
    pub released: Vec<Digest>,
    /// Objects that still wait, for another reason.
    pub still_waiting: Vec<(Digest, Reason)>,
    /// Records of the batch the peer proved to hold with permission. Nothing
    /// else may count as shared with it.
    pub exchanged: BTreeSet<Id>,
}

/// Checks a received batch without touching storage: fields, the signature of
/// every object whose author some key certified, that no id repeats, and that
/// every blob matches a hash a version names. The signature of an uncertified
/// author cannot be checked; [`plan_apply`] sets its objects aside.
pub fn verify_batch(batch: &Batch, authority: &Authority) -> Result<(), SyncError> {
    let mut records = HashSet::new();
    for deletion in &batch.deletions {
        match authority.identity(&deletion.author) {
            Some(author) => deletion.verify(author)?,
            None => deletion.validate()?,
        }
        if !records.insert(deletion.record_id) {
            return Err(SyncError::Collision);
        }
    }
    let mut versions = HashSet::new();
    let mut named = HashSet::new();
    for version in &batch.versions {
        match authority.identity(&version.author) {
            Some(author) => version.verify(author)?,
            None => version.validate()?,
        }
        if !versions.insert(version.version_id) || records.contains(&version.record_id) {
            return Err(SyncError::Collision);
        }
        named.extend(version.blobs().copied());
    }
    let mut blobs = HashSet::new();
    for blob in &batch.blobs {
        let hash = blob_hash(blob);
        if !named.contains(&hash) || !blobs.insert(hash) {
            return Err(SyncError::MissingBlob);
        }
    }
    Ok(())
}

/// Decides what a verified batch adds to the store `view` reads, together with
/// what `waiting` holds for the same records.
///
/// A version of a deleted record is skipped, never stored: deleting for good
/// means an old or offline edit cannot bring the record back. Parents must be
/// stored, waiting or earlier in the batch, from the same record, with the
/// hash the version names. An id stored with different signed bytes is a
/// collision and rejects the batch.
pub fn plan_apply(
    view: &dyn StoreView,
    authority: &Authority,
    batch: Batch,
    waiting: Vec<SetAside>,
) -> Result<ApplyPlan, SyncError> {
    let mut planner = Planner {
        view,
        authority,
        plan: ApplyPlan::default(),
        offered: HashMap::new(),
        versions: Vec::new(),
        by_hash: HashMap::new(),
        deleted: HashSet::new(),
        roots: HashMap::new(),
    };
    planner.run(batch, waiting)?;
    Ok(planner.plan)
}

/// A version being decided.
struct Candidate {
    version: Version,
    hash: Digest,
    /// In this batch, not only waiting since another one.
    fresh: bool,
    /// Why it waits, if it did.
    waited: Option<Reason>,
    verdict: Option<Permission>,
}

struct PendingDeletion {
    deletion: Deletion,
    hash: Digest,
    waited: Option<Reason>,
}

struct Planner<'a> {
    view: &'a dyn StoreView,
    authority: &'a Authority,
    plan: ApplyPlan,
    offered: HashMap<Digest, Vec<u8>>,
    versions: Vec<Candidate>,
    by_hash: HashMap<Digest, usize>,
    deleted: HashSet<Id>,
    /// The first version accepted for each record new here.
    roots: HashMap<Id, Digest>,
}

impl Planner<'_> {
    fn run(&mut self, batch: Batch, waiting: Vec<SetAside>) -> Result<(), SyncError> {
        let mut marks = Vec::new();
        for deletion in batch.deletions {
            marks.push(PendingDeletion {
                hash: deletion.hash()?,
                deletion,
                waited: None,
            });
        }
        self.offer(batch.blobs);
        for version in batch.versions {
            self.add(version, None)?;
        }
        for object in waiting {
            self.add_waiting(object, &mut marks)?;
        }

        let mut unknown = Vec::new();
        for mark in marks {
            if let Some(stored) = self.view.deletion_hash(&mark.deletion.record_id)? {
                // Two devices deleting the same record sign different marks;
                // the record is deleted either way.
                if stored == mark.hash && mark.waited.is_none() {
                    self.plan.exchanged.insert(mark.deletion.record_id);
                }
                self.drop_mark(&mark);
                continue;
            }
            let heads = self.view.heads(&mark.deletion.record_id)?;
            if heads.is_empty() {
                unknown.push(mark);
                continue;
            }
            let mut recipients = Vec::with_capacity(heads.len());
            for head in &heads {
                recipients.push(self.view.recipients(head)?);
            }
            self.decide_mark(mark, &recipients)?;
        }

        for index in self.parents_first() {
            self.judge(index)?;
        }
        for mark in unknown {
            let heads = self.accepted_heads(&mark.deletion.record_id);
            if heads.is_empty() {
                let reason = if self.authority.identity(&mark.deletion.author).is_none() {
                    Reason::AuthorUncertified
                } else {
                    Reason::RecordUnknown
                };
                self.keep_mark(mark, reason);
            } else {
                self.decide_mark(mark, &heads)?;
            }
        }
        self.finish()
    }

    fn offer(&mut self, blobs: Vec<Vec<u8>>) {
        for blob in blobs {
            self.offered.entry(blob_hash(&blob)).or_insert(blob);
        }
    }

    fn add(&mut self, version: Version, waited: Option<Reason>) -> Result<(), SyncError> {
        let hash = version.hash()?;
        if let Some(index) = self.by_hash.get(&hash) {
            // It waits, and came again in this batch.
            self.versions[*index].waited = self.versions[*index].waited.or(waited);
            return Ok(());
        }
        self.by_hash.insert(hash, self.versions.len());
        self.versions.push(Candidate {
            version,
            hash,
            fresh: waited.is_none(),
            waited,
            verdict: None,
        });
        Ok(())
    }

    /// Adds what waited, unless its author is known by now and did not sign it.
    fn add_waiting(
        &mut self,
        waiting: SetAside,
        marks: &mut Vec<PendingDeletion>,
    ) -> Result<(), SyncError> {
        let SetAside {
            hash,
            object,
            reason,
        } = waiting;
        if verify_batch(&object, self.authority).is_err() {
            tracing::warn!(reason = "bad_signature", "Sync object set aside dropped");
            self.plan.released.push(hash);
            return Ok(());
        }
        self.offer(object.blobs);
        for version in object.versions {
            self.add(version, Some(reason))?;
        }
        for deletion in object.deletions {
            match marks.iter_mut().find(|mark| mark.hash == hash) {
                Some(mark) => mark.waited = Some(reason),
                None => marks.push(PendingDeletion {
                    deletion,
                    hash,
                    waited: Some(reason),
                }),
            }
        }
        Ok(())
    }

    /// Candidates with every parent that is also a candidate before them. A
    /// cycle is impossible: a version signs the hashes of its parents.
    fn parents_first(&self) -> Vec<usize> {
        let mut order = Vec::with_capacity(self.versions.len());
        let mut done = vec![false; self.versions.len()];
        for start in 0..self.versions.len() {
            let mut stack = vec![start];
            while let Some(index) = stack.last().copied() {
                if done[index] {
                    stack.pop();
                    continue;
                }
                let before = stack.len();
                stack.extend(
                    self.versions[index]
                        .version
                        .parents
                        .iter()
                        .filter_map(|parent| self.by_hash.get(&parent.object_hash).copied())
                        .filter(|parent| !done[*parent]),
                );
                if stack.len() == before {
                    done[index] = true;
                    order.push(index);
                    stack.pop();
                }
            }
        }
        order
    }

    fn judge(&mut self, index: usize) -> Result<(), SyncError> {
        let candidate = &self.versions[index];
        let (record, hash, fresh) = (candidate.version.record_id, candidate.hash, candidate.fresh);
        if self.deleted.contains(&record) || self.view.deletion_hash(&record)?.is_some() {
            self.skip(index);
            return Ok(());
        }
        if let Some((stored_record, stored)) =
            self.view.version_meta(&candidate.version.version_id)?
        {
            if stored_record != record || stored != hash {
                return self.malformed(index, SyncError::Collision);
            }
            if fresh {
                self.plan.exchanged.insert(record);
            }
            self.skip(index);
            return Ok(());
        }
        let version_id = candidate.version.version_id;
        if self.versions.iter().any(|other| {
            other.hash != hash
                && other.version.version_id == version_id
                && other.verdict == Some(Permission::Granted)
        }) {
            return self.malformed(index, SyncError::Collision);
        }

        let verdict = match self.permission(index) {
            Ok(verdict) => verdict,
            Err(error) => return self.malformed(index, error),
        };
        let needed: Vec<Digest> = self.versions[index].version.blobs().copied().collect();
        for blob in needed {
            if !self.offered.contains_key(&blob) && !self.view.has_blob(&blob)? {
                return self.malformed(index, SyncError::MissingBlob);
            }
        }
        self.versions[index].verdict = Some(verdict);
        if verdict == Permission::Granted {
            self.vouch(index);
        }
        Ok(())
    }

    /// What the author of a version may do, given what it is based on.
    fn permission(&self, index: usize) -> Result<Permission, SyncError> {
        let version = &self.versions[index].version;
        if version.parents.is_empty() {
            if !self.view.heads(&version.record_id)?.is_empty() {
                return Ok(Permission::Refused(Reason::NoPermission));
            }
            return Ok(self
                .authority
                .may_start(&version.author, &version.recipients));
        }
        let mut verdict = Permission::Granted;
        for parent in &version.parents {
            let (record, recipients, parent_verdict) = self.parent(parent)?;
            if record != version.record_id {
                return Err(SyncError::CrossRecordParent);
            }
            if matches!(parent_verdict, Permission::Refused(_)) {
                return Ok(Permission::Refused(
                    match self.authority.identity(&version.author) {
                        Some(_) => Reason::ParentSetAside,
                        None => Reason::AuthorUncertified,
                    },
                ));
            }
            verdict = weakest(
                verdict,
                self.authority.may_write(&version.author, &recipients),
            );
        }
        Ok(verdict)
    }

    /// The record, recipients and verdict of a parent, stored or a candidate.
    fn parent(&self, parent: &Parent) -> Result<(Id, Vec<Fingerprint>, Permission), SyncError> {
        if let Some((record, hash)) = self.view.version_meta(&parent.version_id)? {
            if hash != parent.object_hash {
                return Err(SyncError::Collision);
            }
            let recipients = self.view.recipients(&parent.version_id)?;
            return Ok((record, recipients, Permission::Granted));
        }
        let candidate = self
            .by_hash
            .get(&parent.object_hash)
            .map(|index| &self.versions[*index])
            .filter(|candidate| candidate.version.version_id == parent.version_id)
            .ok_or(SyncError::MissingParent)?;
        Ok((
            candidate.version.record_id,
            candidate.version.recipients.clone(),
            // A malformed one that waited has no verdict: it still waits.
            candidate
                .verdict
                .unwrap_or(Permission::Refused(Reason::ParentSetAside)),
        ))
    }

    /// Accepts the revoked authors' versions `index` descends from: signing it
    /// vouches for them by hash. A record has a single first version.
    fn vouch(&mut self, index: usize) {
        let mut chain = vec![index];
        let mut stack = vec![index];
        while let Some(current) = stack.pop() {
            for parent in &self.versions[current].version.parents {
                if let Some(parent) = self.by_hash.get(&parent.object_hash)
                    && self.versions[*parent].verdict == Some(Permission::Revoked)
                    && !chain.contains(parent)
                {
                    chain.push(*parent);
                    stack.push(*parent);
                }
            }
        }
        for link in &chain {
            let candidate = &self.versions[*link];
            if candidate.version.parents.is_empty() {
                let first = self
                    .roots
                    .entry(candidate.version.record_id)
                    .or_insert(candidate.hash);
                if *first != candidate.hash {
                    self.versions[index].verdict = Some(Permission::Refused(Reason::NoPermission));
                    return;
                }
            }
        }
        for link in chain {
            self.versions[link].verdict = Some(Permission::Granted);
        }
    }

    /// An error if the batch brought it. If it was waiting, it waits on.
    fn malformed(&mut self, index: usize, error: SyncError) -> Result<(), SyncError> {
        if self.versions[index].fresh {
            Err(error)
        } else {
            Ok(())
        }
    }

    fn skip(&mut self, index: usize) {
        let candidate = &self.versions[index];
        if candidate.fresh {
            self.plan.skipped += 1;
        }
        if candidate.waited.is_some() {
            self.plan.released.push(candidate.hash);
        }
        self.by_hash.remove(&candidate.hash);
        self.versions[index].waited = None;
        self.versions[index].fresh = false;
    }

    /// Recipients of the versions accepted for a new record that no other
    /// accepted one is based on.
    fn accepted_heads(&self, record: &Id) -> Vec<Vec<Fingerprint>> {
        let accepted = || {
            self.versions.iter().filter(|candidate| {
                candidate.version.record_id == *record
                    && candidate.verdict == Some(Permission::Granted)
            })
        };
        let based_on: HashSet<Digest> = accepted()
            .flat_map(|candidate| &candidate.version.parents)
            .map(|parent| parent.object_hash)
            .collect();
        accepted()
            .filter(|candidate| !based_on.contains(&candidate.hash))
            .map(|candidate| candidate.version.recipients.clone())
            .collect()
    }

    /// Applies a mark whose author may write for every head of the record.
    fn decide_mark(
        &mut self,
        mark: PendingDeletion,
        heads: &[Vec<Fingerprint>],
    ) -> Result<(), SyncError> {
        let verdict = heads.iter().fold(Permission::Granted, |verdict, head| {
            weakest(
                verdict,
                self.authority.may_write(&mark.deletion.author, head),
            )
        });
        match verdict {
            Permission::Granted => {
                let record = mark.deletion.record_id;
                if !self.deleted.insert(record) {
                    self.drop_mark(&mark);
                    return Ok(());
                }
                if mark.waited.is_some() {
                    self.plan.released.push(mark.hash);
                } else {
                    self.plan.exchanged.insert(record);
                }
                self.plan.deletions.push(mark.deletion);
            }
            Permission::Revoked => self.keep_mark(mark, Reason::AuthorRevoked),
            Permission::Refused(reason) => self.keep_mark(mark, reason),
        }
        Ok(())
    }

    fn drop_mark(&mut self, mark: &PendingDeletion) {
        if mark.waited.is_some() {
            self.plan.released.push(mark.hash);
        } else {
            self.plan.skipped += 1;
        }
    }

    fn keep_mark(&mut self, mark: PendingDeletion, reason: Reason) {
        match mark.waited {
            Some(before) if before == reason => {}
            Some(_) => self.plan.still_waiting.push((mark.hash, reason)),
            None => self.plan.set_aside.push(SetAside {
                hash: mark.hash,
                object: Batch {
                    deletions: vec![mark.deletion],
                    ..Batch::default()
                },
                reason,
            }),
        }
    }

    fn finish(&mut self) -> Result<(), SyncError> {
        let order = self.parents_first();
        for index in order {
            if self
                .deleted
                .contains(&self.versions[index].version.record_id)
            {
                self.skip(index);
                continue;
            }
            let candidate = &self.versions[index];
            // Skipped already.
            if !candidate.fresh && candidate.waited.is_none() {
                continue;
            }
            let reason = match candidate.verdict {
                Some(Permission::Granted) => {
                    for hash in candidate.version.blobs() {
                        if self.plan.blobs.contains_key(hash) || self.view.has_blob(hash)? {
                            continue;
                        }
                        let blob = self.offered.get(hash).ok_or(SyncError::MissingBlob)?;
                        self.plan.blobs.insert(*hash, blob.clone());
                    }
                    if candidate.waited.is_some() {
                        self.plan.released.push(candidate.hash);
                    }
                    if candidate.fresh {
                        self.plan.exchanged.insert(candidate.version.record_id);
                    }
                    self.plan.versions.push(candidate.version.clone());
                    continue;
                }
                Some(Permission::Revoked) => Reason::AuthorRevoked,
                Some(Permission::Refused(reason)) => reason,
                None => continue,
            };
            match candidate.waited {
                Some(before) if before == reason => {}
                Some(_) => self.plan.still_waiting.push((candidate.hash, reason)),
                None => {
                    let blobs = candidate
                        .version
                        .blobs()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .filter_map(|hash| self.offered.get(hash).cloned())
                        .collect();
                    self.plan.set_aside.push(SetAside {
                        hash: candidate.hash,
                        object: Batch {
                            versions: vec![candidate.version.clone()],
                            blobs,
                            ..Batch::default()
                        },
                        reason,
                    });
                }
            }
        }
        Ok(())
    }
}

/// The least of two permissions: refused, then revoked, then granted.
fn weakest(one: Permission, other: Permission) -> Permission {
    match (one, other) {
        (Permission::Refused(reason), _) | (_, Permission::Refused(reason)) => {
            Permission::Refused(reason)
        }
        (Permission::Revoked, _) | (_, Permission::Revoked) => Permission::Revoked,
        _ => Permission::Granted,
    }
}
