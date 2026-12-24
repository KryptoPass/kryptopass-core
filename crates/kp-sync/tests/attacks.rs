//! What a paired device must not manage to do: change, delete or obtain what no
//! OpenPGP key gave it, and what must still work for the honest ones.

#![allow(clippy::expect_used, reason = "fixture setup in a test")]

mod support;

use kryptopass_identity::DeviceIdentity;
use kryptopass_sync::{Batch, Certificate, SyncError, SyncStore, Version};
use rusqlite::Connection;
use std::sync::Arc;
use support::{
    Lab, Node, authority, batch, certificate, deletion, key, lab, learn, receive, revocation,
    round, seed, version,
};

fn stranger() -> DeviceIdentity {
    DeviceIdentity::from_seed_material(&[0x70; 32], &[0x71; 32])
}

/// B holds record 1, version 1, written by itself for key e1.
fn victim(name: &str) -> (Lab, Version) {
    let mut lab = lab(name);
    let owner = Arc::clone(&lab.b.identity);
    let own = version(&owner, 1, 1, &[], &[0xe1]);
    seed(&mut lab.b, vec![own.clone()], &[&owner]);
    (lab, own.0)
}

fn deletions(marks: Vec<kryptopass_sync::Deletion>) -> Batch {
    Batch {
        deletions: marks,
        ..Batch::default()
    }
}

fn reasons(node: &Node) -> Vec<i64> {
    query(node, "SELECT reason FROM set_aside ORDER BY position")
}

fn query(node: &Node, sql: &str) -> Vec<i64> {
    let connection = Connection::open(&node.path).expect("open file");
    let mut statement = connection.prepare(sql).expect("prepare");
    statement
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
}

fn has(node: &Node, id: u8) -> bool {
    node.store.version(&[id; 16]).expect("read").is_some()
}

#[test]
fn an_invented_author_changes_nothing() {
    let (mut lab, own) = victim("invented");
    let peer = Arc::clone(&lab.a.identity);
    let (mut forged, content) = version(&stranger(), 1, 2, &[&own], &[0xe1]);
    forged.signature = [0; 64];

    let outcome = receive(&mut lab.b, batch(vec![(forged, content)]), &peer).expect("receive");

    assert_eq!((outcome.inserted, outcome.set_aside), (0, 1));
    assert!(!has(&lab.b, 2));
    assert_eq!(reasons(&lab.b), [1]);
}

#[test]
fn an_invented_author_deletes_nothing() {
    let (mut lab, _) = victim("invented-deletion");
    let peer = Arc::clone(&lab.a.identity);
    let mut forged = deletion(&stranger(), 1, &[0xe1]);
    forged.signature = [0; 64];

    let outcome = receive(&mut lab.b, deletions(vec![forged]), &peer).expect("receive");

    assert_eq!((outcome.inserted, outcome.set_aside), (0, 1));
    assert!(has(&lab.b, 1));
    assert!(lab.b.store.deletion(&[1; 16]).expect("read").is_none());
}

#[test]
fn a_forged_object_never_makes_a_record_shared() {
    let mut lab = lab("not-shared");
    let owner = Arc::clone(&lab.b.identity);
    let peer = Arc::clone(&lab.a.identity);
    let private = version(&owner, 1, 1, &[], &[0xe2]);
    seed(&mut lab.b, vec![private.clone()], &[&owner]);
    let bait = version(&stranger(), 1, 2, &[&private.0], &[0xe1]);
    receive(&mut lab.b, batch(vec![bait]), &peer).expect("receive");
    receive(
        &mut lab.b,
        deletions(vec![deletion(&stranger(), 1, &[0xe1])]),
        &peer,
    )
    .expect("receive");

    let shared = lab.b.store.shared_records(&peer.device_id());
    assert!(shared.expect("read").is_empty());
    round(&lab, &[0xe1], &[0xe1]);
    assert!(!has(&lab.a, 1), "a record of another key stays here");
}

#[test]
fn another_key_gives_no_permission() {
    let (mut lab, own) = victim("other-key");
    let attacker = stranger();
    lab.b.keys.known.insert(key(0xe9));
    learn(&mut lab.b, vec![certificate(&attacker, 0xe9)], Vec::new());

    let change = version(&attacker, 1, 2, &[&own], &[0xe1, 0xe9]);
    let start = version(&attacker, 2, 3, &[], &[0xe1, 0xe9]);
    receive(&mut lab.b, batch(vec![change, start]), &attacker).expect("receive");
    receive(
        &mut lab.b,
        deletions(vec![deletion(&attacker, 1, &[0xe9])]),
        &attacker,
    )
    .expect("receive");

    assert!(has(&lab.b, 1) && !has(&lab.b, 2) && !has(&lab.b, 3));
    // no-permission, key-not-accepted, no-permission
    assert_eq!(reasons(&lab.b), [3, 2, 3]);
}

#[test]
fn a_certificate_the_key_did_not_sign_is_ignored() {
    let (mut lab, own) = victim("false-certificate");
    let attacker = stranger();
    let forged = Certificate {
        signature: vec![0; 64],
        ..certificate(&attacker, 0xe1)
    };
    let borrowed = Certificate {
        device: attacker.public_identity(),
        ..certificate(&lab.a.identity, 0xe1)
    };
    learn(&mut lab.b, vec![forged, borrowed], Vec::new());

    let change = version(&attacker, 1, 2, &[&own], &[0xe1]);
    receive(&mut lab.b, batch(vec![change]), &attacker).expect("receive");

    assert_eq!(reasons(&lab.b), [1]);
}

#[test]
fn a_false_signature_of_a_known_author_rejects_the_batch() {
    let (mut lab, own) = victim("false-signature");
    let peer = Arc::clone(&lab.a.identity);
    let owner = Arc::clone(&lab.b.identity);
    let (mut forged, content) = version(&owner, 1, 2, &[&own], &[0xe1]);
    forged.signature = [7; 64];

    let result = receive(&mut lab.b, batch(vec![(forged, content)]), &peer);

    assert!(result.is_err());
    assert!(reasons(&lab.b).is_empty());
}

#[test]
fn a_parent_is_named_with_its_hash() {
    let (mut lab, own) = victim("parent-hash");
    let peer = Arc::clone(&lab.a.identity);
    learn(&mut lab.b, vec![certificate(&peer, 0xe1)], Vec::new());
    let mut other = own;
    other.state = vec![9; 32];

    let change = version(&peer, 1, 2, &[&other], &[0xe1]);
    let result = receive(&mut lab.b, batch(vec![change]), &peer);

    assert_eq!(result.map(|_| ()), Err(SyncError::Collision));
}

#[test]
fn a_record_has_one_first_version() {
    let (mut lab, _) = victim("second-root");
    let peer = Arc::clone(&lab.a.identity);
    learn(&mut lab.b, vec![certificate(&peer, 0xe1)], Vec::new());

    let again = version(&peer, 1, 2, &[], &[0xe1]);
    receive(&mut lab.b, batch(vec![again]), &peer).expect("receive");
    let twice = vec![
        version(&peer, 2, 3, &[], &[0xe1]),
        version(&peer, 2, 4, &[], &[0xe1]),
    ];
    let outcome = receive(&mut lab.b, batch(twice), &peer).expect("receive");

    assert!(!has(&lab.b, 2));
    assert_eq!((outcome.inserted, outcome.set_aside), (1, 1));
}

#[test]
fn a_peer_without_a_certificate_gets_and_changes_nothing() {
    let mut lab = lab("uncertified-peer");
    let owner = Arc::clone(&lab.b.identity);
    let peer = Arc::clone(&lab.a.identity);
    seed(
        &mut lab.b,
        vec![version(&owner, 1, 1, &[], &[0xe1])],
        &[&owner],
    );
    seed(
        &mut lab.a,
        vec![version(&peer, 2, 2, &[], &[0xe1])],
        &[&peer],
    );
    // B lacks the key that certifies A, as when A made it up.
    lab.b.keys.known.clear();

    round(&lab, &[0xe1], &[0xe1]);

    assert!(!has(&lab.a, 1));
    assert!(!has(&lab.b, 2));
}

#[test]
fn a_change_travels_through_a_third_device() {
    let mut lab = lab("third");
    let third = stranger();
    let change = version(&third, 1, 1, &[], &[0xe1]);
    learn(&mut lab.a, vec![certificate(&third, 0xe1)], Vec::new());
    receive(&mut lab.a, batch(vec![change]), &third).expect("receive");

    round(&lab, &[0xe1], &[0xe1]);

    assert!(has(&lab.b, 1), "its certificate came with it");
    assert!(reasons(&lab.b).is_empty());
}

#[test]
fn what_waited_is_applied_once_it_is_proven() {
    let (mut lab, own) = victim("reconsider");
    let third = stranger();
    let peer = Arc::clone(&lab.a.identity);
    let change = version(&third, 1, 2, &[&own], &[0xe1]);
    let next = version(&third, 1, 3, &[&change.0], &[0xe1]);
    receive(&mut lab.b, batch(vec![change]), &peer).expect("receive");
    receive(&mut lab.b, batch(vec![next]), &peer).expect("receive");
    assert_eq!(reasons(&lab.b).len(), 2);

    learn(&mut lab.b, vec![certificate(&third, 0xe1)], Vec::new());
    let known = authority(&lab.b);
    let outcome = lab.b.store.reconsider(&known).expect("reconsider");

    assert_eq!(outcome.inserted, 2);
    assert!(has(&lab.b, 2) && has(&lab.b, 3));
    assert!(reasons(&lab.b).is_empty());
}

#[test]
fn a_forgery_that_waited_is_dropped_when_its_author_is_known() {
    let (mut lab, own) = victim("reconsider-forgery");
    let third = stranger();
    let peer = Arc::clone(&lab.a.identity);
    let (mut forged, content) = version(&third, 1, 2, &[&own], &[0xe1]);
    forged.signature = [0; 64];
    receive(&mut lab.b, batch(vec![(forged, content)]), &peer).expect("receive");

    learn(&mut lab.b, vec![certificate(&third, 0xe1)], Vec::new());
    let known = authority(&lab.b);
    lab.b.store.reconsider(&known).expect("reconsider");

    assert!(!has(&lab.b, 2));
    assert!(reasons(&lab.b).is_empty());
}

#[test]
fn a_revoked_device_writes_nothing_new_whatever_date_it_puts() {
    let (mut lab, own) = victim("revoked");
    let stolen = stranger();
    learn(&mut lab.b, vec![certificate(&stolen, 0xe1)], Vec::new());
    lab.b
        .store
        .revoke_device(&revocation(&stolen, 0xe1))
        .expect("revoke");

    let backdated = version(&stolen, 1, 2, &[&own], &[0xe1]);
    receive(&mut lab.b, batch(vec![backdated]), &stolen).expect("receive");
    receive(
        &mut lab.b,
        deletions(vec![deletion(&stolen, 1, &[0xe1])]),
        &stolen,
    )
    .expect("receive");

    assert!(has(&lab.b, 1) && !has(&lab.b, 2));
    assert_eq!(reasons(&lab.b), [4, 4]);
}

#[test]
fn what_a_revoked_device_wrote_before_still_reaches_the_others() {
    let mut lab = lab("endorsed");
    let stolen = stranger();
    learn(&mut lab.a, vec![certificate(&stolen, 0xe1)], Vec::new());
    let first = version(&stolen, 1, 1, &[], &[0xe1]);
    let second = version(&stolen, 1, 2, &[&first.0], &[0xe1]);
    receive(&mut lab.a, batch(vec![first, second]), &stolen).expect("receive");
    lab.a
        .store
        .revoke_device(&revocation(&stolen, 0xe1))
        .expect("revoke");

    round(&lab, &[0xe1], &[0xe1]);

    assert!(has(&lab.b, 1) && has(&lab.b, 2));
    assert_eq!(lab.b.store.object_count().expect("count"), 3);
    assert!(reasons(&lab.b).is_empty());
    let known = lab.b.store.statements().expect("statements");
    assert_eq!(known.revocations.len(), 1, "the revocation came too");
}

#[test]
fn what_another_device_deletes_can_be_recovered() {
    let (mut lab, _) = victim("recoverable");
    let peer = Arc::clone(&lab.a.identity);
    learn(&mut lab.b, vec![certificate(&peer, 0xe1)], Vec::new());

    receive(
        &mut lab.b,
        deletions(vec![deletion(&peer, 1, &[0xe1])]),
        &peer,
    )
    .expect("receive");

    assert!(!has(&lab.b, 1));
    assert_eq!(query(&lab.b, "SELECT COUNT(*) FROM recoverable"), [1]);

    let copy = lab.b.path.with_extension("copy");
    lab.b.store.export_copy(&copy).expect("copy");
    lab.b.path = copy;
    assert_eq!(query(&lab.b, "SELECT COUNT(*) FROM recoverable"), [0]);
}
