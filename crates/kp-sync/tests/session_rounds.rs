//! Whole Sync rounds between two real stores.

#![allow(clippy::expect_used, reason = "fixture setup in a test")]

mod support;

use kryptopass_protocol::proto;
use kryptopass_sync::{Batch, SyncOutbound, SyncSession, SyncSessionError, SyncStore};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::{authority, deletion, lab, live, named, receive, round, seed, settle, version};

#[test]
fn versions_travel_with_their_ancestors_and_blobs_in_both_directions() {
    let mut lab = lab("both");
    let author = Arc::clone(&lab.a.identity);
    let first = version(&author, 1, 1, &[], &[0xe1]);
    let second = version(&author, 1, 2, &[&first.0], &[0xe1]);
    let parent = named(&first.0);
    seed(&mut lab.a, vec![first, second], &[&author]);
    let other = Arc::clone(&lab.b.identity);
    seed(
        &mut lab.b,
        vec![version(&other, 2, 3, &[], &[0xe1])],
        &[&other],
    );

    round(&lab, &[0xe1], &[0xe1]);

    assert_eq!(lab.a.store.object_count().expect("count"), 3);
    assert_eq!(lab.b.store.object_count().expect("count"), 3);
    let received = lab
        .b
        .store
        .version(&[2; 16])
        .expect("read")
        .expect("ancestor arrived");
    assert_eq!(received.parents, vec![parent]);
    let hash = received.content_hash.expect("item content");
    assert!(lab.b.store.blob(&hash).expect("read").is_some());
    received
        .verify(&author.public_identity())
        .expect("arrives byte for byte, signature included");
}

#[test]
fn only_records_of_the_keys_a_peer_syncs_are_offered() {
    let mut lab = lab("routing");
    let author = Arc::clone(&lab.a.identity);
    seed(
        &mut lab.a,
        vec![
            version(&author, 1, 1, &[], &[0xe1]),
            version(&author, 2, 2, &[], &[0xe2]),
        ],
        &[&author],
    );

    round(&lab, &[0xe1], &[0xe1]);

    assert!(lab.b.store.version(&[1; 16]).expect("read").is_some());
    assert!(lab.b.store.version(&[2; 16]).expect("read").is_none());
}

#[test]
fn a_record_keeps_going_to_a_peer_after_leaving_its_keys() {
    let mut lab = lab("access-loss");
    let author = Arc::clone(&lab.a.identity);
    let first = version(&author, 1, 1, &[], &[0xe1]);
    seed(&mut lab.a, vec![first.clone()], &[&author]);
    round(&lab, &[0xe1], &[0xe1]);

    seed(
        &mut lab.a,
        vec![version(&author, 1, 2, &[&first.0], &[0xe2])],
        &[&author],
    );
    round(&lab, &[0xe1], &[0xe1]);

    assert!(
        lab.b.store.version(&[2; 16]).expect("read").is_some(),
        "the peer learns it lost access instead of keeping the old version"
    );
}

#[test]
fn diverging_edits_stay_side_by_side() {
    let mut lab = lab("conflict");
    let author = Arc::clone(&lab.a.identity);
    let other = Arc::clone(&lab.b.identity);
    let base = version(&author, 1, 1, &[], &[0xe1]);
    seed(
        &mut lab.a,
        vec![base.clone(), version(&author, 1, 2, &[&base.0], &[0xe1])],
        &[&author],
    );
    seed(
        &mut lab.b,
        vec![base.clone(), version(&other, 1, 3, &[&base.0], &[0xe1])],
        &[&author, &other],
    );

    round(&lab, &[0xe1], &[0xe1]);

    for store in [&lab.a.store, &lab.b.store] {
        assert!(store.version(&[2; 16]).expect("read").is_some());
        assert!(store.version(&[3; 16]).expect("read").is_some());
    }
}

#[test]
fn a_deletion_mark_removes_everything_and_stops_old_versions() {
    let mut lab = lab("deletion");
    let author = Arc::clone(&lab.a.identity);
    let old = version(&author, 1, 1, &[], &[0xe1]);
    seed(&mut lab.a, vec![old.clone()], &[&author]);
    seed(&mut lab.b, vec![old.clone()], &[&author]);
    receive(
        &mut lab.a,
        Batch {
            deletions: vec![deletion(&author, 1, &[0xe1])],
            ..Batch::default()
        },
        &author,
    )
    .expect("delete");

    round(&lab, &[0xe1], &[0xe1]);

    let hash = old.0.content_hash.expect("item content");
    assert!(lab.b.store.version(&[1; 16]).expect("read").is_none());
    assert!(lab.b.store.deletion(&[1; 16]).expect("read").is_some());
    assert!(lab.b.store.blob(&hash).expect("read").is_none());

    seed(&mut lab.b, vec![old], &[&author]);
    assert!(
        lab.b.store.version(&[1; 16]).expect("read").is_none(),
        "an old version cannot bring it back"
    );
}

#[test]
fn a_deletion_is_sent_even_when_the_count_does_not_move() {
    let mut lab = lab("hidden-deletion");
    let author = Arc::clone(&lab.a.identity);
    seed(
        &mut lab.a,
        vec![version(&author, 1, 1, &[], &[0xe1])],
        &[&author],
    );
    let (mut first, mut second) = live(&lab, &[0xe1]);
    let now = Instant::now();
    settle(&mut first, &mut second, now);
    assert!(!first.has_uncovered_local_changes().expect("compare"));
    assert!(!second.has_uncovered_local_changes().expect("compare"));

    // One version goes and its mark comes: as many objects as before.
    let before = lab.a.store.object_count().expect("count");
    let elsewhere = lab.b.identity.device_id();
    let allowed = authority(&lab.a);
    let batch = Batch {
        deletions: vec![deletion(&author, 1, &[0xe1])],
        ..Batch::default()
    };
    lab.a
        .store
        .apply(batch, &elsewhere, &allowed)
        .expect("delete");
    assert_eq!(lab.a.store.object_count().expect("count"), before);
    assert!(first.has_uncovered_local_changes().expect("compare"));

    assert!(first.request_round());
    settle(&mut first, &mut second, now + Duration::from_secs(2));
    assert!(lab.b.store.deletion(&[1; 16]).expect("read").is_some());
    // What a round itself deletes is no change of the other side.
    assert!(!first.has_uncovered_local_changes().expect("compare"));
    assert!(!second.has_uncovered_local_changes().expect("compare"));
}

#[test]
fn a_failed_round_starts_again_with_a_peer_left_halfway() {
    let mut lab = lab("restart");
    let author = Arc::clone(&lab.a.identity);
    let objects = (1..=40)
        .map(|id| version(&author, id, id, &[], &[0xe1]))
        .collect();
    seed(&mut lab.a, objects, &[&author]);
    let (mut first, mut second) = live(&lab, &[0xe1]);
    let now = Instant::now();
    let hand_over = |from: &mut SyncSession, to: &mut SyncSession| {
        while let Some(message) = from.poll_output(now).expect("output") {
            let (kind, payload) = message.into_message();
            to.handle_message(kind, payload, now).expect("accepts");
        }
    };
    hand_over(&mut first, &mut second);
    let late = second.poll_output(now).expect("output").expect("a hello");
    let (kind, payload) = late.into_message();
    first
        .handle_message(kind, payload, now)
        .expect("accepts the hello");
    let stale = second.poll_output(now).expect("output").expect("trust");

    let (kind, payload) = SyncOutbound::Ack(proto::SyncAck::default()).into_message();
    let failure = first.handle_message(kind, payload, now);
    assert_eq!(failure, Err(SyncSessionError::Protocol));
    first.restart(now).expect("start again");
    let (kind, payload) = stale.into_message();
    first
        .handle_message(kind, payload, now)
        .expect("what was on its way is skipped");
    settle(&mut first, &mut second, now);
    assert!(first.is_complete() && second.is_complete());
    assert_eq!(lab.b.store.object_count().expect("count"), 40);
}
