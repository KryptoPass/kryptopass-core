//! The icon cache's key lives in the index and nowhere else.
#![expect(clippy::expect_used, reason = "tests assert their setup")]

use kryptopass_core::KeyFingerprint;
use kryptopass_index::OpenIndex;

fn fingerprint(digit: &str) -> KeyFingerprint {
    KeyFingerprint::parse(&digit.repeat(40)).expect("fingerprint")
}

#[test]
fn the_key_survives_a_lock_and_is_gone_while_locked() {
    let key = fingerprint("A");
    let index = OpenIndex::new();
    assert!(index.icon_cache_key().is_none(), "no message was read yet");
    index.start(&key);
    let made = index.icon_cache_key().expect("made");
    assert_eq!(index.icon_cache_key().as_ref(), Some(&made));
    let draft = index.draft(&key, &[]).expect("encode").expect("to save");

    index.close();
    assert!(index.icon_cache_key().is_none());
    index.open();
    index
        .load(&key, draft.plaintext.as_slice())
        .expect("its own message");
    assert_eq!(index.icon_cache_key(), Some(made));
    assert!(!index.is_dirty());
}

#[test]
fn messages_with_different_keys_end_with_one() {
    let (first, second) = (fingerprint("A"), fingerprint("B"));
    let message = |key: &KeyFingerprint| {
        let index = OpenIndex::new();
        index.start(key);
        index.icon_cache_key().expect("made");
        index.draft(key, &[]).expect("encode").expect("to save")
    };
    let index = OpenIndex::new();
    index
        .load(&first, message(&first).plaintext.as_slice())
        .expect("first");
    index
        .load(&second, message(&second).plaintext.as_slice())
        .expect("second");
    assert!(index.draft(&first, &[]).expect("encode").is_none());
    assert!(index.draft(&second, &[]).expect("encode").is_some());
}

#[test]
fn an_index_without_the_key_still_opens() {
    let index = OpenIndex::new();
    index
        .load(
            &fingerprint("A"),
            br#"{"format":1,"items":[],"folders":[]}"#,
        )
        .expect("the earlier format");
    assert!(index.icon_cache_key().is_some());
}
