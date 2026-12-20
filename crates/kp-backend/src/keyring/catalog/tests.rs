use super::edit::assign_keys;
use super::model::{Catalog, Identity};
use kryptopass_openpgp::Fingerprint;

fn fingerprint(digit: char) -> Fingerprint {
    Fingerprint::parse(&digit.to_string().repeat(40)).unwrap()
}

#[test]
fn keys_are_assigned_and_lose_a_verification_from_another_person() {
    let mut catalog = Catalog::default();
    catalog.identities.insert(
        fingerprint('a').to_string(),
        Identity {
            person: Some("old".to_owned()),
            verified_at: Some(7),
            verified_user_ids: vec!["Ada".to_owned()],
            ..Identity::default()
        },
    );
    assign_keys(
        &mut catalog,
        "new",
        &[fingerprint('a'), fingerprint('b')],
        |_| false,
    )
    .expect("assigned");
    for digit in ['a', 'b'] {
        let identity = &catalog.identities[&fingerprint(digit).to_string()];
        assert_eq!(identity.person.as_deref(), Some("new"));
        assert_eq!(identity.verified_at, None);
        assert!(identity.verified_user_ids.is_empty());
    }
}

#[test]
fn a_key_already_with_the_person_keeps_its_verification() {
    let mut catalog = Catalog::default();
    catalog.identities.insert(
        fingerprint('a').to_string(),
        Identity {
            person: Some("same".to_owned()),
            verified_at: Some(7),
            ..Identity::default()
        },
    );
    assign_keys(&mut catalog, "same", &[fingerprint('a')], |_| false).expect("assigned");
    assert_eq!(
        catalog.identities[&fingerprint('a').to_string()].verified_at,
        Some(7)
    );
}

#[test]
fn own_keys_are_refused_and_nothing_changes() {
    let mut catalog = Catalog::default();
    let result = assign_keys(
        &mut catalog,
        "someone",
        &[fingerprint('a'), fingerprint('b')],
        |fingerprint| *fingerprint == fingerprint_b(),
    );
    assert!(result.is_err());
    assert!(catalog.identities.is_empty(), "all or none");

    catalog.identities.insert(
        fingerprint('c').to_string(),
        Identity {
            own: Some(true),
            ..Identity::default()
        },
    );
    assert!(assign_keys(&mut catalog, "someone", &[fingerprint('c')], |_| false).is_err());
}

fn fingerprint_b() -> Fingerprint {
    fingerprint('b')
}
