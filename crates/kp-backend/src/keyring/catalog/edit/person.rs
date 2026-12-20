//! People and their assignment of other people's keys.

use anyhow::{Result, bail};
use kryptopass_i18n::ki18n;
use kryptopass_openpgp::{Fingerprint, KeyInfo};

use super::super::Catalog;
use super::super::model::Person;
use super::{key, label};

/// Keys one "Add Person" may assign at once.
const MAX_PERSON_KEYS: usize = 64;

/// Creates or renames a person and assigns `fingerprints`, all or none.
pub(super) fn apply(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    id: Option<String>,
    name: String,
    fingerprints: &[String],
) -> Result<()> {
    let id = match id {
        Some(id) if catalog.people.contains_key(&id) => id,
        Some(_) => bail!(ki18n!("The person no longer exists.")),
        None => uuid::Uuid::new_v4().to_string(),
    };
    if fingerprints.len() > MAX_PERSON_KEYS {
        bail!(ki18n!("The request exceeds the allowed size."));
    }
    let assigned = fingerprints
        .iter()
        .map(|fingerprint| key(keys, fingerprint).map(|key| key.fingerprint.clone()))
        .collect::<Result<Vec<_>>>()?;
    catalog
        .people
        .insert(id.clone(), Person { name: label(name)? });
    let has_secret = |fingerprint: &Fingerprint| {
        keys.iter()
            .any(|key| key.fingerprint == *fingerprint && key.has_secret)
    };
    assign_keys(catalog, &id, &assigned, has_secret)
}

pub(super) fn remove(catalog: &mut Catalog, id: &str) -> Result<()> {
    catalog.people.remove(id);
    for identity in catalog
        .identities
        .values_mut()
        .filter(|identity| identity.person.as_deref() == Some(id))
    {
        identity.person = None;
        identity.verified_at = None;
        identity.verified_user_ids.clear();
    }
    Ok(())
}

/// Assigns other people's keys to `person`, all or none. A key of your own
/// (marked so, or unmarked with its private part here, as the UI shows it) is
/// refused. A key that changes person loses its local verification, as when
/// it is reassigned one by one.
pub(in crate::keyring::catalog) fn assign_keys(
    catalog: &mut Catalog,
    person: &str,
    fingerprints: &[Fingerprint],
    has_secret: impl Fn(&Fingerprint) -> bool,
) -> Result<()> {
    for fingerprint in fingerprints {
        let own = catalog
            .identities
            .get(&fingerprint.to_string())
            .and_then(|identity| identity.own)
            .unwrap_or_else(|| has_secret(fingerprint));
        if own {
            bail!(ki18n!(
                "Your own identity is not assigned to another person."
            ));
        }
    }
    for fingerprint in fingerprints {
        let identity = catalog
            .identities
            .entry(fingerprint.to_string())
            .or_default();
        if identity.person.as_deref() != Some(person) {
            identity.person = Some(person.to_owned());
            identity.own = Some(false);
            identity.verified_at = None;
            identity.verified_user_ids.clear();
        }
    }
    Ok(())
}
