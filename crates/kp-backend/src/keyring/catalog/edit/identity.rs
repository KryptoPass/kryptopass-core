//! Edits to one identity: its label, owner, person, verification and
//! how long its passphrase stays cached.

use anyhow::{Result, bail};
use kryptopass_i18n::ki18n;
use kryptopass_keystate::Retention;
use kryptopass_openpgp::KeyInfo;

use super::super::Catalog;
use super::super::model::Identity;
use super::{key, label};

pub(super) fn apply(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    fingerprint: &str,
    name: String,
    own: bool,
    person: Option<String>,
    keep: Option<String>,
) -> Result<()> {
    let keep = keep.map(|keep| keep.parse::<Retention>()).transpose()?;
    let key = key(keys, fingerprint)?;
    if own && person.is_some() {
        bail!(ki18n!(
            "Your own identity is not assigned to another person."
        ));
    }
    if let Some(id) = &person
        && !catalog.people.contains_key(id)
    {
        bail!(ki18n!("Select an existing person."));
    }
    let identity = catalog
        .identities
        .entry(key.fingerprint.to_string())
        .or_default();
    let person_changed = identity.person != person;
    identity.label = label(name)?;
    identity.own = Some(own);
    if keep.is_some() {
        identity.keep_passphrase = keep;
    }
    identity.person = person;
    if person_changed {
        identity.verified_at = None;
        identity.verified_user_ids.clear();
    }
    Ok(())
}

pub(super) fn verify(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    fingerprint: &str,
    verified: bool,
) -> Result<()> {
    let key = key(keys, fingerprint)?;
    let identity = catalog
        .identities
        .entry(key.fingerprint.to_string())
        .or_default();
    if verified && (key.revoked || key.expired || key.invalid || key.disabled) {
        bail!(ki18n!("The identity is not currently valid."));
    }
    identity.verified_at = verified.then(super::super::now);
    identity.verified_user_ids = if verified {
        key.user_ids.iter().map(|uid| uid.id.clone()).collect()
    } else {
        Vec::new()
    };
    Ok(())
}

pub(super) fn keep_passphrase(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    fingerprint: &str,
    keep: &str,
) -> Result<()> {
    let keep = keep.parse::<Retention>()?;
    let key = key(keys, fingerprint)?;
    let identity: &mut Identity = catalog
        .identities
        .entry(key.fingerprint.to_string())
        .or_default();
    identity.keep_passphrase = Some(keep);
    Ok(())
}
