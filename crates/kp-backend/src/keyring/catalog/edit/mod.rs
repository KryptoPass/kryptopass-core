//! Edits requested by the keyring UI: validating the request and applying each
//! operation to the catalog before the store saves it.

mod identity;
mod person;
mod uses;

use anyhow::{Context, Result, bail};
use kryptopass_i18n::ki18n;
use kryptopass_openpgp::{Fingerprint, KeyInfo};
use serde::Deserialize;

#[cfg(test)]
pub(super) use person::assign_keys;

use super::Catalog;
use super::model::Purpose;
use super::store::update;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Edit {
    Identity {
        fingerprint: String,
        label: String,
        own: bool,
        person: Option<String>,
        keep: Option<String>,
    },
    Person {
        id: Option<String>,
        name: String,
        /// Other people's keys to assign to this person in the same edit, so a
        /// person is never created empty by accident.
        #[serde(default)]
        keys: Vec<String>,
    },
    RemovePerson {
        id: String,
    },
    AddUse {
        fingerprint: String,
        target: String,
        label: String,
        purpose: Purpose,
    },
    RemoveUse {
        fingerprint: String,
        id: String,
    },
    /// Replaces every label of one key or subkey; an empty label clears them.
    SetLabel {
        fingerprint: String,
        target: String,
        label: String,
    },
    Verify {
        fingerprint: String,
        verified: bool,
    },
    /// How long gpg-agent may keep the passphrase of this key.
    KeepPassphrase {
        fingerprint: String,
        keep: String,
    },
}

pub fn edit(request: &str, keys: &[KeyInfo]) -> Result<Catalog> {
    if request.len() > 16 * 1024 {
        bail!(ki18n!("The request exceeds the allowed size."));
    }
    let edit: Edit = serde_json::from_str(request)?;
    update(|catalog| match edit {
        Edit::Identity {
            fingerprint,
            label,
            own,
            person,
            keep,
        } => identity::apply(catalog, keys, &fingerprint, label, own, person, keep),
        Edit::Person {
            id,
            name,
            keys: fingerprints,
        } => person::apply(catalog, keys, id, name, &fingerprints),
        Edit::RemovePerson { id } => person::remove(catalog, &id),
        Edit::AddUse {
            fingerprint,
            target,
            label,
            purpose,
        } => uses::add(catalog, keys, &fingerprint, &target, label, purpose),
        Edit::RemoveUse { fingerprint, id } => uses::remove(catalog, keys, &fingerprint, &id),
        Edit::SetLabel {
            fingerprint,
            target,
            label,
        } => uses::set_label(catalog, keys, &fingerprint, &target, label),
        Edit::Verify {
            fingerprint,
            verified,
        } => identity::verify(catalog, keys, &fingerprint, verified),
        Edit::KeepPassphrase { fingerprint, keep } => {
            identity::keep_passphrase(catalog, keys, &fingerprint, &keep)
        }
    })
    .inspect(|_| crate::key_times::reload())
}

/// A person or use label: 1 to 160 characters, trimmed, in one line.
fn label(value: String) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 160 || value.chars().any(char::is_control) {
        bail!(ki18n!(
            "Enter a name of 1 to 160 characters, without line breaks."
        ));
    }
    Ok(value.to_owned())
}

fn key<'a>(keys: &'a [KeyInfo], fingerprint: &str) -> Result<&'a KeyInfo> {
    let fingerprint = Fingerprint::parse(fingerprint)?;
    keys.iter()
        .find(|key| key.fingerprint == fingerprint)
        .context(ki18n!(
            "The identity is no longer in the keyring. Refresh the list."
        ))
}
