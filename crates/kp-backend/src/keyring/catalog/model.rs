//! Device-local organization data. These records never grant OpenPGP trust or
//! permissions.

use std::collections::BTreeMap;

use kryptopass_keystate::Retention;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Catalog {
    pub(super) version: u32,
    pub identities: BTreeMap<String, Identity>,
    pub people: BTreeMap<String, Person>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Identity {
    pub(super) label: String,
    pub own: Option<bool>,
    pub(super) person: Option<String>,
    pub(super) uses: Vec<KeyUse>,
    /// How long gpg-agent may keep the passphrase; `None` until the person
    /// chooses. `forgetOnLock` is how it was stored before.
    #[serde(
        default,
        alias = "forgetOnLock",
        skip_serializing_if = "Option::is_none",
        serialize_with = "write_retention",
        deserialize_with = "read_retention"
    )]
    pub(super) keep_passphrase: Option<Retention>,
    pub(super) verified_at: Option<u64>,
    pub(super) verified_user_ids: Vec<String>,
    pub(super) backup_exported_at: Option<u64>,
    pub(super) revocation_exported_at: Option<u64>,
    pub publications: BTreeMap<String, super::super::publication::Publication>,
}

impl Identity {
    /// What the person chose. Otherwise the vault key is forgotten when the
    /// vault locks and any other key is left to GnuPG.
    pub fn retention(&self, vault_key: bool) -> Retention {
        self.keep_passphrase.unwrap_or(if vault_key {
            Retention::OnLock
        } else {
            Retention::GnuPg
        })
    }

    pub fn backup_exported_at(&self) -> Option<u64> {
        self.backup_exported_at
    }

    pub fn revocation_exported_at(&self) -> Option<u64> {
        self.revocation_exported_at
    }

    /// The date of the local comparison, or `Err` when the names changed since it was made.
    pub fn verified_at(&self, user_ids: &[&str]) -> Option<Result<u64, ()>> {
        let date = self.verified_at?;
        Some(if self.verified_user_ids == user_ids {
            Ok(date)
        } else {
            Err(())
        })
    }
}

fn write_retention<S: Serializer>(
    value: &Option<Retention>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(retention) => serializer.collect_str(retention),
        None => serializer.serialize_none(),
    }
}

fn read_retention<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Retention>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Forget(bool),
        Chosen(String),
    }
    match Stored::deserialize(deserializer)? {
        Stored::Forget(true) => Ok(Some(Retention::OnLock)),
        // It was also the value of a key nobody configured.
        Stored::Forget(false) => Ok(None),
        Stored::Chosen(text) => text.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct KeyUse {
    /// Stable identifier of this use inside its identity.
    pub(super) id: String,
    pub(super) label: String,
    pub(super) purpose: Purpose,
    pub(super) fingerprint: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Person {
    pub(super) name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Purpose {
    Encrypt,
    Sign,
    Authenticate,
    /// A label for the key itself, whatever it is used for.
    General,
}
