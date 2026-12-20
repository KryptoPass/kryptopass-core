//! Device-local organization data. These records never grant OpenPGP trust or
//! permissions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Catalog {
    pub(super) version: u32,
    pub identities: BTreeMap<String, Identity>,
    pub people: BTreeMap<String, Person>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Identity {
    pub(super) label: String,
    pub own: Option<bool>,
    pub(super) person: Option<String>,
    pub(super) uses: Vec<KeyUse>,
    pub forget_on_lock: bool,
    pub(super) verified_at: Option<u64>,
    pub(super) verified_user_ids: Vec<String>,
    pub(super) backup_exported_at: Option<u64>,
    pub(super) revocation_exported_at: Option<u64>,
    pub publications: BTreeMap<String, super::super::publication::Publication>,
}

impl Identity {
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
