//! Who may write what: device certificates, revocations and the permission
//! they give.
//!
//! A paired device is trusted to carry objects, never to vouch for them. An
//! OpenPGP key certifies each device that writes in its name, and the device
//! signs its own certificate, so holding one also proves holding the key. See
//! `docs/sync/contrato.md`, §4.

use crate::model::{Canonical, Fingerprint, SyncError};
use kryptopass_identity::{DeviceId, PublicIdentity};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Maximum size of one detached OpenPGP signature.
pub const SYNC_MAX_KEY_SIGNATURE_BYTES: usize = 8 * 1024;

/// Maximum certificates and revocations one side sends in a round.
pub const SYNC_MAX_STATEMENTS: usize = 1_024;

const CERTIFICATE_DOMAIN: &[u8] = b"org.kryptopass.sync.device\0";
const REVOCATION_DOMAIN: &[u8] = b"org.kryptopass.sync.device-revocation\0";

/// "This device writes in the name of `key`", signed by `key`.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    pub device: PublicIdentity,
    /// Primary fingerprint of the key that certifies.
    pub key: Fingerprint,
    /// Only to show it; its author chooses it.
    pub created_at_millis: u64,
    /// Detached OpenPGP signature over [`Certificate::message`].
    pub signature: Vec<u8>,
}

impl Certificate {
    /// The bytes `key` signs.
    pub fn message(device: &PublicIdentity, key: &Fingerprint, created_at_millis: u64) -> Vec<u8> {
        let mut bytes = Canonical::new(CERTIFICATE_DOMAIN);
        bytes.raw(&device.signing_public_key);
        bytes.raw(&device.static_public_key);
        bytes.bytes8(key.as_bytes());
        bytes.raw(&created_at_millis.to_be_bytes());
        bytes.finish()
    }

    pub(crate) fn validate(&self) -> Result<(), SyncError> {
        self.device
            .validate()
            .map_err(|_| SyncError::InvalidObject)?;
        check_statement(self.created_at_millis, &self.signature)
    }

    fn is_signed(&self, keys: &dyn KeyTrust) -> Result<bool, SyncError> {
        self.validate()?;
        let message = Self::message(&self.device, &self.key, self.created_at_millis);
        keys.verify(&self.key, &message, &self.signature)
    }
}

/// "This device no longer writes in the name of `key`", signed by `key`. It is
/// final for that pair.
#[derive(Clone, PartialEq, Eq)]
pub struct Revocation {
    pub device: DeviceId,
    pub key: Fingerprint,
    pub created_at_millis: u64,
    /// Detached OpenPGP signature over [`Revocation::message`].
    pub signature: Vec<u8>,
}

impl Revocation {
    /// The bytes `key` signs.
    pub fn message(device: &DeviceId, key: &Fingerprint, created_at_millis: u64) -> Vec<u8> {
        let mut bytes = Canonical::new(REVOCATION_DOMAIN);
        bytes.raw(device.as_bytes());
        bytes.bytes8(key.as_bytes());
        bytes.raw(&created_at_millis.to_be_bytes());
        bytes.finish()
    }

    pub(crate) fn validate(&self) -> Result<(), SyncError> {
        check_statement(self.created_at_millis, &self.signature)
    }

    fn is_signed(&self, keys: &dyn KeyTrust) -> Result<bool, SyncError> {
        self.validate()?;
        let message = Self::message(&self.device, &self.key, self.created_at_millis);
        keys.verify(&self.key, &message, &self.signature)
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Certificate([redacted])")
    }
}

impl fmt::Debug for Revocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Revocation([redacted])")
    }
}

fn check_statement(created_at_millis: u64, signature: &[u8]) -> Result<(), SyncError> {
    if i64::try_from(created_at_millis).is_err()
        || signature.is_empty()
        || signature.len() > SYNC_MAX_KEY_SIGNATURE_BYTES
    {
        Err(SyncError::InvalidObject)
    } else {
        Ok(())
    }
}

/// Certificates and revocations, at most one of each per device and key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Statements {
    pub certificates: Vec<Certificate>,
    pub revocations: Vec<Revocation>,
}

impl Statements {
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty() && self.revocations.is_empty()
    }

    pub fn len(&self) -> usize {
        self.certificates.len() + self.revocations.len()
    }

    /// What `self` adds to `known`, without what `keys` cannot verify. A
    /// statement of a key this device lacks is dropped: the peer sends it
    /// again in every round.
    pub fn verified_news(
        self,
        known: &Statements,
        keys: &dyn KeyTrust,
    ) -> Result<Statements, SyncError> {
        let mut news = Statements::default();
        let mut dropped = 0_usize;
        for certificate in self.certificates {
            let same = |other: &Certificate| {
                other.device.device_id == certificate.device.device_id
                    && other.key == certificate.key
            };
            if known.certificates.iter().any(same) || news.certificates.iter().any(same) {
                continue;
            }
            if certificate.is_signed(keys)? {
                news.certificates.push(certificate);
            } else {
                dropped += 1;
            }
        }
        for revocation in self.revocations {
            let same = |other: &Revocation| {
                other.device == revocation.device && other.key == revocation.key
            };
            if known.revocations.iter().any(same) || news.revocations.iter().any(same) {
                continue;
            }
            if revocation.is_signed(keys)? {
                news.revocations.push(revocation);
            } else {
                dropped += 1;
            }
        }
        if dropped > 0 {
            tracing::warn!(
                dropped,
                reason = "key_missing_or_bad_signature",
                "Sync certificates ignored"
            );
        }
        Ok(news)
    }
}

/// What the local OpenPGP keyring knows about the keys that certify.
pub trait KeyTrust {
    /// Whether `key`, or a signing subkey of it, made this detached signature.
    /// False too when the public key is not here or is revoked.
    fn verify(
        &self,
        key: &Fingerprint,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, SyncError>;

    /// Whether `key` is known here to be revoked: everything it certified
    /// counts as revoked too.
    fn is_revoked(&self, key: &Fingerprint) -> Result<bool, SyncError>;

    /// Whether new records in the name of `key` are welcome: its secret part
    /// is here, or it belongs to a person the user accepted.
    fn is_accepted(&self, key: &Fingerprint) -> Result<bool, SyncError>;
}

/// Why an object is not applied. Fixed codes, safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Reason {
    /// No verified certificate names the author.
    AuthorUncertified = 1,
    /// The key that certifies the author of a new record was not accepted.
    KeyNotAccepted = 2,
    /// The author may not write for the keys of what it changes.
    NoPermission = 3,
    /// The author was revoked and nobody vouches for this object.
    AuthorRevoked = 4,
    /// A deletion mark of a record not known here.
    RecordUnknown = 5,
    /// It follows an object that was set aside.
    ParentSetAside = 6,
}

impl Reason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::AuthorUncertified => "author-uncertified",
            Self::KeyNotAccepted => "key-not-accepted",
            Self::NoPermission => "no-permission",
            Self::AuthorRevoked => "author-revoked",
            Self::RecordUnknown => "record-unknown",
            Self::ParentSetAside => "parent-set-aside",
        }
    }

    pub const fn from_stored(value: i64) -> Option<Self> {
        match value {
            1 => Some(Self::AuthorUncertified),
            2 => Some(Self::KeyNotAccepted),
            3 => Some(Self::NoPermission),
            4 => Some(Self::AuthorRevoked),
            5 => Some(Self::RecordUnknown),
            6 => Some(Self::ParentSetAside),
            _ => None,
        }
    }
}

/// Whether an author may write to a set of recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Permission {
    Granted,
    /// It could before it was revoked.
    Revoked,
    Refused(Reason),
}

struct Standing {
    identity: PublicIdentity,
    /// Keys that certified the device, and whether they took it back.
    keys: BTreeMap<Fingerprint, bool>,
}

/// The verified statements of a store, ready to answer who may write.
#[derive(Default)]
pub struct Authority {
    devices: BTreeMap<DeviceId, Standing>,
    accepted: BTreeSet<Fingerprint>,
}

impl Authority {
    /// `statements` must have been verified before they were stored.
    pub fn new(statements: &Statements, keys: &dyn KeyTrust) -> Result<Self, SyncError> {
        let mut authority = Self::default();
        let mut revoked_keys = BTreeMap::new();
        for certificate in &statements.certificates {
            let key = &certificate.key;
            let key_revoked = match revoked_keys.get(key) {
                Some(revoked) => *revoked,
                None => {
                    let revoked = keys.is_revoked(key)?;
                    revoked_keys.insert(key.clone(), revoked);
                    if keys.is_accepted(key)? {
                        authority.accepted.insert(key.clone());
                    }
                    revoked
                }
            };
            let taken_back = key_revoked
                || statements.revocations.iter().any(|revocation| {
                    revocation.device == certificate.device.device_id && revocation.key == *key
                });
            authority
                .devices
                .entry(certificate.device.device_id)
                .or_insert_with(|| Standing {
                    identity: certificate.device,
                    keys: BTreeMap::new(),
                })
                .keys
                .insert(key.clone(), taken_back);
        }
        Ok(authority)
    }

    /// The public keys of a device some key certified, revoked or not.
    pub fn identity(&self, device: &DeviceId) -> Option<&PublicIdentity> {
        self.devices.get(device).map(|standing| &standing.identity)
    }

    /// Whether `key` certifies `device` and did not take it back.
    pub fn is_certified(&self, device: &DeviceId, key: &Fingerprint) -> bool {
        self.devices
            .get(device)
            .is_some_and(|standing| standing.keys.get(key) == Some(&false))
    }

    /// Whether every key that certified `device` took it back.
    pub fn is_revoked(&self, device: &DeviceId) -> bool {
        self.devices
            .get(device)
            .is_some_and(|standing| standing.keys.values().all(|taken_back| *taken_back))
    }

    /// Whether `author` may change something encrypted to `recipients`.
    pub(crate) fn may_write(&self, author: &DeviceId, recipients: &[Fingerprint]) -> Permission {
        self.permission(author, recipients.iter())
    }

    /// Whether `author` may start a record encrypted to `recipients`.
    pub(crate) fn may_start(&self, author: &DeviceId, recipients: &[Fingerprint]) -> Permission {
        match self.may_write(author, recipients) {
            Permission::Refused(reason) => Permission::Refused(reason),
            _ => match self.permission(
                author,
                recipients.iter().filter(|key| self.accepted.contains(key)),
            ) {
                Permission::Refused(_) => Permission::Refused(Reason::KeyNotAccepted),
                permission => permission,
            },
        }
    }

    fn permission<'a>(
        &self,
        author: &DeviceId,
        recipients: impl Iterator<Item = &'a Fingerprint>,
    ) -> Permission {
        let Some(standing) = self.devices.get(author) else {
            return Permission::Refused(Reason::AuthorUncertified);
        };
        let mut found = Permission::Refused(Reason::NoPermission);
        for key in recipients {
            match standing.keys.get(key) {
                Some(false) => return Permission::Granted,
                Some(true) => found = Permission::Revoked,
                None => {}
            }
        }
        found
    }
}
