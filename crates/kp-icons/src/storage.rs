//! What this crate asks of the database and of OpenPGP, and nothing else of them.
//!
//! Each application implements both traits. They are called off the thread of the
//! service, so they may block.

pub(crate) mod message;

use thiserror::Error;

use crate::icon::KeyId;

/// The table of icons: per key, one pack, and at times small ones not joined yet.
pub trait Storage: Send + Sync {
    /// Every blob of `key`, in any order.
    fn read(&self, key: &KeyId) -> Result<Vec<StoredBlob>, StorageError>;

    /// Adds a small one. It is on disk when this returns.
    fn add(&self, blob: &Sealed) -> Result<BlobId, StorageError>;

    /// Puts the new pack and takes away the blobs it already has, all or nothing.
    fn replace(&self, pack: &Sealed, joined: &[BlobId]) -> Result<BlobId, StorageError>;
}

/// OpenPGP. Encrypting takes the public key and never asks the person.
pub trait Seal: Send + Sync {
    fn seal(&self, content: &[u8], key: &KeyId) -> Result<Vec<u8>, SealError>;

    fn open(&self, message: &[u8]) -> Result<Vec<u8>, SealError>;
}

/// An OpenPGP message for one key: a pack on disk, or what travels between devices.
#[derive(Clone, Debug)]
pub struct Sealed {
    pub key: KeyId,
    pub message: Vec<u8>,
}

/// A row, as the database names it. Opaque here.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlobId(pub String);

#[derive(Clone, Debug)]
pub struct StoredBlob {
    pub id: BlobId,
    pub message: Vec<u8>,
}

#[derive(Debug, Error)]
#[error("the icons could not be read or saved")]
pub struct StorageError;

#[derive(Debug, Error)]
pub enum SealError {
    #[error("the key is locked")]
    Locked,
    #[error("the person did not give the passphrase")]
    Canceled,
    #[error("the message is damaged or for another key")]
    Unreadable,
}
