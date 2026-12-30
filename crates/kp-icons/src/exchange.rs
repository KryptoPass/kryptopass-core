//! The two messages between devices: what is lacking, and a pack with it. Knows no
//! connection.

use thiserror::Error;

use crate::icon::{Icon, IconRef, Timestamp};
use crate::memory::Memory;
use crate::storage::{SealError, StorageError};

/// What a device lacks of what its items use.
#[derive(Debug, Default)]
pub(crate) struct Request {
    pub(crate) wanted: Vec<Wanted>,
}

#[derive(Debug)]
pub(crate) struct Wanted {
    pub(crate) icon: IconRef,
    /// The date of the one it has, if that expired: only a newer one is of use.
    pub(crate) newer_than: Option<Timestamp>,
}

#[derive(Debug, Error)]
pub enum ExchangeError {
    #[error("the icons are locked")]
    Locked,
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("the message is damaged or from another version")]
    Unreadable,
}

impl Request {
    pub(crate) fn encode(&self) -> Vec<u8> {
        unimplemented!()
    }

    pub(crate) fn decode(content: &[u8]) -> Result<Self, ExchangeError> {
        unimplemented!()
    }

    /// The icons of `memory` that answer it.
    pub(crate) fn answer<'a>(&self, memory: &'a Memory) -> Vec<&'a Icon> {
        unimplemented!()
    }
}
