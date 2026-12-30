//! The thread that joins the other parts. It lives as long as the vault is open.

mod queue;

use std::sync::{Arc, RwLock, Weak};

use thiserror::Error;

use crate::clean::{CleanError, CleanImage};
use crate::config::IconsConfig;
use crate::exchange::ExchangeError;
use crate::icon::{IconRef, ImageId, KeyId, Kind, Usage};
use crate::memory::Memory;
use crate::storage::{Seal, Sealed, Storage, StorageError};

/// What the application gives.
pub struct Parts {
    pub storage: Arc<dyn Storage>,
    pub seal: Arc<dyn Seal>,
    pub observer: Arc<dyn Observer>,
}

/// Told when an icon arrives, changes or goes.
pub trait Observer: Send + Sync {
    /// Called on the thread of the service: it must not wait.
    fn changed(&self, icons: &[IconRef]);
}

/// The icons of the open vault. Whoever opens the vault owns it.
///
/// Dropping it is locking: downloads stop, what is pending is saved and the memory
/// is wiped.
pub struct Icons {
    shared: Arc<Shared>,
}

/// To use the icons without keeping them open: once locked, it gives nothing.
#[derive(Clone)]
pub struct IconsHandle {
    shared: Weak<Shared>,
}

struct Shared {
    /// Written by the service alone.
    memory: RwLock<Memory>,
}

#[derive(Debug, Error)]
pub enum AddError {
    #[error("the icons are locked")]
    Locked,
    #[error(transparent)]
    Image(#[from] CleanError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl Icons {
    /// Starts at once. The packs are read meanwhile, and nothing is asked of a site
    /// or a device before that ends.
    pub fn open(config: IconsConfig, parts: Parts) -> Self {
        unimplemented!()
    }

    pub fn handle(&self) -> IconsHandle {
        IconsHandle {
            shared: Arc::downgrade(&self.shared),
        }
    }

    /// Reads the pack of a key the person just opened.
    pub fn open_key(&self, key: KeyId) {
        unimplemented!()
    }

    /// Takes out what only that key may see.
    pub fn close_key(&self, key: &KeyId) {
        unimplemented!()
    }

    /// Keeps what another device sent while the vault is locked.
    pub fn keep_for_later(storage: &dyn Storage, pack: &Sealed) -> Result<(), StorageError> {
        storage.add(pack)
    }
}

impl IconsHandle {
    /// The image, from memory. If it is not there or it expired, it is brought in
    /// the background before the others, and [`Observer`] tells when it comes.
    pub fn get(&self, icon: &IconRef, kind: Kind) -> Option<CleanImage> {
        unimplemented!()
    }

    /// Every icon the items use, after the vault opens and each time that changes.
    ///
    /// It decides what to bring, for which keys to encrypt it and what may go.
    pub fn set_used(&self, used: Vec<Usage>) {
        unimplemented!()
    }

    /// Any image that came in as a file. It is on disk when this ends.
    pub async fn add(&self, file: Vec<u8>, keys: Vec<KeyId>) -> Result<ImageId, AddError> {
        unimplemented!()
    }

    /// What to ask another device for, one message per key. Empty if nothing is lacking.
    pub async fn request(&self) -> Result<Vec<Sealed>, ExchangeError> {
        unimplemented!()
    }

    /// Answers another device. `None` if this one has nothing of that.
    pub async fn answer(&self, request: Sealed) -> Result<Option<Sealed>, ExchangeError> {
        unimplemented!()
    }

    /// Joins what another device answered and saves it.
    pub async fn accept(&self, pack: Sealed) -> Result<(), ExchangeError> {
        unimplemented!()
    }
}
