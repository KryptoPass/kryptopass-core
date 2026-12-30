//! The icons of the vault: fetched, cleaned, encrypted, kept fresh and handed out.
//!
//! `README.md` is the approved design and does not change. `AVANCE.md` says how far
//! the code is.
//!
//! The application opens an [`Icons`] with the vault and drops it to lock. Every
//! other part of it holds an [`IconsHandle`].

// Not `forbid`: the bridge to Qt will need it in its own module.
#![deny(unsafe_code)]
#![expect(dead_code, unused_variables, reason = "no function has a body yet")]

mod clean;
mod config;
mod draw;
mod exchange;
mod fetch;
mod freshness;
mod icon;
mod memory;
#[cfg(feature = "qt")]
mod qt;
mod service;
mod storage;

pub use clean::{CleanError, CleanImage};
pub use config::{
    CleanConfig, FetchConfig, FreshnessConfig, IconsConfig, MemoryConfig, ServiceConfig,
};
pub use draw::{Color, Pixels};
pub use exchange::ExchangeError;
pub use icon::{Host, IconRef, ImageId, InvalidHost, KeyId, Kind, Timestamp, Usage};
pub use service::{AddError, Icons, IconsHandle, Observer, Parts};
pub use storage::{BlobId, Seal, SealError, Sealed, Storage, StorageError, StoredBlob};
