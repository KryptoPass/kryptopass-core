//! Sync: signed item and folder versions, deletion marks and blobs exchanged
//! between authorized devices, over a store the caller supplies.
//!
//! This crate has no GUI, socket, OpenPGP runtime or database. Callers supply
//! a [`SyncStore`], identities already authorized by the pairing trust store,
//! the OpenPGP keys' trust ([`KeyTrust`]) and the keys each peer syncs. The contract is `docs/sync/contrato.md`.

mod model;
mod plan;
mod retry;
mod session;
mod store;
mod trust;
mod wire;

pub use model::*;
pub use plan::*;
pub use retry::*;
pub use session::*;
pub use store::*;
pub use trust::*;
pub use wire::*;
