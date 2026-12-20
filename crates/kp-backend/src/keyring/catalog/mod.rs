//! Device-local organization: identities, people and key uses. These records
//! never grant OpenPGP trust or permissions.
//!
//! [`model`] holds the data, [`store`] reads and writes the file, [`edit`]
//! validates and applies each request, and [`maintenance`] keeps ownership and
//! export dates up to date.

mod edit;
mod maintenance;
pub(super) mod model;
mod store;

use std::time::{SystemTime, UNIX_EPOCH};

pub use edit::edit;
pub use maintenance::{observe, record_export};
pub use model::{Catalog, Identity, Person};
pub use store::read;
pub(super) use store::update;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
