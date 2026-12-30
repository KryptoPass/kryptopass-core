//! The KryptoPass core for the mobile apps, through UniFFI.
//!
//! This crate is the only door between the Rust core and Kotlin (and later
//! Swift). It holds no logic of its own: it exposes the core crates with
//! types UniFFI can carry, and the app implements what belongs to the system
//! (transport, custody, approval) behind callback interfaces.
//!
//! Async functions run on the tokio runtime UniFFI keeps for this library
//! (`async_runtime = "tokio"`) and are `suspend` functions in Kotlin. A
//! panic reaches Kotlin as an exception; the app treats it as a failed
//! operation, never as a partial success.

mod generator;
mod icons;
mod logging;
mod net;
mod pairing;

pub use generator::*;
pub use icons::*;
pub use logging::init_logging;
pub use net::*;
pub use pairing::*;

uniffi::setup_scaffolding!();

/// A failure the core reports to the app. Variants carry no secrets and no
/// text for people: the app words them.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[non_exhaustive]
pub enum CoreError {
    /// The core's async runtime could not run a task.
    #[error("the core runtime failed")]
    Runtime,
}

/// The version of the core compiled into this library.
#[uniffi::export]
#[must_use]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Runs a task on the core's tokio runtime and waits for it: proves that
/// the library loaded and that async calls from the app reach tokio.
#[uniffi::export(async_runtime = "tokio")]
pub async fn self_test() -> Result<(), CoreError> {
    let answer = tokio::spawn(async { 40 + 2 })
        .await
        .map_err(|_| CoreError::Runtime)?;
    if answer == 42 {
        tracing::info!(version = env!("CARGO_PKG_VERSION"), "Core self test passed");
        Ok(())
    } else {
        Err(CoreError::Runtime)
    }
}
