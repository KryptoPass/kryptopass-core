//! The monotonic clock and time limits of a session: Tokio's, or the
//! browser's inside WebAssembly, where Tokio has none.

#[cfg(not(target_family = "wasm"))]
pub use tokio::time::{Instant, timeout};
#[cfg(target_family = "wasm")]
pub use wasmtimer::{std::Instant, tokio::timeout};
