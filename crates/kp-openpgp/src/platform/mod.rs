//! What differs per operating system: the default engine, and in phase 2
//! the custody of secret keys. A system gets its file when it is ported,
//! never as an empty stub.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::default_engine;
