//! The desktop backend without UI: profile paths, vault access, OpenPGP,
//! keyring commands, backups, imports and private search.

pub mod app_info;
pub mod backup;
pub mod bus_vault;
mod error;
pub mod icons;
pub mod import;
pub mod infrastructure;
pub mod key_times;
pub mod keyring;
mod opened_logins;
mod parallel;
pub mod password_history;
pub mod process_security;
mod saved_logins;
pub mod search;
pub mod storage;
pub mod summaries;
pub mod transport_diagnostics;
mod usual_users;
pub mod vault_access;

pub use error::{CoreError, Exit};
