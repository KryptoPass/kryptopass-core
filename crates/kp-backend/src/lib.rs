//! The desktop backend without UI: profile paths, vault access, OpenPGP,
//! keyring commands, backups, imports and private search.
//!
//! The UI installs hooks at
//! start-up, icon normalization
//! ([`infrastructure::entry_icons::set_icon_normalizer`]), rasterization for
//! the bus ([`infrastructure::entry_icons::set_icon_rasterizer`]) and the
//! cached favicon reader and its cache stamp
//! ([`infrastructure::entry_icons::set_favicon_cache_reader`],
//! [`infrastructure::entry_icons::set_favicon_cache_stamp`]), until the
//! backend returns typed results and does that work itself.

pub mod app_info;
pub mod backup;
pub mod bus_vault;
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
