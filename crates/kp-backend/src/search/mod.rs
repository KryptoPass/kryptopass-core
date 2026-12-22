//! The one search over the open vault, shared by the window and the bus.

mod access;
mod catalog;

pub use access::{
    MatchedBy, SearchScope, SearchStatus, VaultSearch, is_unlocked, refresh_in_background,
    set_locked, vault_search,
};
pub(crate) use catalog::folder_paths;
