//! What a list or a search shows of an item's content without opening it.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Values of an item's content kept in the encrypted index. Never a password,
/// a one-time code, a note or any field its template conceals.
///
/// It names an item for a person. Nothing is filled or approved from it: that
/// opens the item, because anyone can encrypt an index to a public key.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Summary {
    /// The user name or email a login is filled with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Hosts of its addresses, without path, query or credentials.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Other values its template marks as searchable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms: Vec<String>,
    /// Whether it has a password and a one-time code to copy, not their values.
    #[serde(default)]
    pub password: bool,
    #[serde(default)]
    pub totp: bool,
}

impl Summary {
    /// Every text a search matches.
    pub fn texts(&self) -> impl Iterator<Item = &str> {
        self.user
            .iter()
            .chain(&self.domains)
            .chain(&self.terms)
            .map(String::as_str)
    }
}
