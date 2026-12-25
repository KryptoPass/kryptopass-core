//! The vault's index: the names and searchable values of what this device can
//! read, so listing and searching do not decrypt item by item.
//!
//! On disk it is one ordinary OpenPGP message per key of this device,
//! encrypted only to that key; `gpg --decrypt` shows it as JSON ([`format`]).
//! While the vault is open its values live once in memory ([`OpenIndex`]),
//! shared by every connection, and are wiped when it locks.
//!
//! Entries belong to versions, which never change, so an entry is right or
//! missing, never out of date. The signed versions stay the only truth: a
//! lost, damaged or old index is completed by opening the versions it lacks.
//! The message is not authenticated (anyone can encrypt to a public key), so
//! nothing is filled or approved from it.

#![forbid(unsafe_code)]

mod format;
mod memory;

pub use format::FormatError;
pub use memory::{Draft, OpenIndex, Texts};

use kryptopass_core::vault::Summary;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// What the index holds of an item version.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ItemText {
    pub title: String,
    pub template: String,
    pub icon: Option<IconText>,
    /// `None` until the item's content is opened once.
    pub summary: Option<Summary>,
}

/// An icon that names something. The store keeps the id of an image it has.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum IconText {
    Theme(String),
    Favicon(String),
    /// The id of an image this device does not have, so an edit here keeps it.
    Image(String),
}

/// What the index holds of a folder version.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FolderText {
    pub name: String,
    pub icon: String,
    pub color: String,
}
