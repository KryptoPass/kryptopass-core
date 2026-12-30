//! What an icon is, where it comes from and how an item refers to it.

use std::time::Duration;

use thiserror::Error;

use crate::clean::CleanImage;

/// What an item says about its icon. It goes in the item's encrypted state.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IconRef {
    Site(Host),
    /// Any image that came in as a file.
    Custom(ImageId),
}

/// Which version of an icon is wanted. If it does not exist, the other is given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Kind {
    #[default]
    Normal,
    /// The one for Apple devices: large and with a background.
    Touch,
}

/// An icon some items use, and the keys that open those items.
///
/// The keys decide in which packs the icon goes.
#[derive(Clone, Debug)]
pub struct Usage {
    pub icon: IconRef,
    pub keys: Vec<KeyId>,
}

/// The public name of a site: lowercase, and never one of the local network.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Host(String);

#[derive(Debug, Error)]
#[error("not the name of a public site")]
pub struct InvalidHost;

impl Host {
    pub fn parse(name: &str) -> Result<Self, InvalidHost> {
        unimplemented!()
    }

    /// The site of a web address saved in an item, if it can have an icon.
    pub fn of_address(address: &str) -> Option<Self> {
        unimplemented!()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// SHA-256 of the format and bytes of a [`CleanImage`]: two equal images are the same
/// one. A name, never a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ImageId(pub [u8; 32]);

/// An OpenPGP key, as the application names it. Opaque here.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyId(pub String);

/// Unix time in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

/// An icon as it is kept.
#[derive(Clone, Debug)]
pub(crate) enum Icon {
    Site(SiteIcon),
    Custom(CustomIcon),
}

/// Both versions travel and expire together. With none, the site has no icon.
#[derive(Clone, Debug)]
pub(crate) struct SiteIcon {
    pub(crate) host: Host,
    pub(crate) normal: Option<Image>,
    pub(crate) touch: Option<Image>,
    pub(crate) fetched_at: Timestamp,
    pub(crate) ttl: Duration,
}

/// It never expires, and no site can give it again.
#[derive(Clone, Debug)]
pub(crate) struct CustomIcon {
    pub(crate) image: Image,
    /// Since when no item uses it.
    pub(crate) unused_since: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub(crate) struct Image {
    pub(crate) id: ImageId,
    pub(crate) content: CleanImage,
}

impl Image {
    pub(crate) fn new(content: CleanImage) -> Self {
        unimplemented!()
    }
}
