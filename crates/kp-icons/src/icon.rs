//! What an icon is, where it comes from and how an item refers to it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

use crate::clean::{CleanImage, Format};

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
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Host(String);

#[derive(Debug, Error)]
#[error("not the name of a public site")]
pub struct InvalidHost;

impl Host {
    pub fn parse(name: &str) -> Result<Self, InvalidHost> {
        let Ok(url::Host::Domain(name)) = url::Host::parse(name.trim_end_matches('.')) else {
            return Err(InvalidHost);
        };
        let (_, last) = name.rsplit_once('.').ok_or(InvalidHost)?;
        let written_well = name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        // An encoded ending such as `xn--p1ai` has digits; no other public one does.
        let public = last.len() >= 2
            && (last.starts_with("xn--") || last.bytes().all(|b| b.is_ascii_lowercase()))
            && !matches!(
                last,
                "localhost" | "local" | "internal" | "test" | "invalid" | "example" | "onion"
            )
            && !matches!(name.as_str(), "example.com" | "example.net" | "example.org")
            && !name.ends_with(".home.arpa");
        if written_well && public {
            Ok(Self(name))
        } else {
            Err(InvalidHost)
        }
    }

    /// The site of a web address saved in an item, if it can have an icon.
    ///
    /// One with a port has none: behind it there may be something else.
    pub fn of_address(address: &str) -> Option<Self> {
        let url = url::Url::parse(address).ok()?;
        if !matches!(url.scheme(), "http" | "https") || url.port().is_some() {
            return None;
        }
        Self::parse(url.host_str()?).ok()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Without the name, so that no log tells it.
impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Host(..)")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// SHA-256 of the format and bytes of a [`CleanImage`]: two equal images are the same
/// one. A name, never a key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageId(pub [u8; 32]);

impl ImageId {
    pub(crate) fn of(content: &CleanImage) -> Self {
        let format: u8 = match content.format() {
            Format::Png => 0,
            Format::Svg {
                follows_text: false,
            } => 1,
            Format::Svg { follows_text: true } => 2,
        };
        Self(
            Sha256::new()
                .chain_update([format])
                .chain_update(content.bytes())
                .finalize()
                .into(),
        )
    }
}

impl std::fmt::Debug for ImageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ImageId(..)")
    }
}

/// An OpenPGP key, as the application names it. Opaque here.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyId(pub String);

/// Unix time in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

impl Timestamp {
    pub(crate) fn now() -> Self {
        Self(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
        )
    }

    pub(crate) fn after(self, time: Duration) -> Self {
        Self(self.0.saturating_add(time.as_secs()))
    }
}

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

impl SiteIcon {
    pub(crate) fn has_image(&self) -> bool {
        self.normal.is_some() || self.touch.is_some()
    }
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
        Self {
            id: ImageId::of(&content),
            content,
        }
    }
}

impl Icon {
    pub(crate) fn reference(&self) -> IconRef {
        match self {
            Self::Site(icon) => IconRef::Site(icon.host.clone()),
            Self::Custom(icon) => IconRef::Custom(icon.image.id),
        }
    }

    pub(crate) fn images(&self) -> impl Iterator<Item = &Image> {
        let (first, second) = match self {
            Self::Site(icon) => (icon.normal.as_ref(), icon.touch.as_ref()),
            Self::Custom(icon) => (Some(&icon.image), None),
        };
        first.into_iter().chain(second)
    }

    /// The image of that version, or of the other one.
    pub(crate) fn image(&self, kind: Kind) -> Option<&Image> {
        match (self, kind) {
            (Self::Site(icon), Kind::Normal) => icon.normal.as_ref().or(icon.touch.as_ref()),
            (Self::Site(icon), Kind::Touch) => icon.touch.as_ref().or(icon.normal.as_ref()),
            (Self::Custom(icon), _) => Some(&icon.image),
        }
    }
}
