//! The content of a pack: many icons or one, on disk or between devices.
//!
//! A header, the images one after another and random bytes up to the next power of
//! two, since the exact size of an image tells which site it is of.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::clean::{CleanImage, Format};
use crate::icon::{CustomIcon, Host, Icon, Image, ImageId, KeyId, SiteIcon, Timestamp};

/// Largest image the format admits. Not an option: a device with its own limit would
/// refuse the icons of another.
pub(crate) const MAX_PNG_SIDE: u32 = 512;
pub(crate) const MAX_SVG_ELEMENTS: usize = 10_000;
pub(crate) const MAX_IMAGE_BYTES: usize = 1024 * 1024;

const PACK: &[u8; 4] = b"KPI1";
/// So that the smallest messages look the same too.
const SMALLEST: usize = 4 * 1024;

#[derive(Debug, Error)]
pub(crate) enum MessageError {
    #[error("the message is from another version")]
    Version,
    #[error("the message is damaged")]
    Damaged,
}

/// An icon and the keys whose packs have it.
pub(crate) type Packed = (Icon, Vec<KeyId>);

/// The images go once each, and the icons name them by their place.
#[derive(Default, Serialize, Deserialize)]
struct Header {
    keys: Vec<String>,
    images: Vec<ImageEntry>,
    sites: Vec<SiteEntry>,
    customs: Vec<CustomEntry>,
}

#[derive(Serialize, Deserialize)]
struct ImageEntry {
    format: FormatEntry,
    bytes: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum FormatEntry {
    Png,
    Svg,
    /// An SVG with the color of the text.
    SvgText,
}

#[derive(Serialize, Deserialize)]
struct SiteEntry {
    host: String,
    normal: Option<usize>,
    touch: Option<usize>,
    fetched_at: u64,
    ttl: u64,
    keys: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
struct CustomEntry {
    image: usize,
    unused_since: Option<u64>,
    keys: Vec<usize>,
}

pub(crate) fn encode(icons: &[(&Icon, &HashSet<KeyId>)]) -> Zeroizing<Vec<u8>> {
    let mut header = Header::default();
    let mut images: Vec<&[u8]> = Vec::new();
    let mut places: HashMap<ImageId, usize> = HashMap::new();
    for image in icons.iter().flat_map(|(icon, _)| icon.images()) {
        places.entry(image.id).or_insert_with(|| {
            header.images.push(ImageEntry {
                format: match image.content.format() {
                    Format::Png => FormatEntry::Png,
                    Format::Svg {
                        follows_text: false,
                    } => FormatEntry::Svg,
                    Format::Svg { follows_text: true } => FormatEntry::SvgText,
                },
                bytes: image.content.bytes().len(),
            });
            images.push(image.content.bytes());
            images.len() - 1
        });
    }
    let place = |image: &Image| places.get(&image.id).copied();
    for (icon, keys) in icons {
        let keys = keys
            .iter()
            .map(|key| {
                let known = header.keys.iter().position(|known| *known == key.0);
                known.unwrap_or_else(|| {
                    header.keys.push(key.0.clone());
                    header.keys.len() - 1
                })
            })
            .collect();
        match icon {
            Icon::Site(icon) => header.sites.push(SiteEntry {
                host: icon.host.as_str().to_owned(),
                normal: icon.normal.as_ref().and_then(place),
                touch: icon.touch.as_ref().and_then(place),
                fetched_at: icon.fetched_at.0,
                ttl: icon.ttl.as_secs(),
                keys,
            }),
            Icon::Custom(icon) => {
                header
                    .customs
                    .extend(place(&icon.image).map(|image| CustomEntry {
                        image,
                        unused_since: icon.unused_since.map(|since| since.0),
                        keys,
                    }));
            }
        }
    }
    frame(PACK, &header, &images)
}

/// Checks every image. One that does not pass is left out, and the others stay.
pub(crate) fn decode(content: &[u8]) -> Result<Vec<Packed>, MessageError> {
    let (header, mut rest) = open_frame::<Header>(PACK, content)?;
    let mut images = Vec::with_capacity(header.images.len());
    for entry in &header.images {
        let (bytes, after) = rest
            .split_at_checked(entry.bytes)
            .ok_or(MessageError::Damaged)?;
        rest = after;
        let format = match entry.format {
            FormatEntry::Png => Format::Png,
            FormatEntry::Svg => Format::Svg {
                follows_text: false,
            },
            FormatEntry::SvgText => Format::Svg { follows_text: true },
        };
        images.push(CleanImage::check(format, bytes).ok().map(Image::new));
    }
    let image = |place: Option<usize>| images.get(place?).cloned().flatten();
    let keys = |places: &[usize]| {
        let names = places.iter().filter_map(|place| header.keys.get(*place));
        names.cloned().map(KeyId).collect::<Vec<_>>()
    };
    let sites = header.sites.iter().filter_map(|entry| {
        let icon = SiteIcon {
            host: Host::parse(&entry.host).ok()?,
            normal: image(entry.normal),
            touch: image(entry.touch),
            fetched_at: Timestamp(entry.fetched_at),
            ttl: Duration::from_secs(entry.ttl),
        };
        // One whose images did not pass is not one without images.
        let lost = !icon.has_image() && (entry.normal.is_some() || entry.touch.is_some());
        (!lost).then(|| (Icon::Site(icon), keys(&entry.keys)))
    });
    let customs = header.customs.iter().filter_map(|entry| {
        let icon = CustomIcon {
            image: image(Some(entry.image))?,
            unused_since: entry.unused_since.map(Timestamp),
        };
        Some((Icon::Custom(icon), keys(&entry.keys)))
    });
    Ok(sites.chain(customs).collect())
}

/// What kind of message it is, the length of its header, the header and the rest.
pub(crate) fn frame(kind: &[u8; 4], header: &impl Serialize, rest: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    #[expect(clippy::expect_used, reason = "plain structs of numbers and text")]
    let header = Zeroizing::new(serde_json::to_vec(header).expect("a header is always JSON"));
    let used = 8 + header.len() + rest.iter().map(|part| part.len()).sum::<usize>();
    // Of the final size from the start: growing would leave copies behind.
    let total = used.next_power_of_two().max(SMALLEST);
    let mut content = Zeroizing::new(Vec::with_capacity(total));
    content.extend_from_slice(kind);
    content.extend_from_slice(&(header.len() as u32).to_le_bytes());
    content.extend_from_slice(&header);
    for part in rest {
        content.extend_from_slice(part);
    }
    content.resize(total, 0);
    // OpenPGP compresses, and zeros would shrink to nothing.
    if getrandom::fill(&mut content[used..]).is_err() {
        tracing::warn!("no random bytes: the size of the icons is not hidden");
    }
    content
}

pub(crate) fn open_frame<'a, H: DeserializeOwned>(
    kind: &[u8; 4],
    content: &'a [u8],
) -> Result<(H, &'a [u8]), MessageError> {
    let content = content.strip_prefix(kind).ok_or(MessageError::Version)?;
    let (length, content) = content
        .split_first_chunk::<4>()
        .ok_or(MessageError::Damaged)?;
    let (header, rest) = content
        .split_at_checked(u32::from_le_bytes(*length) as usize)
        .ok_or(MessageError::Damaged)?;
    let header = serde_json::from_slice(header).map_err(|_| MessageError::Damaged)?;
    Ok((header, rest))
}
