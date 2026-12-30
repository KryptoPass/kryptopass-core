//! The content of a pack: many icons or one, on disk or between devices.
//!
//! A header, the images one after another and random bytes up to the next power of
//! two, since the exact size of an image tells which site it is of.

use thiserror::Error;

use crate::icon::Icon;

/// Largest image the format admits. Not an option: a device with its own limit would
/// refuse the icons of another.
pub(crate) const MAX_PNG_SIDE: u32 = 512;
pub(crate) const MAX_SVG_ELEMENTS: usize = 10_000;
pub(crate) const MAX_IMAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub(crate) enum MessageError {
    #[error("the pack is from another version")]
    Version,
    #[error("the pack is damaged")]
    Damaged,
}

pub(crate) fn encode(icons: &[&Icon]) -> Vec<u8> {
    unimplemented!()
}

/// Checks every image. One that does not pass is left out, and the others stay.
pub(crate) fn decode(content: &[u8]) -> Result<Vec<Icon>, MessageError> {
    unimplemented!()
}
