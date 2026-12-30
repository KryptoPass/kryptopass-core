//! Any picture into a small and safe one, without metadata. The only place that makes one.
//!
//! What is a drawing stays an SVG; everything else becomes a PNG.

use std::sync::Arc;

use thiserror::Error;

use crate::config::CleanConfig;

/// A small image without metadata. Having one proves that it was made or checked here.
///
/// Its bytes never leave the crate, so no other SVG reader sees them: to show it
/// there is [`draw`](Self::draw).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanImage {
    format: Format,
    bytes: Arc<[u8]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Format {
    Png,
    Svg {
        /// Of a single color, and it asks for that of the text (`currentColor`).
        follows_text: bool,
    },
}

impl CleanImage {
    pub(crate) fn format(&self) -> Format {
        self.format
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Takes one from another device as it is, since changing a byte would change
    /// its [`ImageId`](crate::ImageId). Refuses what [`Cleaner`] would not make.
    pub(crate) fn check(format: Format, bytes: &[u8]) -> Result<Self, CleanError> {
        unimplemented!()
    }
}

#[derive(Debug, Error)]
pub enum CleanError {
    #[error("not an image of a known format")]
    Unknown,
    #[error("the image is too large")]
    TooLarge,
    #[error("the image is damaged")]
    Damaged,
    /// An SVG with text or with images inside. Without them it would look broken.
    #[error("the drawing uses something that cannot be shown")]
    Unsupported,
}

/// Reads and writes again, always. Heavy: not for the thread of the service.
#[derive(Clone)]
pub(crate) struct Cleaner {
    config: CleanConfig,
}

impl Cleaner {
    pub(crate) fn new(config: CleanConfig) -> Self {
        Self { config }
    }

    /// An image as a site gave it: SVG, PNG, JPEG, WebP or ICO.
    pub(crate) fn site(&self, raw: &[u8]) -> Result<CleanImage, CleanError> {
        unimplemented!()
    }

    /// Any image that came in as a file, which may be a photo.
    pub(crate) fn custom(&self, raw: &[u8]) -> Result<CleanImage, CleanError> {
        unimplemented!()
    }
}
