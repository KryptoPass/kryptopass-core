//! Any picture into a small and safe one, without metadata. The only place that makes one.
//!
//! What is a drawing stays an SVG; everything else becomes a PNG.

use std::io::Cursor;
use std::sync::Arc;

use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::imageops::{self, FilterType};
use image::{
    DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits,
    RgbaImage,
};
use thiserror::Error;
use usvg::roxmltree;
use zeroize::Zeroizing;

use crate::config::CleanConfig;
use crate::storage::message::{MAX_IMAGE_BYTES, MAX_PNG_SIDE, MAX_SVG_ELEMENTS};

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const ICO_SIGNATURE: &[u8] = &[0, 0, 1, 0];

/// Ways to give a color that the SVG reader does not know: it would paint black or
/// nothing in their place.
const UNKNOWN_COLORS: [&str; 7] = [
    ":root",
    "var(",
    "color(",
    "color-mix(",
    "light-dark(",
    // Also `oklab` and `oklch`.
    "lab(",
    "lch(",
];

/// A small image without metadata. Having one proves that it was made or checked here.
///
/// Its bytes never leave the crate, so no other SVG reader sees them: to show it
/// there is [`draw`](Self::draw).
#[derive(Clone, PartialEq, Eq)]
pub struct CleanImage {
    format: Format,
    /// Wiped when the last one that holds them lets go.
    bytes: Arc<Zeroizing<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Format {
    Png,
    Svg {
        /// Of a single color, and it asks for that of the text (`currentColor`).
        follows_text: bool,
    },
}

impl std::fmt::Debug for CleanImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CleanImage")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl CleanImage {
    fn new(format: Format, bytes: Vec<u8>) -> Self {
        Self {
            format,
            bytes: Arc::new(Zeroizing::new(bytes)),
        }
    }

    pub(crate) fn format(&self) -> Format {
        self.format
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Takes one from another device as it is, since changing a byte would change
    /// its [`ImageId`](crate::ImageId). Refuses what [`Cleaner`] would not make.
    pub(crate) fn check(format: Format, bytes: &[u8]) -> Result<Self, CleanError> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(CleanError::TooLarge);
        }
        match format {
            Format::Png => {
                check_png(bytes)?;
            }
            Format::Svg { .. } => {
                let text = std::str::from_utf8(bytes).map_err(|_| CleanError::Damaged)?;
                read_svg(text, MAX_SVG_ELEMENTS)?;
            }
        }
        Ok(Self::new(format, bytes.to_vec()))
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
    /// An SVG with text, with images inside or with colors of an unknown kind. Without
    /// them it would look broken.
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
        self.clean(raw, self.config.site_pixels)
    }

    /// Any image that came in as a file, which may be a photo.
    pub(crate) fn custom(&self, raw: &[u8]) -> Result<CleanImage, CleanError> {
        if raw.len() > self.config.custom_bytes {
            return Err(CleanError::TooLarge);
        }
        self.clean(raw, self.config.custom_pixels)
    }

    fn clean(&self, raw: &[u8], pixels: u64) -> Result<CleanImage, CleanError> {
        let (format, bytes) = match svg_text(raw) {
            Some(text) => self.svg(text)?,
            None => (Format::Png, self.png(raw, pixels)?),
        };
        if bytes.len() > self.config.bytes.min(MAX_IMAGE_BYTES) {
            return Err(CleanError::TooLarge);
        }
        Ok(CleanImage::new(format, bytes))
    }

    fn svg(&self, text: &str) -> Result<(Format, Vec<u8>), CleanError> {
        let lowercase = text.to_ascii_lowercase();
        if UNKNOWN_COLORS.iter().any(|color| lowercase.contains(color)) {
            return Err(CleanError::Unsupported);
        }
        let elements = self.config.svg_elements.min(MAX_SVG_ELEMENTS);
        let tree = read_svg(text, elements)?;
        let clean = tree.to_string(&usvg::WriteOptions {
            indent: usvg::Indent::None,
            ..usvg::WriteOptions::default()
        });
        // Repeated parts are written once each, so it may have grown.
        read_svg(&clean, elements)?;
        let follows_text = lowercase.contains("currentcolor") && one_color(&tree);
        Ok((Format::Svg { follows_text }, clean.into_bytes()))
    }

    fn png(&self, raw: &[u8], pixels: u64) -> Result<Vec<u8>, CleanError> {
        let picture = read_picture(raw, pixels)?;
        let side = self.config.png_side.min(MAX_PNG_SIDE);
        let picture = if picture.width().max(picture.height()) > side {
            let (width, height) = fit(picture.width(), picture.height(), side);
            let small = resize(multiply(picture), width, height);
            divide(small)
        } else {
            picture
        };
        let mut bytes = Vec::new();
        PngEncoder::new_with_quality(&mut bytes, CompressionType::Best, PngFilter::Adaptive)
            .write_image(
                picture.as_raw(),
                picture.width(),
                picture.height(),
                ExtendedColorType::Rgba8,
            )
            .map_err(|_| CleanError::Damaged)?;
        Ok(bytes)
    }
}

/// The text of the file, if it is an SVG.
fn svg_text(raw: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    (text.starts_with('<') && text.contains("<svg")).then_some(text)
}

/// Reads an SVG without opening anything else: no files, addresses or fonts.
pub(crate) fn read_svg(text: &str, max_elements: usize) -> Result<usvg::Tree, CleanError> {
    let options = roxmltree::ParsingOptions {
        // Some programs write one. Its entities are bounded by the reader.
        allow_dtd: true,
        nodes_limit: u32::try_from(max_elements.saturating_mul(8)).unwrap_or(u32::MAX),
        ..roxmltree::ParsingOptions::default()
    };
    let document =
        roxmltree::Document::parse_with_options(text, options).map_err(|error| match error {
            roxmltree::Error::NodesLimitReached => CleanError::TooLarge,
            _ => CleanError::Damaged,
        })?;
    let mut elements = 0;
    for element in document.descendants().filter(roxmltree::Node::is_element) {
        elements += 1;
        match element.tag_name().name() {
            // The reader would leave them out without a word.
            "text" | "image" => return Err(CleanError::Unsupported),
            // Inside a `switch` there is something else to draw in its place.
            "foreignObject"
                if element
                    .parent()
                    .is_none_or(|parent| parent.tag_name().name() != "switch") =>
            {
                return Err(CleanError::Unsupported);
            }
            _ => {}
        }
    }
    if elements > max_elements {
        return Err(CleanError::TooLarge);
    }
    let options = usvg::Options {
        image_href_resolver: usvg::ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..usvg::Options::default()
    };
    let tree = usvg::Tree::from_xmltree(&document, &options).map_err(|error| match error {
        usvg::Error::ElementsLimitReached => CleanError::TooLarge,
        _ => CleanError::Damaged,
    })?;
    if tree.root().has_children() {
        Ok(tree)
    } else {
        Err(CleanError::Damaged)
    }
}

/// Whether everything is painted with one plain color.
fn one_color(tree: &usvg::Tree) -> bool {
    fn paints(group: &usvg::Group, seen: &mut Option<usvg::Color>) -> bool {
        group.children().iter().all(|node| match node {
            usvg::Node::Group(group) => paints(group, seen),
            usvg::Node::Path(path) => {
                let fill = path.fill().map(usvg::Fill::paint);
                let stroke = path.stroke().map(usvg::Stroke::paint);
                fill.into_iter().chain(stroke).all(|paint| match paint {
                    usvg::Paint::Color(color) => *seen.get_or_insert(*color) == *color,
                    _ => false,
                })
            }
            usvg::Node::Image(_) | usvg::Node::Text(_) => false,
        })
    }
    let mut seen = None;
    paints(tree.root(), &mut seen) && seen.is_some()
}

fn read_picture(raw: &[u8], pixels: u64) -> Result<RgbaImage, CleanError> {
    let largest;
    let raw = if raw.starts_with(ICO_SIGNATURE) {
        largest = largest_of_ico(raw)?;
        &largest
    } else {
        raw
    };
    let mut reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| CleanError::Unknown)?;
    if !matches!(
        reader.format(),
        Some(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP | ImageFormat::Ico)
    ) {
        return Err(CleanError::Unknown);
    }
    let mut limits = Limits::no_limits();
    // Eight bytes for each pixel of the deepest format, and as much again to work.
    limits.max_alloc = Some(pixels.saturating_mul(16));
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(clean_error)?;
    let (width, height) = decoder.dimensions();
    if u64::from(width) * u64::from(height) > pixels {
        return Err(CleanError::TooLarge);
    }
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut picture = DynamicImage::from_decoder(decoder).map_err(clean_error)?;
    picture.apply_orientation(orientation);
    let picture = picture.into_rgba8();
    if picture.width() == 0 || picture.height() == 0 {
        return Err(CleanError::Damaged);
    }
    Ok(picture)
}

fn clean_error(error: image::ImageError) -> CleanError {
    match error {
        image::ImageError::Limits(_) => CleanError::TooLarge,
        image::ImageError::Unsupported(_) => CleanError::Unknown,
        _ => CleanError::Damaged,
    }
}

/// The same ICO with its largest image alone. Left to choose, the decoder prefers
/// the one with most colors, even if it is the smallest.
fn largest_of_ico(raw: &[u8]) -> Result<Vec<u8>, CleanError> {
    const HEADER: usize = 6;
    const ENTRY: usize = 16;
    let count = raw
        .get(4..HEADER)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or(CleanError::Damaged)?;
    let side = |byte: u8| if byte == 0 { 256 } else { u32::from(byte) };
    let entry = raw
        .get(HEADER..)
        .ok_or(CleanError::Damaged)?
        .chunks_exact(ENTRY)
        .take(count.into())
        .max_by_key(|entry| (side(entry[0]) * side(entry[1]), entry[6]))
        .ok_or(CleanError::Damaged)?;
    let number = |at: usize| {
        entry
            .get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, |bytes| u32::from_le_bytes(bytes) as usize)
    };
    let (length, offset) = (number(8), number(12));
    let image = offset
        .checked_add(length)
        .and_then(|end| raw.get(offset..end))
        .ok_or(CleanError::Damaged)?;
    let mut alone = Vec::with_capacity(HEADER + ENTRY + image.len());
    alone.extend_from_slice(ICO_SIGNATURE);
    alone.extend_from_slice(&1_u16.to_le_bytes());
    alone.extend_from_slice(&entry[..12]);
    alone.extend_from_slice(&((HEADER + ENTRY) as u32).to_le_bytes());
    alone.extend_from_slice(image);
    Ok(alone)
}

/// Reads a PNG that [`Cleaner`] made: RGBA of 8 bits and its three chunks alone, so
/// it carries no text, color profile, animation or data after its end.
pub(crate) fn check_png(png: &[u8]) -> Result<RgbaImage, CleanError> {
    let mut rest = png.strip_prefix(PNG_SIGNATURE).ok_or(CleanError::Unknown)?;
    let mut previous: Option<[u8; 4]> = None;
    while previous != Some(*b"IEND") {
        let (length, after) = rest.split_first_chunk::<4>().ok_or(CleanError::Damaged)?;
        let length = u32::from_be_bytes(*length) as usize;
        let (body, after) = length
            .checked_add(4)
            .and_then(|length| after.split_at_checked(length))
            .ok_or(CleanError::Damaged)?;
        let (crc, after) = after.split_first_chunk::<4>().ok_or(CleanError::Damaged)?;
        if crc32fast::hash(body) != u32::from_be_bytes(*crc) {
            return Err(CleanError::Damaged);
        }
        let (kind, data) = body.split_first_chunk::<4>().ok_or(CleanError::Damaged)?;
        match (previous.as_ref(), kind) {
            (None, b"IHDR") => check_header(data)?,
            (Some(b"IHDR" | b"IDAT"), b"IDAT") => {}
            (Some(b"IDAT"), b"IEND") if data.is_empty() && after.is_empty() => {}
            _ => return Err(CleanError::Damaged),
        }
        previous = Some(*kind);
        rest = after;
    }
    image::load_from_memory_with_format(png, ImageFormat::Png)
        .map(DynamicImage::into_rgba8)
        .map_err(|_| CleanError::Damaged)
}

fn check_header(data: &[u8]) -> Result<(), CleanError> {
    // Width, height, 8 bits, RGBA, and no interlacing.
    let (size, [8, 6, 0, 0, 0]) = data.split_first_chunk::<8>().ok_or(CleanError::Damaged)? else {
        return Err(CleanError::Damaged);
    };
    let (width, height) = size.split_at(4);
    for side in [width, height] {
        let side = side.try_into().map_or(0, u32::from_be_bytes);
        if side == 0 || side > MAX_PNG_SIDE {
            return Err(CleanError::TooLarge);
        }
    }
    Ok(())
}

/// The size with the same shape whose longest side is `side`.
pub(crate) fn fit(width: u32, height: u32, side: u32) -> (u32, u32) {
    let longest = u64::from(width.max(height)).max(1);
    let scale = |length: u32| {
        let scaled = (u64::from(length) * u64::from(side) + longest / 2) / longest;
        u32::try_from(scaled).unwrap_or(side).max(1)
    };
    (scale(width), scale(height))
}

/// Of colors multiplied by their alpha, or the edges take the color of what is
/// transparent.
pub(crate) fn resize(picture: RgbaImage, width: u32, height: u32) -> RgbaImage {
    if picture.dimensions() == (width, height) {
        return picture;
    }
    imageops::resize(&picture, width, height, FilterType::Lanczos3)
}

/// Multiplies each color by its alpha.
pub(crate) fn multiply(mut picture: RgbaImage) -> RgbaImage {
    for pixel in picture.pixels_mut() {
        let [red, green, blue, alpha] = pixel.0;
        let by_alpha = |color: u8| ((u16::from(color) * u16::from(alpha) + 127) / 255) as u8;
        pixel.0 = [by_alpha(red), by_alpha(green), by_alpha(blue), alpha];
    }
    picture
}

fn divide(mut picture: RgbaImage) -> RgbaImage {
    for pixel in picture.pixels_mut() {
        let [red, green, blue, alpha] = pixel.0;
        if alpha == 0 {
            pixel.0 = [0; 4];
            continue;
        }
        let by_alpha = |color: u8| {
            ((u32::from(color) * 255 + u32::from(alpha) / 2) / u32::from(alpha)).min(255) as u8
        };
        pixel.0 = [by_alpha(red), by_alpha(green), by_alpha(blue), alpha];
    }
    picture
}
