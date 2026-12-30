//! From a clean image to pixels, the same on every platform.

use crate::clean::CleanImage;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Color {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
}

/// RGBA with the color already multiplied by the alpha, as Qt and Android take it.
#[derive(Clone, Debug)]
pub struct Pixels {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl CleanImage {
    /// Draws it to fit in a square of `side` pixels: an SVG at that very size, a
    /// PNG never larger than it is.
    ///
    /// `text` is the color of the text around it. Only an icon that asks for it
    /// uses it. Call it where images are decoded, not where the screen is painted.
    pub fn draw(&self, side: u32, text: Color) -> Pixels {
        unimplemented!()
    }
}
