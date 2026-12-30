//! From a clean image to pixels, the same on every platform.

use resvg::tiny_skia::{Pixmap, Transform};

use crate::clean::{CleanImage, Format, check_png, fit, multiply, read_svg, resize};
use crate::storage::message::MAX_SVG_ELEMENTS;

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
        let side = side.max(1);
        let drawn = match self.format() {
            Format::Png => draw_png(self.bytes(), side),
            Format::Svg { follows_text } => {
                draw_svg(self.bytes(), side, follows_text.then_some(text))
            }
        };
        // It was read when it was made or checked, so this is for an absurd `side`.
        drawn.unwrap_or_else(|| Pixels {
            width: 1,
            height: 1,
            rgba: vec![0; 4],
        })
    }
}

fn draw_png(bytes: &[u8], side: u32) -> Option<Pixels> {
    let picture = multiply(check_png(bytes).ok()?);
    let (width, height) = picture.dimensions();
    let picture = if width.max(height) > side {
        let (width, height) = fit(width, height, side);
        resize(picture, width, height)
    } else {
        picture
    };
    Some(Pixels {
        width: picture.width(),
        height: picture.height(),
        rgba: picture.into_raw(),
    })
}

fn draw_svg(bytes: &[u8], side: u32, color: Option<Color>) -> Option<Pixels> {
    let tree = read_svg(std::str::from_utf8(bytes).ok()?, MAX_SVG_ELEMENTS).ok()?;
    let size = tree.size();
    let scale = side as f32 / size.width().max(size.height());
    let length = |side: f32| (side * scale).round().max(1.0) as u32;
    let mut canvas = Pixmap::new(length(size.width()), length(size.height()))?;
    resvg::render(
        &tree,
        Transform::from_scale(scale, scale),
        &mut canvas.as_mut(),
    );
    let (width, height) = (canvas.width(), canvas.height());
    let mut rgba = canvas.take();
    if let Some(color) = color {
        for pixel in rgba.chunks_exact_mut(4) {
            let alpha = u16::from(pixel[3]);
            for (byte, color) in pixel.iter_mut().zip([color.red, color.green, color.blue]) {
                *byte = ((u16::from(color) * alpha + 127) / 255) as u8;
            }
        }
    }
    Some(Pixels {
        width,
        height,
        rgba,
    })
}
