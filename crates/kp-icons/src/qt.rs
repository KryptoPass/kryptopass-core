//! Rust side of the bridge to QML; the C++ side is in `native/`.
//!
//! QML asks for `image://org.kryptopass.icons/<kind>/site/<host>` or
//! `<kind>/custom/<SHA-256>`, as [`address`] writes it. It adds `?` and the color
//! of the text as `rrggbb`; after that, whatever makes it ask again, such as `.` and
//! how many times the icon changed.

#![allow(unsafe_code)]

use std::pin::Pin;

use crate::draw::Color;
use crate::icon::{Host, IconRef, ImageId, Kind};
use crate::service::IconsHandle;

const PROVIDER: &str = "org.kryptopass.icons";

#[allow(clippy::multiple_unsafe_ops_per_block)] // Of the generated code.
#[cxx::bridge(namespace = "kryptopass::icons")]
mod ffi {
    /// Empty if there is no image.
    struct Drawn {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    }

    extern "Rust" {
        type Source;
        fn draw(self: &Source, path: &str, side: u32) -> Drawn;
    }

    unsafe extern "C++" {
        include!("cxx-qt-lib/qqmlengine.h");
        #[namespace = ""]
        type QQmlEngine = cxx_qt_lib::QQmlEngine;

        include!("kp-icons/provider.h");
        fn install(engine: Pin<&mut QQmlEngine>, name: &str, source: Box<Source>);
    }
}

/// The icons of the moment: another vault opens, or none is open.
struct Source(Box<dyn Fn() -> Option<IconsHandle> + Send + Sync>);

/// Lets the QML of `engine` show the icons. `icons` gives those of the open vault.
pub fn install(
    engine: Pin<&mut cxx_qt_lib::QQmlEngine>,
    icons: impl Fn() -> Option<IconsHandle> + Send + Sync + 'static,
) {
    ffi::install(engine, PROVIDER, Box::new(Source(Box::new(icons))));
}

/// The address of an icon for QML, without the color of the text.
pub fn address(icon: &IconRef, kind: Kind) -> String {
    let kind = match kind {
        Kind::Normal => "normal",
        Kind::Touch => "touch",
    };
    match icon {
        IconRef::Site(host) => format!("image://{PROVIDER}/{kind}/site/{}", host.as_str()),
        IconRef::Custom(id) => {
            let id: String = id.0.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("image://{PROVIDER}/{kind}/custom/{id}")
        }
    }
}

impl Source {
    /// Called on the threads of the provider, never on the one that paints.
    fn draw(&self, path: &str, side: u32) -> ffi::Drawn {
        self.pixels(path, side).unwrap_or(ffi::Drawn {
            width: 0,
            height: 0,
            rgba: Vec::new(),
        })
    }

    fn pixels(&self, path: &str, side: u32) -> Option<ffi::Drawn> {
        let (icon, kind, text) = read(path)?;
        let pixels = (self.0)()?.get(&icon, kind)?.draw(side, text);
        Some(ffi::Drawn {
            width: pixels.width,
            height: pixels.height,
            rgba: pixels.rgba,
        })
    }
}

fn read(path: &str) -> Option<(IconRef, Kind, Color)> {
    let (path, query) = path.split_once('?')?;
    let mut parts = path.split('/');
    let kind = match parts.next()? {
        "normal" => Kind::Normal,
        "touch" => Kind::Touch,
        _ => return None,
    };
    let icon = match (parts.next()?, parts.next()?) {
        ("site", host) => IconRef::Site(Host::parse(host).ok()?),
        ("custom", id) => IconRef::Custom(ImageId(bytes(id)?)),
        _ => return None,
    };
    let [red, green, blue] = bytes(query.split('.').next()?)?;
    Some((icon, kind, Color { red, green, blue }))
}

/// Exactly `N` bytes written in hexadecimal.
fn bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, digits) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
    }
    Some(bytes)
}
