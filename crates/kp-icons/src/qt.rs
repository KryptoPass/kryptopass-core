//! Rust side of the bridge to QML; the C++ side is in `native/`.
//!
//! QML asks for `image://org.kryptopass.icons/<path>`.

use crate::draw::{Color, Pixels};
use crate::icon::{IconRef, Kind};
use crate::service::IconsHandle;

/// The address of an icon for QML. It changes with the image and with the color of
/// the text, so QML asks again.
pub(crate) fn path(icon: &IconRef, kind: Kind, text: Color) -> String {
    unimplemented!()
}

/// Called on the image threads of Qt.
pub(crate) fn image(icons: &IconsHandle, path: &str, side: u32) -> Option<Pixels> {
    unimplemented!()
}
