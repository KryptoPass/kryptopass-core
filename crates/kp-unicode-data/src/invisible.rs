//! Which characters cannot be seen.
//!
//! The original draws every character in a browser and keeps the blank ones,
//! so its list depends on the fonts of one computer. Unicode's own properties
//! give the same answer on any of them, and cover characters not assigned yet.

use std::collections::BTreeSet;

use crate::{DataError, files, ucd};

/// Blank by design, though no property says so: the empty Braille pattern and
/// the mark that stands for an embedded object.
const BLANK: [char; 2] = ['\u{2800}', '\u{FFFC}'];
/// Invisible, but ordinary in any text.
const ORDINARY: [char; 3] = [' ', '\t', '\n'];

/// Spaces, controls and characters that Unicode says to draw as nothing.
pub fn build() -> Result<BTreeSet<char>, DataError> {
    let ignorable = ucd::with_property(
        files::DERIVED_CORE_PROPERTIES,
        "Default_Ignorable_Code_Point",
    )?;
    let spaces = ucd::with_property(files::PROP_LIST, "White_Space")?;
    let controls = ('\0'..='\u{9F}').filter(|character| character.is_control());
    let mut invisible: BTreeSet<char> = controls
        .chain(ignorable)
        .chain(spaces)
        .chain(BLANK)
        .collect();
    invisible.retain(|character| !ORDINARY.contains(character));
    Ok(invisible)
}
