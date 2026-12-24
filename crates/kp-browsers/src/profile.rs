//! What a browser's profiles say about the extension. They are only read.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::files;

/// Chromium's `ManifestLocation::kExternalPref`: installed from our file.
const FROM_EXTERNAL_FILE: i64 = 2;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Preferences {
    extensions: Extensions,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Extensions {
    settings: HashMap<String, Setting>,
    external_uninstalls: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Setting {
    location: Option<i64>,
}

#[derive(Default)]
pub struct Found {
    pub installed: bool,
    pub refused: bool,
}

/// Looks in every profile of the browser: one with the extension is enough.
pub fn look(folder: &Path, id: &str) -> Found {
    let mut found = Found::default();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        for name in ["Preferences", "Secure Preferences"] {
            let Some(Preferences { extensions }) = files::read_json(&entry.path().join(name))
            else {
                continue;
            };
            found.installed |= extensions
                .settings
                .get(id)
                .is_some_and(|setting| setting.location == Some(FROM_EXTERNAL_FILE));
            found.refused |= extensions
                .external_uninstalls
                .iter()
                .any(|refused| refused == id);
        }
    }
    found
}
