//! Which characters each language uses, according to the translations of
//! VS Code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::{fs, io};

use crate::DataError;
use crate::ucd::{character, lines};

/// Reads `locales.txt`: the characters of each locale.
pub fn parse(file: &str) -> Result<BTreeMap<String, BTreeSet<char>>, DataError> {
    lines(file)
        .map(|(line, locale, characters)| {
            let characters = characters
                .split_whitespace()
                .map(character)
                .collect::<Option<_>>()
                .ok_or_else(|| DataError::Line(line.to_owned()))?;
            Ok((locale.to_owned(), characters))
        })
        .collect()
}

/// The characters used by every language pack in a checkout of
/// `microsoft/vscode-loc`, by locale.
pub fn from_language_packs(checkout: &Path) -> io::Result<BTreeMap<String, BTreeSet<char>>> {
    let mut locales = BTreeMap::new();
    for entry in fs::read_dir(checkout.join("i18n"))? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(locale) = name
            .to_str()
            .and_then(|name| name.strip_prefix("vscode-language-pack-"))
        {
            let mut used = BTreeSet::new();
            collect(&entry.path(), &mut used)?;
            locales.insert(locale.to_owned(), used);
        }
    }
    Ok(locales)
}

/// Adds the characters of every JSON file under `directory`.
fn collect(directory: &Path, used: &mut BTreeSet<char>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect(&path, used)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            used.extend(fs::read_to_string(&path)?.chars());
        }
    }
    Ok(())
}
