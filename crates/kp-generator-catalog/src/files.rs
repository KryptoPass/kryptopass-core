//! Where profiles are kept in a directory.

use std::io;
use std::path::{Path, PathBuf};

/// Every `<name>.toml` and `<language>/<name>.toml`, sorted, with its path
/// without the extension as its id.
pub(crate) fn profiles(root: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    for path in children(root)? {
        if path.is_dir() {
            let language = name(path.file_name());
            for path in children(&path)? {
                if let Some(id) = id(&path) {
                    found.push((format!("{language}/{id}"), path));
                }
            }
        } else if let Some(id) = id(&path) {
            found.push((id, path));
        }
    }
    found.sort_unstable();
    Ok(found)
}

fn children(directory: &Path) -> io::Result<Vec<PathBuf>> {
    std::fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect()
}

fn id(path: &Path) -> Option<String> {
    let is_profile = path.extension().is_some_and(|it| it == "toml") && path.is_file();
    is_profile.then(|| name(path.file_stem()))
}

fn name(part: Option<&std::ffi::OsStr>) -> String {
    part.unwrap_or_default().to_string_lossy().into_owned()
}
