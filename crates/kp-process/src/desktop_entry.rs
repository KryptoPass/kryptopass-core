//! Installed applications, as the freedesktop Desktop Entry Specification
//! describes them: `<id>.desktop` files under `$XDG_DATA_HOME/applications`
//! and each `$XDG_DATA_DIRS/applications`, the first directory winning.
//!
//! Only what names a program is read: `Name` (localized), `Icon`, `Exec` and
//! `TryExec`. Every read is bounded and nothing is executed.

use std::io::Read;
use std::path::{Path, PathBuf};

/// Upper bound for one `.desktop` file.
const MAX_ENTRY_BYTES: u64 = 64 * 1024;
/// Upper bound for files looked at when searching by program.
const MAX_SCANNED_ENTRIES: usize = 4096;
/// Longest desktop ID accepted (file name without `.desktop`).
const MAX_ID_BYTES: usize = 255;

/// The parts of a desktop entry that name a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopEntry {
    /// Desktop ID: the file name without `.desktop` (`org.kde.konsole`).
    pub id: String,
    /// `Name` in the person's language, or the untranslated one.
    pub name: String,
    pub icon: Option<String>,
    /// File name of the program `Exec` starts (`konsole`).
    pub exec_program: Option<String>,
    /// File name of `TryExec`.
    pub try_exec_program: Option<String>,
    /// `NoDisplay=true`: a helper such as a URL handler, not how the
    /// application presents itself.
    pub no_display: bool,
}

impl DesktopEntry {
    /// Whether this entry starts `program` (a file name, not a path).
    pub fn starts(&self, program: &str) -> bool {
        !program.is_empty()
            && (self.exec_program.as_deref() == Some(program)
                || self.try_exec_program.as_deref() == Some(program))
    }
}

/// Where applications are looked up. [`XdgApps`] is the real one; [`NoApps`]
/// knows none.
pub trait AppCatalog {
    /// The entry whose desktop ID is `id`.
    fn by_id(&self, id: &str) -> Option<DesktopEntry>;
    /// The first shown entry (not `NoDisplay`) whose `Exec` or `TryExec`
    /// starts `program`.
    fn by_program(&self, program: &str) -> Option<DesktopEntry>;
}

/// A catalog without applications.
pub struct NoApps;

impl AppCatalog for NoApps {
    fn by_id(&self, _id: &str) -> Option<DesktopEntry> {
        None
    }

    fn by_program(&self, _program: &str) -> Option<DesktopEntry> {
        None
    }
}

/// The applications installed for this user and system.
pub struct XdgApps {
    directories: Vec<PathBuf>,
    /// `Name[...]` keys to try, most specific first.
    locale_keys: Vec<String>,
}

impl XdgApps {
    /// Directories from `XDG_DATA_HOME` and `XDG_DATA_DIRS` (with the
    /// specification's defaults) and the language from `LC_ALL`,
    /// `LC_MESSAGES` or `LANG`.
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| home.map(|home| home.join(".local/share")));
        let data_dirs = std::env::var("XDG_DATA_DIRS")
            .ok()
            .filter(|dirs| !dirs.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
        let mut directories: Vec<PathBuf> = data_home.into_iter().collect();
        directories.extend(
            data_dirs
                .split(':')
                .map(PathBuf::from)
                .filter(|path| path.is_absolute()),
        );
        let directories = directories
            .into_iter()
            .map(|directory| directory.join("applications"))
            .collect();
        let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| !value.is_empty())
            .unwrap_or_default();
        Self {
            directories,
            locale_keys: locale_keys(&locale),
        }
    }

    fn read(&self, path: &Path, id: &str) -> Option<DesktopEntry> {
        let mut file = std::fs::File::open(path).ok()?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_ENTRY_BYTES)
            .read_to_end(&mut bytes)
            .ok()?;
        parse(&String::from_utf8_lossy(&bytes), id, &self.locale_keys)
    }
}

impl AppCatalog for XdgApps {
    fn by_id(&self, id: &str) -> Option<DesktopEntry> {
        if !is_valid_id(id) {
            return None;
        }
        self.directories
            .iter()
            .find_map(|directory| self.read(&directory.join(format!("{id}.desktop")), id))
    }

    fn by_program(&self, program: &str) -> Option<DesktopEntry> {
        if program.is_empty() || program.contains('/') {
            return None;
        }
        let mut scanned = 0;
        for directory in &self.directories {
            let Ok(listing) = std::fs::read_dir(directory) else {
                continue;
            };
            for item in listing.flatten() {
                scanned += 1;
                if scanned > MAX_SCANNED_ENTRIES {
                    return None;
                }
                let file_name = item.file_name();
                let Some(id) = file_name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".desktop"))
                else {
                    continue;
                };
                if let Some(entry) = self.read(&item.path(), id)
                    && !entry.no_display
                    && entry.starts(program)
                {
                    return Some(entry);
                }
            }
        }
        None
    }
}

fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// `Name[...]` keys for a POSIX locale, most specific first, as the
/// specification orders them: `lang_COUNTRY@MODIFIER`, `lang_COUNTRY`,
/// `lang@MODIFIER`, `lang`.
fn locale_keys(locale: &str) -> Vec<String> {
    if locale.is_empty() || locale == "C" || locale == "POSIX" {
        return Vec::new();
    }
    let (rest, modifier) = match locale.split_once('@') {
        Some((rest, modifier)) => (rest, Some(modifier)),
        None => (locale, None),
    };
    let rest = rest.split('.').next().unwrap_or(rest);
    let (lang, country) = match rest.split_once('_') {
        Some((lang, country)) => (lang, Some(country)),
        None => (rest, None),
    };
    let mut keys = Vec::new();
    if let (Some(country), Some(modifier)) = (country, modifier) {
        keys.push(format!("{lang}_{country}@{modifier}"));
    }
    if let Some(country) = country {
        keys.push(format!("{lang}_{country}"));
    }
    if let Some(modifier) = modifier {
        keys.push(format!("{lang}@{modifier}"));
    }
    keys.push(lang.to_owned());
    keys
}

/// Reads the `[Desktop Entry]` group. `None` for hidden entries, other types
/// than `Application` and entries without a name.
fn parse(text: &str, id: &str, locale_keys: &[String]) -> Option<DesktopEntry> {
    let mut in_group = false;
    let mut name = None;
    let mut localized: Vec<Option<String>> = vec![None; locale_keys.len()];
    let mut icon = None;
    let mut exec = None;
    let mut try_exec = None;
    let mut no_display = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_group = line == "[Desktop Entry]";
            continue;
        }
        if !in_group || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), unescape(value.trim()));
        match key {
            "Name" => name = Some(value),
            "Icon" => icon = Some(value),
            "Exec" => exec = Some(value),
            "TryExec" => try_exec = Some(value),
            "Hidden" if value == "true" => return None,
            "NoDisplay" => no_display = value == "true",
            "Type" if value != "Application" => return None,
            _ => {
                if let Some(locale) = key
                    .strip_prefix("Name[")
                    .and_then(|rest| rest.strip_suffix(']'))
                    && let Some(index) = locale_keys.iter().position(|wanted| wanted == locale)
                {
                    localized[index] = Some(value);
                }
            }
        }
    }
    let name = localized
        .into_iter()
        .flatten()
        .next()
        .or(name)
        .filter(|name| !name.trim().is_empty())?;
    Some(DesktopEntry {
        id: id.to_owned(),
        name,
        icon: icon.filter(|icon| !icon.is_empty()),
        exec_program: exec.as_deref().and_then(exec_program),
        try_exec_program: try_exec.as_deref().and_then(file_name),
        no_display,
    })
}

/// The `\s`, `\n`, `\t`, `\r` and `\\` escapes of string values.
fn unescape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match characters.next() {
            Some('s') => output.push(' '),
            Some('n') => output.push('\n'),
            Some('t') => output.push('\t'),
            Some('r') => output.push('\r'),
            Some(other) => output.push(other),
            None => {}
        }
    }
    output
}

/// File name of the program an `Exec` line starts, past a leading `env` and
/// its `NAME=value` assignments.
fn exec_program(exec: &str) -> Option<String> {
    let mut words = exec.split_whitespace().map(|word| word.trim_matches('"'));
    let mut word = words.next()?;
    if file_name(word).as_deref() == Some("env") {
        word = words.find(|word| !word.contains('=') && !word.starts_with('-'))?;
    }
    file_name(word)
}

fn file_name(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}
