//! A compiled gettext catalog (`.mo`) read without Qt or the C library's
//! gettext, for processes that have no KI18n: the pinentry, command-line
//! tools. It reads the same file KI18n reads, with the same rules: context as
//! `context\x04text`, plural forms from the catalog's `Plural-Forms` header,
//! and the language from `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` or `LANG`.

use std::collections::HashMap;
use std::ffi::CString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::kuit::plain;
use crate::plural::Plural;
use crate::{Argument, Message, Translator};

/// Largest catalog file read.
const MAX_CATALOG_BYTES: u64 = 32 * 1024 * 1024;
/// Longest locale name accepted.
const MAX_LOCALE: usize = 64;
/// `.mo` magic number, as written on a little-endian machine.
const MAGIC: u32 = 0x9504_12de;
/// Separates context from text in a catalog key.
const CONTEXT_SEPARATOR: char = '\u{4}';

/// The translations of one domain in one language.
#[derive(Default)]
struct Loaded {
    /// `[context \x04] singular` → forms.
    messages: HashMap<String, Vec<String>>,
    plural: Option<Plural>,
}

/// One gettext domain, read from the first directory that has it.
pub struct GettextCatalog {
    domain: String,
    directories: Vec<PathBuf>,
    loaded: RwLock<Loaded>,
}

impl GettextCatalog {
    /// The catalog `<directory>/<language>/LC_MESSAGES/<domain>.mo` for the
    /// language of the environment. Also takes the environment's date format
    /// (`LC_TIME`) for [`Translator::format_date`]: meant for a process with
    /// one language.
    pub fn new(domain: &str, directories: Vec<PathBuf>) -> Self {
        let catalog = Self {
            domain: domain.to_owned(),
            directories,
            loaded: RwLock::new(Loaded::default()),
        };
        set_process_locale("");
        catalog.load(&environment_languages());
        catalog
    }

    /// `share/locale` of the prefix `executable` is installed in
    /// (`<prefix>/bin`, `<prefix>/lib*/libexec/...`), then `XDG_DATA_HOME` and
    /// `XDG_DATA_DIRS`, as KI18n looks them up.
    pub fn standard_directories(executable: Option<&Path>) -> Vec<PathBuf> {
        let mut directories: Vec<PathBuf> = executable
            .into_iter()
            .flat_map(|path| path.ancestors().skip(1).take(4))
            .map(|prefix| prefix.join("share/locale"))
            .filter(|directory| directory.is_dir())
            .take(1)
            .collect();
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            });
        directories.extend(data_home.map(|path| path.join("locale")));
        let data_dirs = std::env::var("XDG_DATA_DIRS")
            .ok()
            .filter(|dirs| !dirs.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
        directories.extend(
            data_dirs
                .split(':')
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join("locale")),
        );
        directories
    }

    /// Switches to `locale` (`es_ES.UTF-8`), as a requester announces it.
    /// Malformed names are ignored.
    pub fn set_language(&self, locale: &str) {
        let valid = !locale.is_empty()
            && locale.len() <= MAX_LOCALE
            && locale.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'@' | b'-')
            });
        if !valid {
            return;
        }
        set_process_locale(locale);
        self.load(&candidates(locale));
    }

    fn format_argument(&self, argument: &Argument) -> String {
        match argument {
            Argument::Text(text) => text.clone(),
            Argument::Integer(value) => format_integer(*value),
            Argument::Unsigned(value) => format_integer(i64::try_from(*value).unwrap_or(i64::MAX)),
        }
    }

    fn load(&self, languages: &[String]) {
        let found = languages.iter().find_map(|language| {
            self.directories.iter().find_map(|directory| {
                let path = directory
                    .join(language)
                    .join("LC_MESSAGES")
                    .join(format!("{}.mo", self.domain));
                read_catalog(&path)
            })
        });
        if let Ok(mut loaded) = self.loaded.write() {
            *loaded = found.unwrap_or_default();
        }
    }
}

impl Translator for GettextCatalog {
    fn translate(&self, message: &Message) -> String {
        let Ok(loaded) = self.loaded.read() else {
            return message.source();
        };
        let key = match message.context() {
            Some(context) => format!("{context}{CONTEXT_SEPARATOR}{}", message.text()),
            None => message.text().to_owned(),
        };
        let format = |argument: &Argument| self.format_argument(argument);
        let Some(forms) = loaded.messages.get(&key) else {
            return message.fill_with(&plain(message.template()), format);
        };
        let index = match (message.plural_text(), message.count()) {
            (Some(_), Some(count)) => loaded
                .plural
                .as_ref()
                .unwrap_or(&Plural::germanic())
                .evaluate(count),
            _ => 0,
        };
        let form = usize::try_from(index)
            .ok()
            .and_then(|index| forms.get(index))
            .filter(|form| !form.is_empty());
        match form {
            Some(form) => message.fill_with(&plain(form), format),
            None => message.fill_with(&plain(message.template()), format),
        }
    }

    fn format_date(&self, year: i32, month: u32, day: u32) -> String {
        natural_date(year, month, day)
    }
}

/// Languages to try, most specific first: `LANGUAGE` (a `:` list) unless the
/// locale is `C`, then `LC_ALL`, `LC_MESSAGES`, `LANG`.
fn environment_languages() -> Vec<String> {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .unwrap_or_default();
    if locale.is_empty() || locale == "C" || locale == "POSIX" {
        return Vec::new();
    }
    let mut languages: Vec<String> = std::env::var("LANGUAGE")
        .unwrap_or_default()
        .split(':')
        .filter(|language| !language.is_empty())
        .flat_map(candidates)
        .collect();
    languages.extend(candidates(&locale));
    languages
}

/// `es_ES.UTF-8@euro` → `es_ES@euro`, `es_ES`, `es@euro`, `es`.
fn candidates(locale: &str) -> Vec<String> {
    let (rest, modifier) = match locale.split_once('@') {
        Some((rest, modifier)) => (rest, Some(modifier)),
        None => (locale, None),
    };
    let rest = rest.split('.').next().unwrap_or(rest);
    let (language, country) = match rest.split_once('_') {
        Some((language, country)) => (language, Some(country)),
        None => (rest, None),
    };
    if language.is_empty() || language == "C" || language == "POSIX" {
        return Vec::new();
    }
    let mut names = Vec::new();
    if let (Some(country), Some(modifier)) = (country, modifier) {
        names.push(format!("{language}_{country}@{modifier}"));
    }
    if let Some(country) = country {
        names.push(format!("{language}_{country}"));
    }
    if let Some(modifier) = modifier {
        names.push(format!("{language}@{modifier}"));
    }
    names.push(language.to_owned());
    names
}

fn read_catalog(path: &Path) -> Option<Loaded> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_CATALOG_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    parse_catalog(&bytes)
}

/// Reads a `.mo` file of either byte order. `None` when it is malformed.
fn parse_catalog(bytes: &[u8]) -> Option<Loaded> {
    let word = |offset: usize, big: bool| -> Option<u32> {
        let raw: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    };
    let big = match word(0, false)? {
        MAGIC => false,
        _ if word(0, true)? == MAGIC => true,
        _ => return None,
    };
    let at = |offset: usize| -> Option<usize> { usize::try_from(word(offset, big)?).ok() };
    let count = at(8)?;
    let originals = at(12)?;
    let translations = at(16)?;
    let string = |table: usize, index: usize| -> Option<&[u8]> {
        let entry = table.checked_add(index.checked_mul(8)?)?;
        let length = at(entry)?;
        let offset = at(entry + 4)?;
        bytes.get(offset..offset.checked_add(length)?)
    };

    let mut loaded = Loaded::default();
    for index in 0..count {
        let original = String::from_utf8_lossy(string(originals, index)?);
        let translation = String::from_utf8_lossy(string(translations, index)?);
        // A plural original is `singular\0plural`; the key is the singular.
        let key = original.split('\0').next().unwrap_or_default();
        if key.is_empty() {
            loaded.plural = translation
                .lines()
                .find_map(|line| line.strip_prefix("Plural-Forms:"))
                .and_then(Plural::parse_header);
            continue;
        }
        let forms = translation.split('\0').map(str::to_owned).collect();
        loaded.messages.insert(key.to_owned(), forms);
    }
    Some(loaded)
}

/// Sets the C library's date and number language; `""` takes the
/// environment's.
fn set_process_locale(locale: &str) {
    let Ok(locale) = CString::new(locale) else {
        return;
    };
    // SAFETY: a valid NUL-terminated name.
    unsafe {
        libc::setlocale(libc::LC_TIME, locale.as_ptr());
    }
    // SAFETY: as above. setlocale is process-wide: this catalog is meant for
    // single-language processes that format on the thread that sets it.
    unsafe {
        libc::setlocale(libc::LC_NUMERIC, locale.as_ptr());
    }
}

/// A signed integer with the current locale's thousands separator.
fn format_integer(value: i64) -> String {
    let digits = value.unsigned_abs().to_string();
    // SAFETY: localeconv returns a static lconv valid until the next locale call.
    let conversion = unsafe { libc::localeconv() };
    if conversion.is_null() {
        return value.to_string();
    }
    // SAFETY: `conversion` is non-null and points to the static lconv.
    let separator_pointer = unsafe { (*conversion).thousands_sep };
    // SAFETY: `conversion` is non-null and points to the static lconv.
    let grouping_pointer = unsafe { (*conversion).grouping };
    let separator = if separator_pointer.is_null() {
        ""
    } else {
        // SAFETY: localeconv's separator is a NUL-terminated C string.
        unsafe { std::ffi::CStr::from_ptr(separator_pointer) }
            .to_str()
            .unwrap_or("")
    };
    let grouping: Vec<u8> = if grouping_pointer.is_null() {
        Vec::new()
    } else {
        let mut bytes = Vec::new();
        for index in 0..64 {
            // SAFETY: grouping is a NUL-terminated array of bytes; bounded index.
            let pointer = unsafe { grouping_pointer.add(index) };
            // SAFETY: `pointer` points inside the NUL-terminated grouping array.
            let byte = unsafe { *pointer };
            if byte == 0 {
                break;
            }
            bytes.push(byte as u8);
        }
        bytes
    };
    let grouped = group_digits(&digits, separator, &grouping);
    if value < 0 {
        format!("-{grouped}")
    } else {
        grouped
    }
}

/// Inserts `separator` every `grouping` digits, right to left. A group size
/// of 0 or `CHAR_MAX` repeats the previous size or stops grouping, as
/// `localeconv` defines.
fn group_digits(digits: &str, separator: &str, grouping: &[u8]) -> String {
    if separator.is_empty() || grouping.is_empty() {
        return digits.to_owned();
    }
    let mut parts = Vec::new();
    let mut end = digits.len();
    let mut index = 0;
    loop {
        let raw = grouping.get(index).copied().unwrap_or(0);
        if raw == u8::MAX {
            break;
        }
        let size = if raw == 0 {
            grouping.get(index.wrapping_sub(1)).copied().unwrap_or(0)
        } else {
            raw
        };
        let size = usize::from(size);
        if size == 0 || end <= size {
            break;
        }
        let start = end - size;
        parts.push(&digits[start..end]);
        end = start;
        index += 1;
    }
    parts.push(&digits[..end]);
    parts.reverse();
    parts.join(separator)
}

/// `13 dic 2026` in the date language, or ISO when it cannot be formatted.
fn natural_date(year: i32, month: u32, day: u32) -> String {
    let iso = format!("{year:04}-{month:02}-{day:02}");
    let (Ok(month), Ok(day)) = (i32::try_from(month), i32::try_from(day)) else {
        return iso;
    };
    // SAFETY: `tm` holds only integers and a pointer, for which all-zero bytes are valid.
    let mut time: libc::tm = unsafe { std::mem::zeroed() };
    time.tm_year = year - 1900;
    time.tm_mon = month - 1;
    time.tm_mday = day;
    let mut buffer = [0_u8; 64];
    // SAFETY: the buffer is writable for its whole length, the format is
    // NUL-terminated and `time` is initialized; strftime writes at most `len` bytes.
    let written = unsafe {
        libc::strftime(
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            c"%e %b %Y".as_ptr(),
            &raw const time,
        )
    };
    match buffer.get(..written) {
        Some(bytes) if written > 0 => String::from_utf8_lossy(bytes).trim().to_owned(),
        _ => iso,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
