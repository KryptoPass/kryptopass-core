//! Translations for the few texts the pinentry adds to the local dialog.
//!
//! The pinentry is its own process, without the app's KI18n translator, so it
//! reads the same compiled catalog (`<app id>.mo`, installed by Desktop under
//! `share/locale`) through glibc's gettext. The language is the one gpg-agent
//! announces with `OPTION lc-messages`, or the environment's. Without a catalog
//! the English source text is shown.

use std::ffi::{CStr, CString, c_char};
use std::path::PathBuf;
use std::sync::OnceLock;

unsafe extern "C" {
    fn bindtextdomain(domain: *const c_char, directory: *const c_char) -> *mut c_char;
    fn bind_textdomain_codeset(domain: *const c_char, codeset: *const c_char) -> *mut c_char;
    fn dgettext(domain: *const c_char, message: *const c_char) -> *const c_char;
}

/// Longest locale name accepted from gpg-agent.
const MAX_LOCALE: usize = 64;

static DOMAIN: OnceLock<Option<CString>> = OnceLock::new();

/// Takes the locale from the environment and binds the catalog. Call once,
/// before any other thread starts.
pub fn init() {
    // SAFETY: called from `main` before other threads exist; "" reads the environment.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
    }
    let _ = domain();
}

/// `OPTION lc-messages=<locale>` from gpg-agent: the language of the person
/// who started the operation, used for texts and dates. Malformed names are
/// ignored.
pub fn set_messages_locale(locale: &str) {
    let valid = !locale.is_empty()
        && locale.len() <= MAX_LOCALE
        && locale
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'@' | b'-'));
    let Ok(locale) = CString::new(locale) else {
        return;
    };
    if valid {
        // SAFETY: a valid NUL-terminated name; the proxy thread is the only one
        // that reads translations.
        unsafe {
            libc::setlocale(libc::LC_MESSAGES, locale.as_ptr());
        }
        // SAFETY: as above; dates are formatted on the same thread.
        unsafe {
            libc::setlocale(libc::LC_TIME, locale.as_ptr());
        }
    }
}

/// A date as people read it in the current language (`13 dic 2026`), or ISO
/// when the C library cannot format it.
pub fn natural_date(year: i32, month: u32, day: u32) -> String {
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

/// The translation of `source`, or `source` itself.
pub fn tr(source: &str) -> String {
    let (Some(domain), Ok(message)) = (domain(), CString::new(source)) else {
        return source.to_owned();
    };
    // SAFETY: both pointers are valid NUL-terminated strings that outlive the call.
    let translated = unsafe { dgettext(domain.as_ptr(), message.as_ptr()) };
    if translated.is_null() || translated == message.as_ptr() {
        return source.to_owned();
    }
    // SAFETY: gettext returned a non-null pointer other than `message`, so it is a
    // NUL-terminated string owned by the loaded catalog, which is never unloaded.
    unsafe { CStr::from_ptr(translated) }
        .to_string_lossy()
        .into_owned()
}

fn domain() -> Option<&'static CString> {
    DOMAIN
        .get_or_init(|| {
            let domain = CString::new(kryptopass_approval::APP_ID).ok()?;
            if let Some(directory) = catalog_directory().and_then(|directory| {
                CString::new(directory.into_os_string().into_encoded_bytes()).ok()
            }) {
                // SAFETY: valid NUL-terminated strings that outlive the call;
                // gettext copies both.
                unsafe {
                    bindtextdomain(domain.as_ptr(), directory.as_ptr());
                }
            }
            // SAFETY: valid NUL-terminated strings that outlive the call;
            // gettext copies both.
            unsafe {
                bind_textdomain_codeset(domain.as_ptr(), c"UTF-8".as_ptr());
            }
            Some(domain)
        })
        .as_ref()
}

/// `share/locale` of the prefix the pinentry is installed in (`<prefix>/bin`
/// or `<prefix>/lib*/libexec/...`), so a non-`/usr` install finds its catalog.
/// `None` keeps gettext's default directory.
fn catalog_directory() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    executable
        .ancestors()
        .skip(1)
        .take(4)
        .map(|prefix| prefix.join("share").join("locale"))
        .find(|directory| directory.is_dir())
}

#[cfg(test)]
mod tests {
    use super::set_messages_locale;

    // Called through another name so `Messages.sh` does not extract test texts.
    use super::tr as translate;

    #[test]
    fn untranslated_text_is_returned_unchanged() {
        assert_eq!(translate("A text no catalog has"), "A text no catalog has");
        assert_eq!(translate("with\0nul"), "with\0nul");
    }

    #[test]
    fn malformed_locales_are_ignored() {
        set_messages_locale("");
        set_messages_locale("es_ES.UTF-8; rm -rf");
        set_messages_locale(&"a".repeat(200));
        assert_eq!(translate("Still English"), "Still English");
    }
}
