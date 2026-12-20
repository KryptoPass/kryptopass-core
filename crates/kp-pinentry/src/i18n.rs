//! The pinentry's translator: the app's compiled catalog (`<app id>.mo`,
//! installed by Desktop under `share/locale`), read by `kp-i18n` without Qt.
//! The language is the one gpg-agent announces with `OPTION lc-messages`, or
//! the environment's. Without a catalog the English source text is shown.

use std::sync::{Arc, OnceLock};

use kryptopass_i18n::GettextCatalog;

static CATALOG: OnceLock<Arc<GettextCatalog>> = OnceLock::new();

/// Loads the catalog for the environment's language and installs it. Call
/// once, before any other thread starts.
pub fn init() {
    let executable = std::env::current_exe().ok();
    let catalog = Arc::new(GettextCatalog::new(
        kryptopass_approval::APP_ID,
        GettextCatalog::standard_directories(executable.as_deref()),
    ));
    kryptopass_i18n::set_translator(catalog.clone());
    let _ = CATALOG.set(catalog);
}

/// `OPTION lc-messages=<locale>` from gpg-agent: the language of the person
/// who started the operation, used for texts and dates. Malformed names are
/// ignored.
pub fn set_messages_locale(locale: &str) {
    if let Some(catalog) = CATALOG.get() {
        catalog.set_language(locale);
    }
}
