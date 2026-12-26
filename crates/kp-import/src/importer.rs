use kryptopass_i18n::Message;

use crate::{EntryType, ImportError, ImportLimits, ImportedEntries};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureSupport {
    Unsupported,
    ReferenceOnly,
    Supported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionSupport {
    Unsupported,
    BuiltIn,
    RequiresDecryptor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImporterFeatures {
    pub entry_types: &'static [EntryType],
    pub folders: bool,
    pub folder_descriptions: bool,
    pub favorites: bool,
    pub trash: bool,
    pub timestamps: bool,
    pub additional_fields: bool,
    pub passkeys: FeatureSupport,
    pub autofill_rules: FeatureSupport,
    pub attachments: FeatureSupport,
    pub encrypted_exports: EncryptionSupport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportFormat {
    pub extension: &'static str,
    pub media_type: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImporterInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub formats: &'static [ImportFormat],
    pub features: ImporterFeatures,
}

/// How to export from another manager. The host writes the sentences, so every
/// importer reads the same; each part here must come from `official_url`.
#[derive(Debug, Clone)]
pub struct ExportGuide {
    /// Its menus from the first to the last, one name each: Settings, Export. The
    /// host draws what goes between them.
    pub menu_path: Vec<Message>,
    /// The format to choose there, among those the importer reads.
    pub format: Message,
    /// The one thing that would stop someone, such as an app that cannot export.
    pub note: Option<Message>,
    /// Section of the handbook with every step, illustrated.
    pub handbook_section: &'static str,
    /// The manager's own instructions.
    pub official_url: &'static str,
}

/// Detection must not decrypt data, request credentials, or perform I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Detection {
    Unsupported,
    Possible,
    Match,
}

/// Providers decode their own containers and return the common entry model.
///
/// The trait is object-safe so hosts can register providers as `dyn Importer`.
/// Implementations perform no persistence and never select a destination.
pub trait Importer: Send + Sync {
    fn info(&self) -> &'static ImporterInfo;

    fn decryption_available(&self) -> bool {
        self.info().features.encrypted_exports == EncryptionSupport::BuiltIn
    }
    /// Public host of the provider, used by hosts for its icon; the library fetches nothing.
    fn website(&self) -> Option<&'static str> {
        None
    }
    /// How to get the file out of the other manager. The rules are in Desktop's
    /// `docs/guia-importadores.md`.
    fn export_guide(&self) -> ExportGuide;
    fn detect(&self, input: &[u8], limits: &ImportLimits) -> Detection;
    fn import(&self, input: &[u8], limits: &ImportLimits) -> Result<ImportedEntries, ImportError>;
}
