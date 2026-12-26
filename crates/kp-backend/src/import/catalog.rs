//! Public importer metadata projected for QML and the native file chooser.

use anyhow::Result;
use kryptopass_i18n::{i18n, ki18n};
use kryptopass_import::{EncryptionSupport, EntryType, FeatureSupport, ImporterRegistry};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImporterDescription {
    id: &'static str,
    name: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    icon_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_guide: Option<ExportGuideDescription>,
    formats: Vec<&'static str>,
    file_filters: Vec<String>,
    entry_types: Vec<String>,
    capabilities: Vec<Capability>,
    decryption_available: bool,
    requires_decryptor: bool,
}

/// `ExportGuide` in the language of the interface.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportGuideDescription {
    menu_path: Vec<String>,
    format: String,
    note: String,
    handbook_section: &'static str,
    official_url: &'static str,
}

#[derive(Serialize)]
struct Capability {
    label: String,
    support: &'static str,
}

pub fn json() -> Result<String> {
    json_for_registry(&super::registry()?)
}

fn json_for_registry(registry: &ImporterRegistry) -> Result<String> {
    let descriptions: Vec<_> = registry
        .importers()
        .map(|registered| {
            let info = registered.info;
            let features = info.features;
            let patterns = info
                .formats
                .iter()
                .map(|format| format!("*.{}", format.extension))
                .collect::<Vec<_>>()
                .join(" ");
            let mut capabilities: Vec<_> = [
                (ki18n!("Folders"), features.folders),
                (ki18n!("Folder descriptions"), features.folder_descriptions),
                (ki18n!("Favorites"), features.favorites),
                (ki18n!("Trash"), features.trash),
                (ki18n!("Original dates"), features.timestamps),
                (ki18n!("Additional fields"), features.additional_fields),
            ]
            .into_iter()
            .map(|(label, supported)| Capability {
                label: label.to_string(),
                support: if supported {
                    "supported"
                } else {
                    "unsupported"
                },
            })
            .collect();
            capabilities.extend(
                [
                    (ki18n!("Passkeys"), features.passkeys),
                    (ki18n!("Autofill rules"), features.autofill_rules),
                    (ki18n!("Attachments"), features.attachments),
                ]
                .into_iter()
                .map(|(label, support)| Capability {
                    label: label.to_string(),
                    support: match support {
                        FeatureSupport::Supported => "supported",
                        FeatureSupport::ReferenceOnly => "reference",
                        FeatureSupport::Unsupported => "unsupported",
                    },
                }),
            );
            capabilities.push(Capability {
                label: i18n!("Encrypted files"),
                support: if registered.decryption_available {
                    "supported"
                } else {
                    "unsupported"
                },
            });
            let icon_source = registry
                .get(info.id)
                .and_then(|importer| importer.website())
                .map(|host| {
                    crate::infrastructure::entry_icons::source_for(Some(
                        &kryptopass_core::EntryIcon::Favicon { host: host.into() },
                    ))
                })
                .unwrap_or_default();
            ImporterDescription {
                id: info.id,
                name: info.name,
                icon_source,
                export_guide: registry
                    .get(info.id)
                    .map(|importer| importer.export_guide())
                    .map(|guide| ExportGuideDescription {
                        menu_path: guide.menu_path.iter().map(ToString::to_string).collect(),
                        format: guide.format.to_string(),
                        note: guide.note.map(|note| note.to_string()).unwrap_or_default(),
                        handbook_section: guide.handbook_section,
                        official_url: guide.official_url,
                    }),
                formats: info.formats.iter().map(|format| format.extension).collect(),
                file_filters: vec![
                    format!("{} ({patterns})", info.name),
                    i18n!("All files (*)"),
                ],
                entry_types: features
                    .entry_types
                    .iter()
                    .map(|kind| entry_type_label(*kind).to_string())
                    .collect(),
                capabilities,
                decryption_available: registered.decryption_available,
                requires_decryptor: features.encrypted_exports
                    == EncryptionSupport::RequiresDecryptor,
            }
        })
        .collect();
    Ok(serde_json::to_string(&descriptions)?)
}

pub fn entry_type_label(kind: EntryType) -> kryptopass_i18n::Message {
    match kind {
        EntryType::Login => ki18n!("Logins"),
        EntryType::Note => ki18n!("Notes"),
        EntryType::Alias => ki18n!("Alias"),
        EntryType::Card => ki18n!("Cards"),
        EntryType::Identity => ki18n!("Identities"),
        EntryType::Custom => ki18n!("Custom items"),
        EntryType::Wifi => ki18n!("Wi-Fi networks"),
        EntryType::SshKey => ki18n!("SSH keys"),
        EntryType::Totp => ki18n!("TOTP authenticators"),
        EntryType::License => ki18n!("Licenses"),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/infrastructure/import_catalog.rs"]
mod tests;
