use super::PreparedImport;
use kryptopass_i18n::{i18n, ki18n};
use kryptopass_import::{EntryType, EntryWarningKind, ImportError};

/// Counts per entry type, labelled for display; QML picks the icon from `kind`.
pub fn summary_json(plan: &PreparedImport) -> String {
    let source = &plan.source;
    let types: Vec<_> = source
        .entries_by_type
        .iter()
        .map(|(kind, count)| {
            let (kind, label) = entry_type_display(*kind);
            serde_json::json!({ "kind": kind, "label": label.to_string(), "count": count })
        })
        .collect();
    serde_json::json!({
        "types": types,
        "folders": plan.batch.folders.len(),
        "items": plan.batch.items.len(),
        "trashed": source.trashed_entries,
        "skipped": source.skipped_entries,
    })
    .to_string()
}

fn entry_type_display(kind: EntryType) -> (&'static str, kryptopass_i18n::Message) {
    match kind {
        EntryType::Login => ("login", ki18n!("Logins")),
        EntryType::Note => ("note", ki18n!("Notes")),
        EntryType::Alias => ("login", ki18n!("Aliases (saved as logins)")),
        EntryType::Card => ("card", ki18n!("Payment cards")),
        EntryType::Identity => ("identity", ki18n!("Identities")),
        EntryType::Custom => ("custom", ki18n!("Custom secrets")),
        EntryType::Wifi => ("wifi", ki18n!("Wi-Fi networks")),
        EntryType::SshKey => ("ssh-key", ki18n!("SSH keys")),
        EntryType::Totp => ("totp", ki18n!("TOTP authenticators")),
        EntryType::License => ("license", ki18n!("Licenses")),
    }
}

/// Conversion notes; `loss` marks data that will not reach the vault.
pub fn warnings_json(plan: &PreparedImport) -> String {
    let mut notes = Vec::new();
    let mut push = |count: u32, text: kryptopass_i18n::Message, loss: bool| {
        if count > 0 {
            notes.push(serde_json::json!({
                "text": text.arg(count.to_string()).to_string(),
                "loss": loss,
            }));
        }
    };
    for (kind, text, loss) in [
        (
            EntryWarningKind::UnsupportedEntryType,
            ki18n!("%1 items of an unsupported type will not be imported."),
            true,
        ),
        (
            EntryWarningKind::AttachmentsNotImported,
            ki18n!("%1 items have attachments that will not be imported."),
            true,
        ),
        (
            EntryWarningKind::UnreadableSshKey,
            ki18n!("%1 unsupported SSH keys will not be imported."),
            true,
        ),
        (
            EntryWarningKind::PasskeysAsReferences,
            ki18n!(
                "%1 passkeys will be saved only as a reference; they cannot be used to sign in."
            ),
            false,
        ),
        (
            EntryWarningKind::ConflictingPublicKey,
            ki18n!(
                "%1 public keys will be saved as a reference because they do not match their private key."
            ),
            false,
        ),
        (
            EntryWarningKind::AutofillRulesAsReferences,
            ki18n!("%1 autofill rules will be saved as a reference."),
            false,
        ),
        (
            EntryWarningKind::SourceFieldsPreserved,
            ki18n!("%1 items keep data from the source as reference fields."),
            false,
        ),
    ] {
        let count = plan
            .warnings
            .iter()
            .filter(|warning| warning.kind == kind)
            .count();
        push(u32::try_from(count).unwrap_or(u32::MAX), text, loss);
    }
    let adaptations = &plan.adaptations;
    push(
        adaptations.aliases_as_logins,
        ki18n!("%1 aliases will be saved as logins with their email."),
        false,
    );
    push(
        adaptations.folder_descriptions,
        ki18n!("%1 folder descriptions will be saved as notes."),
        false,
    );
    push(
        adaptations.values_as_custom,
        ki18n!("%1 values do not fit their field and will be saved as added fields."),
        false,
    );
    push(
        adaptations.entries_as_custom,
        ki18n!("%1 items do not fit their template and will be saved as custom items."),
        false,
    );
    push(
        adaptations.rejected,
        ki18n!("%1 items do not fit any template and will not be imported."),
        true,
    );
    serde_json::Value::Array(notes).to_string()
}

pub fn review_error(error: &anyhow::Error) -> String {
    match error.downcast_ref::<ImportError>() {
        Some(ImportError::Decryption) => i18n!(
            "The export could not be decrypted. Check the credentials in the decryption service and try again."
        ),
        Some(ImportError::DecryptionRequired) => {
            i18n!("This integration needs a decryption service to read the chosen file.")
        }
        Some(ImportError::Limit) => i18n!(
            "The file or the adapted data exceed the import limits. Export fewer items and try again."
        ),
        Some(ImportError::Content) => i18n!(
            "The export contains data that the current vault cannot represent. No item was imported. Keep the original and check its types and sizes."
        ),
        Some(_) => i18n!(
            "The file is not compatible with the selected integration. Check the manager and the export format."
        ),
        None => {
            i18n!("The file could not be read. Check its location and permissions and try again.")
        }
    }
}
