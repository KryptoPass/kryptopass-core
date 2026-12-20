//! Runs one validated request against the keyring and words its outcome.

use kryptopass_i18n::{i18n, ki18n};
use kryptopass_openpgp::{
    DeleteScope, ExpiryTarget, Fetched, Fingerprint, ImportReport, Keyring, Published, SubkeyUsage,
};

use super::{
    errors,
    request::{self, InvalidRequest, OperationOutcome, Request},
};

/// Parses one request and runs it on the user's keyring; every passphrase
/// goes through the system pinentry agent.
pub fn execute_operation(request_json: &str) -> Result<OperationOutcome, String> {
    let request = request::parse_request(request_json).map_err(|error| match error {
        InvalidRequest::TooLarge => {
            i18n!("The OpenPGP request exceeds the allowed size.")
        }
        InvalidRequest::Malformed(detail) => {
            i18n!("The OpenPGP request is not valid: %1", detail)
        }
        InvalidRequest::Value(input) => errors::invalid_input(input),
    })?;
    run(&Keyring::system(), request).map_err(|error| errors::describe(&error))
}

fn run(keyring: &Keyring, request: Request) -> kryptopass_openpgp::Result<OperationOutcome> {
    Ok(match request {
        Request::Create { user_id, expiry } => {
            let fingerprint = keyring.create_key(&user_id, expiry)?;
            keyring.mark_as_own(&fingerprint)?;
            selected(
                i18n!(
                    "OpenPGP key created with an encryption subkey: %1.",
                    fingerprint.to_string()
                ),
                &fingerprint,
            )
        }
        Request::Import { path } => {
            let report = keyring.import_file(&path)?;
            OperationOutcome {
                message: import_message(&report),
                public_key: None,
                selected_fingerprint: report.first_key.as_ref().map(ToString::to_string),
            }
        }
        Request::ExportPublic { fingerprint, path } => {
            let published = keyring.export_public_to(&fingerprint, &path)?;
            selected(
                i18n!(
                    "Public key exported to %1.%2",
                    published.path.display().to_string(),
                    durability_warning(&published)
                ),
                &fingerprint,
            )
        }
        Request::CopyPublic { fingerprint } => {
            let armored = keyring.public_key_armored(&fingerprint)?;
            OperationOutcome {
                public_key: Some(armored),
                ..selected(
                    i18n!("Public key ready to copy: %1.", fingerprint.to_string()),
                    &fingerprint,
                )
            }
        }
        Request::BackupSecret { fingerprint, path } => {
            let published = keyring.backup_secret_to(&fingerprint, &path)?;
            selected(
                i18n!(
                    "Private copy saved with 0600 permissions in %1.%2",
                    published.path.display().to_string(),
                    durability_warning(&published)
                ),
                &fingerprint,
            )
        }
        Request::ChangePassphrase { fingerprint } => {
            keyring.change_passphrase(&fingerprint)?;
            selected(
                i18n!("Passphrase updated for %1.", fingerprint.to_string()),
                &fingerprint,
            )
        }
        Request::SetExpiry {
            fingerprint,
            target,
            expiry,
        } => {
            keyring.set_expiry(&fingerprint, &target, expiry)?;
            let source = match target {
                ExpiryTarget::Primary => ki18n!("Primary key expiry updated for %1."),
                ExpiryTarget::Subkeys(_) => {
                    ki18n!("Expiry of the selected subkeys updated for %1.")
                }
            };
            selected(
                source.arg(fingerprint.to_string()).to_string(),
                &fingerprint,
            )
        }
        Request::AddUserId {
            fingerprint,
            user_id,
        } => {
            keyring.add_user_id(&fingerprint, &user_id)?;
            selected(
                i18n!("Identity added to %1.", fingerprint.to_string()),
                &fingerprint,
            )
        }
        Request::SetPrimaryUserId {
            fingerprint,
            user_id,
        } => {
            keyring.set_primary_user_id(&fingerprint, &user_id)?;
            selected(
                i18n!("Primary identity updated for %1.", fingerprint.to_string()),
                &fingerprint,
            )
        }
        Request::RevokeUserId {
            fingerprint,
            user_id,
        } => {
            keyring.revoke_user_id(&fingerprint, &user_id)?;
            selected(
                i18n!("Identity revoked in %1.", fingerprint.to_string()),
                &fingerprint,
            )
        }
        Request::AddSubkey {
            fingerprint,
            usage,
            expiry,
        } => {
            keyring.add_subkey(&fingerprint, usage, expiry)?;
            selected(
                i18n!(
                    "Subkey of %1 created for %2.",
                    usage_name(usage),
                    fingerprint.to_string()
                ),
                &fingerprint,
            )
        }
        Request::RevokeSubkey {
            fingerprint,
            subkey,
        } => {
            keyring.revoke_subkey(&fingerprint, &subkey)?;
            selected(
                i18n!("Subkey %1 revoked.", subkey.to_string()),
                &fingerprint,
            )
        }
        Request::WriteRevocation { fingerprint, path } => {
            let published = keyring.write_revocation_certificate(&fingerprint, &path)?;
            selected(
                i18n!(
                    "Revocation certificate prepared in %1.%2",
                    published.path.display().to_string(),
                    durability_warning(&published)
                ),
                &fingerprint,
            )
        }
        Request::RevokeKey { fingerprint } => {
            keyring.revoke_key(&fingerprint)?;
            selected(
                i18n!("Key %1 revoked locally.", fingerprint.to_string()),
                &fingerprint,
            )
        }
        Request::Certify {
            target,
            signer,
            user_ids,
            kind,
        } => {
            let certified = keyring.certify(&target, &signer, &user_ids, kind)?;
            selected(
                i18n!(
                    "%1 identity(ies) certified in %2.",
                    certified.to_string(),
                    target.to_string()
                ),
                &target,
            )
        }
        Request::Fetch {
            fingerprint,
            keyserver,
        } => {
            let source = match keyring.fetch(&fingerprint, keyserver.as_ref())? {
                Fetched::Imported => {
                    ki18n!("Key %1 imported from the configured external source.")
                }
                Fetched::Refreshed => {
                    ki18n!("Key %1 updated from the configured external source.")
                }
            };
            selected(
                source.arg(fingerprint.to_string()).to_string(),
                &fingerprint,
            )
        }
        Request::MarkAsOwn { fingerprint } => {
            tracing::info!(
                key = %short(&fingerprint),
                "Keyring: user asked to mark a key as own (ultimate ownertrust)"
            );
            match keyring.mark_as_own(&fingerprint) {
                Ok(()) => {
                    tracing::info!(key = %short(&fingerprint), "Keyring: key marked as own");
                }
                Err(error) => {
                    tracing::warn!(
                        key = %short(&fingerprint),
                        error = %error,
                        "Keyring: could not mark the key as own"
                    );
                    return Err(error);
                }
            }
            selected(
                i18n!(
                    "Key %1 marked as yours: GnuPG can now encrypt with it.",
                    fingerprint.to_string()
                ),
                &fingerprint,
            )
        }
        Request::Delete { fingerprint, scope } => {
            keyring.delete(&fingerprint, scope)?;
            let source = match scope {
                DeleteScope::PublicOnly => ki18n!("Public part deleted for %1."),
                DeleteScope::SecretOnly => {
                    ki18n!("Private material deleted; the public part is kept for %1.")
                }
                DeleteScope::Everything => {
                    ki18n!("Public key and private material deleted for %1.")
                }
            };
            selected(
                source.arg(fingerprint.to_string()).to_string(),
                &fingerprint,
            )
        }
    })
}

/// Last 16 hex digits of a fingerprint: enough to tell keys apart in a log.
fn short(fingerprint: &Fingerprint) -> String {
    let text = fingerprint.as_str();
    text[text.len().saturating_sub(16)..].to_owned()
}

fn selected(message: String, fingerprint: &Fingerprint) -> OperationOutcome {
    OperationOutcome {
        message,
        public_key: None,
        selected_fingerprint: Some(fingerprint.to_string()),
    }
}

fn usage_name(usage: SubkeyUsage) -> String {
    let message = match usage {
        SubkeyUsage::Encrypt => ki18n!("encryption"),
        SubkeyUsage::Sign => ki18n!("signing"),
        SubkeyUsage::Authenticate => ki18n!("authentication"),
    };
    message.to_string()
}

fn durability_warning(published: &Published) -> String {
    if published.durable {
        String::new()
    } else {
        i18n!(
            "The file was published, but its folder could not be synced; it might not survive a power loss."
        )
    }
}

fn import_message(report: &ImportReport) -> String {
    let mut message = if report.is_partial() {
        i18n!(
            "Partial OpenPGP import: GnuPG incorporated %1 item(s) and left %2 unimported.",
            report.imported.to_string(),
            report.not_imported.to_string()
        )
    } else {
        i18n!(
            "OpenPGP import complete; GnuPG incorporated %1 item(s).",
            report.imported.to_string()
        )
    };
    for (count, source) in [
        (
            report.unchanged,
            ki18n!(" %1 item(s) were already up to date."),
        ),
        (
            report.failed,
            ki18n!(" %1 record(s) with errors were detected."),
        ),
        (report.without_user_id, ki18n!(" %1 key(s) had no user ID.")),
        (report.skipped_v3, ki18n!(" %1 v3 key(s) were skipped.")),
        (report.new_user_ids, ki18n!(" %1 identity(ies) were added.")),
        (report.new_subkeys, ki18n!(" %1 subkey(s) were added.")),
        (
            report.new_signatures,
            ki18n!(" %1 signature(s) were added."),
        ),
        (
            report.new_revocations,
            ki18n!(" %1 revocation(s) were applied."),
        ),
    ] {
        if count > 0 {
            message.push_str(&source.arg(count.to_string()).to_string());
        }
    }
    message
}
