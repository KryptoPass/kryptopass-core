//! Spanish wording for typed keyring failures; the crate itself never words them.

use kryptopass_i18n::{Message, i18n, ki18n};
use kryptopass_openpgp::{CommandError, Error, FileError, InvalidInput, Step, Unconfirmed};

pub(super) fn describe(error: &Error) -> String {
    let fingerprint =
        |message: Message, value: &dyn ToString| message.arg(value.to_string()).to_string();
    match error {
        Error::InvalidInput(input) => invalid_input(*input),
        Error::UnsupportedEngine { found, minimum } => i18n!(
            "GnuPG %1 is not supported; %2 or later is required.",
            found.clone(),
            (*minimum).to_owned()
        ),
        Error::Canceled => i18n!("The operation in pinentry was canceled."),
        Error::KeyNotFound(value) => fingerprint(
            ki18n!("There is no local key with primary fingerprint %1."),
            value,
        ),
        Error::SubkeyNotFound { key, subkey } => i18n!(
            "Subkey %1 does not belong to primary key %2.",
            subkey.to_string(),
            key.to_string()
        ),
        Error::UserIdNotFound(_) => {
            i18n!("The given identity does not belong to this key.")
        }
        Error::UserIdAlreadyPresent(_) => {
            i18n!("The identity is already present in this key.")
        }
        Error::UserIdRevoked => i18n!("The identity is revoked."),
        Error::UserIdInvalid => i18n!("The identity is not valid."),
        Error::AlreadyRevoked(value) => fingerprint(ki18n!("%1 is already revoked."), value),
        Error::KeyUnusable(value) => {
            fingerprint(ki18n!("Key %1 is revoked, disabled or not valid."), value)
        }
        Error::KeyExpired(value) => fingerprint(ki18n!("Key %1 is expired."), value),
        Error::NotCertifier(_) => i18n!(
            "The operation requires your own primary private key with certification capability."
        ),
        Error::NoSecretMaterial(_) => i18n!("The key has no local private material."),
        Error::NoSecretKey => i18n!("No OpenPGP private key is available."),
        Error::SecretMaterialPresent(_) => i18n!(
            "GnuPG does not allow deleting only the public part while secret material exists; delete that material first or delete the whole key."
        ),
        Error::NothingToImport => {
            i18n!("The file contains no OpenPGP keys or revocations that GnuPG can import.")
        }
        Error::ImportChangedNothing {
            not_imported,
            failed,
        } => i18n!(
            "The import applied no changes: %1 item(s) not imported and %2 record(s) with errors.",
            not_imported.to_string(),
            failed.to_string()
        ),
        Error::EncryptionSubkeyFailed {
            fingerprint: value,
            source,
        } => i18n!(
            "Primary key %1 was created, but the encryption subkey failed: %2",
            value.to_string(),
            source.to_string()
        ),
        Error::SigningSubkeyFailed {
            fingerprint: value,
            source,
        } => i18n!(
            "Primary key %1 was created, but the signing subkey failed: %2",
            value.to_string(),
            source.to_string()
        ),
        Error::MalformedRevocation(_) => {
            i18n!("The revocation certificate does not have a valid format.")
        }
        Error::Unconfirmed(unconfirmed) => self::unconfirmed(unconfirmed),
        Error::Gpg { step, source } => i18n!(
            "GnuPG could not %1: %2",
            step_name(*step),
            source.to_string()
        ),
        Error::File(file) => file_error(file),
        Error::Command(command) => command_error(command),
        _ => error.to_string(),
    }
}

pub(super) fn invalid_input(input: InvalidInput) -> String {
    let message = match input {
        InvalidInput::Fingerprint => {
            ki18n!("Enter a full OpenPGP fingerprint of 40 or 64 hexadecimal digits.")
        }
        InvalidInput::UserId => ki18n!(
            "The identity must be between 1 and 255 bytes and contain no control characters."
        ),
        InvalidInput::ExpiryTooFar => {
            ki18n!("The expiration date exceeds the limit GnuPG can represent.")
        }
        InvalidInput::Keyserver => {
            ki18n!("Enter a valid URL with a host and without credentials or spaces.")
        }
        InvalidInput::Path => {
            ki18n!("The local path is empty or exceeds the allowed size.")
        }
        InvalidInput::TooManySubkeys => {
            ki18n!("An expiry request can include at most 64 subkeys.")
        }
        InvalidInput::DuplicateSubkey => {
            ki18n!("The list of subkey fingerprints contains duplicates.")
        }
        InvalidInput::UserIdCount => {
            ki18n!("Select between 1 and 64 identities to certify.")
        }
        InvalidInput::DuplicateUserId => {
            ki18n!("The list of identities contains duplicates.")
        }
        InvalidInput::SelfCertification => {
            ki18n!("The certification must target a key other than the signing one.")
        }
        _ => ki18n!("The OpenPGP request contains an invalid value."),
    };
    message.to_string()
}

fn unconfirmed(unconfirmed: &Unconfirmed) -> String {
    let with = |message: Message, value: &dyn ToString| message.arg(value.to_string()).to_string();
    match unconfirmed {
        Unconfirmed::CreatedKeyMissing(value) => with(
            ki18n!("Primary key %1 was created, but it does not appear in the keyring."),
            value,
        ),
        Unconfirmed::KeyNotRevoked(value) => with(
            ki18n!("GnuPG imported the certificate, but did not confirm the revocation of %1."),
            value,
        ),
        Unconfirmed::SubkeyNotRevoked(value) => with(
            ki18n!("GnuPG did not confirm the revocation of subkey %1."),
            value,
        ),
        Unconfirmed::KeyStillPresent(value) => with(
            ki18n!("GnuPG finished, but key %1 still appears in the keyring."),
            value,
        ),
        Unconfirmed::SecretStillPresent(value) => with(
            ki18n!("GnuPG finished, but the private material of %1 is still present."),
            value,
        ),
        Unconfirmed::PublicPartDeleted(value) => with(
            ki18n!(
                "GnuPG also deleted the public part of %1; the operation was partially applied."
            ),
            value,
        ),
        Unconfirmed::OwnerTrustNotApplied(value) => with(
            ki18n!(
                "GnuPG did not record trust for key %1. It still cannot encrypt with it; check GnuPG and try again."
            ),
            value,
        ),
        Unconfirmed::NotFetched(value) => with(
            ki18n!("The external source did not return the requested key %1."),
            value,
        ),
        Unconfirmed::MissingFingerprint => {
            i18n!("GnuPG created the key but did not return its fingerprint.")
        }
        Unconfirmed::EmptyOutput => {
            i18n!("GnuPG produced no data for the requested export.")
        }
        Unconfirmed::NotUtf8 => {
            i18n!("GnuPG returned a public key that is not ASCII/UTF-8.")
        }
        _ => unconfirmed.to_string(),
    }
}

fn step_name(step: Step) -> String {
    let message = match step {
        Step::OpenContext => ki18n!("open the context"),
        Step::ListKeys => ki18n!("query the keyring"),
        Step::CreateKey => ki18n!("create the key"),
        Step::Import => ki18n!("import"),
        Step::Export => ki18n!("export"),
        Step::ChangePassphrase => ki18n!("change the passphrase"),
        Step::SetExpiry => ki18n!("update the expiry"),
        Step::AddUserId => ki18n!("add the identity"),
        Step::SetPrimaryUserId => ki18n!("change the primary identity"),
        Step::RevokeUserId => ki18n!("revoke the identity"),
        Step::AddSubkey => ki18n!("create the subkey"),
        Step::RevokeSubkey => ki18n!("revoke the subkey"),
        Step::SelectSigner => ki18n!("select the signing key"),
        Step::Certify => ki18n!("certify"),
        Step::Sign => ki18n!("sign"),
        Step::Delete => ki18n!("delete"),
        _ => ki18n!("complete the operation"),
    };
    message.to_string()
}

fn file_error(error: &FileError) -> String {
    let path = |message: Message, value: &std::path::Path| {
        message.arg(value.display().to_string()).to_string()
    };
    match error {
        FileError::Open { path: value, .. } | FileError::Read { path: value, .. } => {
            path(ki18n!("The file %1 could not be read."), value)
        }
        FileError::NotRegular(value) => path(ki18n!("%1 is not a regular local file."), value),
        FileError::TooLarge(value) => path(ki18n!("%1 exceeds the allowed size."), value),
        FileError::NotAFile(value) => path(ki18n!("%1 does not point to a file."), value),
        FileError::Destination { path: value, .. } => {
            path(ki18n!("%1 cannot be used as a destination folder."), value)
        }
        FileError::DestinationExists(value) => path(
            ki18n!("%1 already exists and will not be overwritten."),
            value,
        ),
        FileError::DatabaseExtension(value) => path(ki18n!("%1 has a database extension."), value),
        FileError::InsideGnupgHome(value) => path(ki18n!("%1 is inside the GnuPG folder."), value),
        FileError::Write { path: value, .. } => path(ki18n!("%1 could not be written."), value),
        FileError::Temporary(_) => {
            i18n!("A private temporary file could not be created.")
        }
        _ => error.to_string(),
    }
}

fn command_error(error: &CommandError) -> String {
    match error {
        CommandError::Spawn(_) => i18n!("gpg could not be started."),
        CommandError::Io(_) => i18n!("gpg could not be reached."),
        CommandError::Timeout => i18n!("gpg timed out."),
        CommandError::Exit(status) => {
            i18n!("gpg exited with %1.", status.to_string())
        }
        CommandError::Protocol(_) => i18n!("gpg responded unexpectedly."),
        _ => error.to_string(),
    }
}
