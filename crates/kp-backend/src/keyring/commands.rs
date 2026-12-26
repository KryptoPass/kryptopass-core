//! Plain Rust commands for the local OpenPGP keyring.

use kryptopass_i18n::i18n;
use kryptopass_openpgp::{KeyInfo, Keyring};

pub use super::request::OperationOutcome;

/// Executes a typed keyring-management operation from the desktop bridge.
pub fn execute_operation(request_json: &str) -> Result<OperationOutcome, String> {
    let outcome = super::operations::execute_operation(request_json);
    // Also after an error: it may have used the key or changed its subkeys.
    crate::key_times::reload();
    crate::key_times::used();
    outcome
}

/// Lists public OpenPGP metadata without exposing GPGME to the UI layer.
pub fn list_keys() -> Result<Vec<KeyInfo>, String> {
    Keyring::system()
        .list_keys()
        .map_err(|error| super::errors::describe(&error))
}

/// Signs a fixed probe message with one specific key so the agent asks for that key's passphrase.
pub fn probe_agent_for(fingerprint: &str) -> Result<(), String> {
    let fingerprint = kryptopass_openpgp::Fingerprint::parse(fingerprint)
        .map_err(|_| i18n!("The key's fingerprint is not valid."))?;
    Keyring::system()
        .probe_agent_for(&fingerprint)
        .inspect(|()| crate::key_times::used())
        .map_err(|error| super::errors::describe(&error))
}

/// Signs a fixed probe message so the configured system agent can request a passphrase.
pub fn probe_agent() -> Result<(), String> {
    Keyring::system()
        .probe_agent()
        .inspect(|()| crate::key_times::used())
        .map_err(|error| super::errors::describe(&error))
}

/// What protects the private part of a key on this computer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateKeyProtection {
    Passphrase,
    /// Some part of the key can be used without a passphrase.
    Nothing,
    /// GnuPG did not say, or a card holds part of the key.
    Unknown,
}

impl PrivateKeyProtection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::Nothing => "nothing",
            Self::Unknown => "unknown",
        }
    }
}

/// Asks gpg-agent, without using the key nor prompting for its passphrase.
pub fn private_key_protection(fingerprint: &str) -> PrivateKeyProtection {
    let read = || -> anyhow::Result<PrivateKeyProtection> {
        let fingerprint = kryptopass_openpgp::Fingerprint::parse(fingerprint)?;
        let mut context = gpgme::Context::from_protocol(gpgme::Protocol::OpenPgp)?;
        let key = context.get_secret_key(fingerprint.as_str())?;
        // The agent answers about a card as about a key without a passphrase.
        if key.subkeys().any(|part| part.is_card_key()) {
            return Ok(PrivateKeyProtection::Unknown);
        }
        let keygrips = Keyring::system().keygrips(&fingerprint)?;
        let cache = kryptopass_keystate::KeyCache::open(None)?;
        Ok(if cache.need_passphrase(&keygrips)? {
            PrivateKeyProtection::Passphrase
        } else {
            PrivateKeyProtection::Nothing
        })
    };
    read().unwrap_or_else(|error| {
        tracing::warn!(%error, "whether a key has a passphrase could not be checked");
        PrivateKeyProtection::Unknown
    })
}

/// Observed secret availability, without reading or exporting secret material.
pub fn availability() -> Result<String, String> {
    let read = || -> anyhow::Result<String> {
        let mut context = gpgme::Context::from_protocol(gpgme::Protocol::OpenPgp)?;
        context.add_key_list_mode(gpgme::KeyListMode::WITH_SECRET)?;
        let mut records = serde_json::Map::new();
        for key in context.keys()? {
            for component in key?.subkeys() {
                if let Ok(fingerprint) = component.fingerprint() {
                    let location = if component.is_card_key() {
                        "card"
                    } else if component.is_secret() {
                        "local"
                    } else {
                        "public"
                    };
                    records.insert(
                        fingerprint.to_owned(),
                        serde_json::json!({"location": location}),
                    );
                }
            }
        }
        Ok(serde_json::Value::Object(records).to_string())
    };
    read().map_err(|_| i18n!("Where each key is available could not be checked."))
}
