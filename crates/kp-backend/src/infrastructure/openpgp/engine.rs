//! GPGME adapter for the user's normal GnuPG keyring.

use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Result, bail};
use gpgme::{Context, EncryptFlags, Key, PinentryMode, Protocol};
use kryptopass_core::{KeyFingerprint, MAX_CONTENT_BYTES, RecipientSet};
use kryptopass_secure_memory::SensitiveBytes;

use super::bounded::{decrypt_bounded_in_context, encrypt_bounded_in_context};
use super::wrapper::EngineWrapper;
use crate::infrastructure::MAX_CIPHERTEXT_BYTES;
use kryptopass_core::util::MAX_INDEX_BYTES;

/// GPGME adapter that creates an isolated context for each operation.
#[derive(Debug, Default, Clone, Copy)]
pub struct GnuPgOpenPgp;

impl GnuPgOpenPgp {
    pub fn validate_recipients(&self, recipients: &RecipientSet) -> Result<()> {
        if recipients.as_slice().is_empty() {
            bail!("at least one OpenPGP recipient is required");
        }

        let mut context = open_context()?;
        for fingerprint in recipients.as_slice() {
            load_encryption_key(&mut context, fingerprint)?;
        }

        Ok(())
    }

    pub fn encrypt(&self, plaintext: &[u8], recipients: &RecipientSet) -> Result<Vec<u8>> {
        encrypt_bounded_in_context(
            &mut open_context()?,
            plaintext,
            recipients,
            MAX_CONTENT_BYTES,
            MAX_CIPHERTEXT_BYTES,
            EncryptFlags::NO_ENCRYPT_TO,
        )
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<SensitiveBytes> {
        decrypt_bounded_in_context(
            &mut open_context()?,
            ciphertext,
            MAX_CIPHERTEXT_BYTES,
            MAX_CONTENT_BYTES,
            None,
        )
    }

    /// Decrypts what proves access to `recipients` (their index, or a
    /// challenge), tagging the
    /// `gpg` process with a one-shot nonce so the pinentry can tell the person
    /// that KryptoPass itself asked. A failure to set the nonce only means the
    /// local dialog shows the process name instead.
    ///
    /// The person is asked even when gpg-agent could open it silently.
    ///
    /// Forgetting the vault key is not enough. gpg-agent also tries the last
    /// passphrase it used on any other key, so when it opens without asking,
    /// that result is dropped, every key is forgotten and it is tried again.
    /// Keys left to GnuPG in the settings keep GnuPG's rules.
    ///
    /// Fails with [`AccessProven`] when the person unlocked the key but the
    /// message itself is damaged: asking again would prove nothing more.
    pub fn decrypt_unlock(
        &self,
        ciphertext: &[u8],
        recipients: &[KeyFingerprint],
    ) -> Result<SensitiveBytes> {
        if crate::key_times::left_to_gnupg(recipients) {
            tracing::info!(phase = "unlock", "GnuPG decides whether to ask");
            return self.decrypt_unlock_watched(ciphertext, recipients)?.opened;
        }
        let keygrips = self.keygrips(recipients)?;
        let cache = kryptopass_keystate::KeyCache::open(None)?;
        // Not fatal: what counts is whether GnuPG asks.
        if let Err(error) = cache.forget(&keygrips) {
            tracing::warn!(phase = "unlock", %error, "the vault key may still be cached");
        }
        let attempt = self.decrypt_unlock_watched(ciphertext, recipients)?;
        if attempt.asked {
            tracing::info!(phase = "unlock", attempt = 1, "GnuPG asked");
            return attempt.answered(recipients);
        }
        // Another subkey may have no passphrase or be on a card.
        let used = match attempt.key.as_ref() {
            Some(key) => self
                .keygrip_of(key)?
                .map_or(keygrips, |keygrip| vec![keygrip]),
            None => keygrips,
        };
        let plaintext = attempt.opened?;
        if !cache.need_passphrase(&used)? {
            tracing::info!(phase = "unlock", "the key has no passphrase to ask for");
            return Ok(plaintext);
        }
        drop(plaintext);
        tracing::info!(
            phase = "unlock",
            "another cached passphrase opened the vault; forgetting all keys"
        );
        if let Err(error) = cache.forget_all() {
            tracing::warn!(phase = "unlock", %error, "some keys may still be cached");
        }
        let attempt = self.decrypt_unlock_watched(ciphertext, recipients)?;
        if !attempt.asked {
            attempt.opened?;
            bail!("GnuPG opened the vault without asking for the passphrase");
        }
        tracing::info!(phase = "unlock", attempt = 2, "GnuPG asked");
        attempt.answered(recipients)
    }

    /// Decrypts, watching whether GnuPG opened a pinentry and which key it used.
    fn decrypt_unlock_watched(
        &self,
        ciphertext: &[u8],
        recipients: &[KeyFingerprint],
    ) -> Result<UnlockAttempt> {
        let keygrips = self.keygrips(recipients).unwrap_or_default();
        let token = crate::infrastructure::approvals::begin_token(
            keygrips,
            crate::infrastructure::approvals::Operation::UnlockVault,
        );
        let mut context = open_context()?;
        let _wrapper = token
            .as_ref()
            .and_then(|token| EngineWrapper::install(&mut context, token.value()).ok());
        // Without this GPGME only reports a few statuses.
        context
            .set_flag("full-status", "1")
            .map_err(|_| anyhow::anyhow!("GPGME cannot report what GnuPG does"))?;
        let asked = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&asked);
        let key = Arc::new(Mutex::new(None));
        let used = Arc::clone(&key);
        let opened = context.with_status_handler(
            // gpgme 0.11 hands over the keyword and its arguments swapped.
            move |first: Option<&CStr>, second: Option<&CStr>| {
                if [first, second].contains(&Some(c"PINENTRY_LAUNCHED")) {
                    seen.store(true, Ordering::Relaxed);
                }
                let arguments = match (first, second) {
                    (Some(keyword), arguments) if keyword == c"DECRYPTION_KEY" => arguments,
                    (arguments, Some(keyword)) if keyword == c"DECRYPTION_KEY" => arguments,
                    _ => None,
                };
                if let Some(parsed) = arguments.and_then(UsedKey::parse) {
                    *used.lock().unwrap_or_else(PoisonError::into_inner) = Some(parsed);
                }
                Ok(())
            },
            |context| {
                decrypt_bounded_in_context(
                    context,
                    ciphertext,
                    MAX_INDEX_BYTES,
                    MAX_INDEX_BYTES,
                    None,
                )
            },
        );
        let key = key.lock().unwrap_or_else(PoisonError::into_inner).take();
        Ok(UnlockAttempt {
            opened,
            asked: asked.load(Ordering::Relaxed),
            key,
        })
    }

    /// The keygrip of the subkey that decrypted.
    fn keygrip_of(&self, used: &UsedKey) -> Result<Option<String>> {
        let key = open_context()?
            .get_secret_key(used.primary.as_str())
            .map_err(|_| anyhow::anyhow!("the primary secret key is not in the keyring"))?;
        Ok(key
            .subkeys()
            .find(|subkey| {
                subkey
                    .fingerprint()
                    .is_ok_and(|value| value.eq_ignore_ascii_case(&used.subkey))
            })
            .and_then(|subkey| subkey.keygrip().ok().map(str::to_owned)))
    }

    /// Keygrips of every subkey of `fingerprints`, without asking for a
    /// passphrase. Used to bind an approval nonce to the key being used.
    fn keygrips(&self, fingerprints: &[KeyFingerprint]) -> Result<Vec<String>> {
        let mut context = open_context()?;
        let mut keygrips = Vec::new();
        for fingerprint in fingerprints {
            let key = context
                .get_secret_key(fingerprint.as_str())
                .map_err(|_| anyhow::anyhow!("the primary secret key is not in the keyring"))?;
            for subkey in key.subkeys() {
                if let Ok(grip) = subkey.keygrip()
                    && grip.len() == 40
                    && grip.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    keygrips.push(grip.to_owned());
                }
            }
        }
        keygrips.sort_unstable();
        keygrips.dedup();
        Ok(keygrips)
    }
}

/// What GnuPG did with one message of an unlock.
struct UnlockAttempt {
    opened: Result<SensitiveBytes>,
    asked: bool,
    key: Option<UsedKey>,
}

impl UnlockAttempt {
    /// The outcome once the person was asked. GnuPG names the key only after
    /// opening the session key with it, so a later failure is the message's.
    fn answered(self, recipients: &[KeyFingerprint]) -> Result<SensitiveBytes> {
        let ours = self.key.as_ref().is_some_and(|key| {
            recipients
                .iter()
                .any(|recipient| recipient.as_str().eq_ignore_ascii_case(&key.primary))
        });
        self.opened.map_err(|error| {
            if ours {
                tracing::warn!(error = %format!("{error:#}"), "the key opened but the message is damaged");
                AccessProven.into()
            } else {
                error
            }
        })
    }
}

/// The fingerprints in GnuPG's `DECRYPTION_KEY`: the subkey and its primary key.
struct UsedKey {
    subkey: String,
    primary: String,
}

impl UsedKey {
    fn parse(arguments: &CStr) -> Option<Self> {
        let mut fields = arguments.to_str().ok()?.split_ascii_whitespace();
        Some(Self {
            subkey: fields.next()?.to_owned(),
            primary: fields.next()?.to_owned(),
        })
    }
}

/// The person unlocked the key, but what it was to decrypt is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessProven;

impl std::fmt::Display for AccessProven {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the key was unlocked but the message is damaged")
    }
}

impl std::error::Error for AccessProven {}

/// The user dismissed the pinentry/approval prompt that GnuPG needed.
///
/// Cancelling or declining is not a failure of the operation itself, so callers
/// can treat it as a quiet "nothing happened" instead of showing an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]

pub struct PromptDismissed;

impl std::fmt::Display for PromptDismissed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the pinentry prompt was dismissed")
    }
}

impl std::error::Error for PromptDismissed {}

/// Whether a GnuPG error means the user dismissed the prompt (cancel or
/// decline) rather than a genuine cryptographic failure.
pub(super) fn is_user_dismissal(error: &gpgme::Error) -> bool {
    let code = error.code();
    code == gpgme::Error::CANCELED.code()
        || code == gpgme::Error::FULLY_CANCELED.code()
        || code == gpgme::Error::ASS_CANCELED.code()
        || code == gpgme::Error::ECANCELED.code()
        || code == gpgme::Error::NOT_CONFIRMED.code()
}

impl GnuPgOpenPgp {
    /// Local keys with a secret part that can still encrypt; no passphrase is requested.
    pub fn usable_secret_fingerprints(&self) -> Result<Vec<KeyFingerprint>> {
        let mut context = open_context()?;
        let keys = context
            .secret_keys()
            .map_err(|_| anyhow::anyhow!("could not list OpenPGP secret keys"))?;
        let mut fingerprints = Vec::new();
        for key in keys.flatten() {
            if key.is_revoked()
                || key.is_expired()
                || key.is_disabled()
                || key.is_invalid()
                || !key.can_encrypt()
            {
                continue;
            }
            if let Some(fingerprint) = key
                .fingerprint()
                .ok()
                .and_then(|value| KeyFingerprint::parse(value).ok())
            {
                fingerprints.push(fingerprint);
            }
        }
        Ok(fingerprints)
    }

    /// Makes gpg-agent forget the passphrase of `fingerprint` and checks that
    /// it did. Affects every application that uses the key.
    pub fn forget_cached_passphrase(&self, fingerprint: &KeyFingerprint) -> Result<()> {
        let keygrips = self.keygrips(std::slice::from_ref(fingerprint))?;
        kryptopass_keystate::KeyCache::open(None)?.forget(&keygrips)?;
        Ok(())
    }

    pub fn encrypt_bounded(
        &self,
        plaintext: &[u8],
        recipients: &RecipientSet,
        maximum_plaintext: usize,
        maximum_ciphertext: usize,
    ) -> Result<Vec<u8>> {
        encrypt_bounded_in_context(
            &mut open_context()?,
            plaintext,
            recipients,
            maximum_plaintext,
            maximum_ciphertext,
            EncryptFlags::NO_ENCRYPT_TO,
        )
    }

    pub fn decrypt_bounded(
        &self,
        ciphertext: &[u8],
        maximum_ciphertext: usize,
        maximum_plaintext: usize,
    ) -> Result<SensitiveBytes> {
        decrypt_bounded_in_context(
            &mut open_context()?,
            ciphertext,
            maximum_ciphertext,
            maximum_plaintext,
            None,
        )
    }
}

pub(super) fn open_context() -> Result<Context> {
    let mut context = Context::from_protocol(Protocol::OpenPgp)
        .map_err(|_| anyhow::anyhow!("could not initialize OpenPGP"))?;
    context
        .set_pinentry_mode(PinentryMode::Ask)
        .map_err(|_| anyhow::anyhow!("could not configure OpenPGP pinentry"))?;

    Ok(context)
}

pub(super) fn decode_fingerprint(fingerprint: &str) -> Result<Vec<u8>> {
    fingerprint
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let byte = std::str::from_utf8(pair)
                .map_err(|_| anyhow::anyhow!("OpenPGP fingerprint is invalid"))?;
            u8::from_str_radix(byte, 16)
                .map_err(|_| anyhow::anyhow!("OpenPGP fingerprint is invalid"))
        })
        .collect()
}

pub(super) fn load_encryption_key(
    context: &mut Context,
    fingerprint: &KeyFingerprint,
) -> Result<Key> {
    let key = context
        .get_key(fingerprint.as_str())
        .map_err(|_| anyhow::anyhow!("selected OpenPGP recipient is unavailable"))?;

    let stored_fingerprint = key
        .fingerprint()
        .map_err(|_| anyhow::anyhow!("selected OpenPGP recipient has an invalid identity"))?;

    let has_usable_encryption_subkey = key
        .subkeys()
        .any(|subkey| subkey.can_encrypt() && !subkey.is_bad());

    if !stored_fingerprint.eq_ignore_ascii_case(fingerprint.as_str())
        || key.protocol() != Protocol::OpenPgp
        || key.is_bad()
        || !key.can_encrypt()
        || !has_usable_encryption_subkey
    {
        bail!("selected OpenPGP recipient cannot encrypt");
    }

    Ok(key)
}

/// Last 16 hex digits of a fingerprint: enough to tell keys apart in a log.
pub(super) fn short_fingerprint(fingerprint: &str) -> &str {
    &fingerprint[fingerprint.len().saturating_sub(16)..]
}
