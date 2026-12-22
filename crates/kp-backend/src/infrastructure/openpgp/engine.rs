//! GPGME adapter for the user's normal GnuPG keyring.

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
    pub fn decrypt_unlock(
        &self,
        ciphertext: &[u8],
        recipients: &[KeyFingerprint],
    ) -> Result<SensitiveBytes> {
        let keygrips = self.keygrips(recipients).unwrap_or_default();
        let token = crate::infrastructure::approvals::begin_token(
            keygrips,
            crate::infrastructure::approvals::Operation::UnlockVault,
        );
        let mut context = open_context()?;
        let _wrapper = token
            .as_ref()
            .and_then(|token| EngineWrapper::install(&mut context, token.value()).ok());
        decrypt_bounded_in_context(
            &mut context,
            ciphertext,
            MAX_INDEX_BYTES,
            MAX_INDEX_BYTES,
            None,
        )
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

    /// Asks gpg-agent to forget the cached passphrase of every subkey of `fingerprint`,
    /// then checks with `KEYINFO` that none of them is still cached.
    ///
    /// The cache is keyed by keygrip, so this affects every application that uses the key.
    /// Talks to the agent socket directly: `gpg-connect-agent` exits 0 even when the agent
    /// answers `ERR`, which hid failures.
    pub fn forget_cached_passphrase(&self, fingerprint: &KeyFingerprint) -> Result<()> {
        use kryptopass_openpgp::{AgentCachePort, GpgAgentCache, KeyLockState, Keygrip};

        let mut context = open_context()?;
        let key = context
            .get_secret_key(fingerprint.as_str())
            .map_err(|_| anyhow::anyhow!("the primary secret key is not in the keyring"))?;
        let keygrips: Vec<Keygrip> = key
            .subkeys()
            .filter_map(|subkey| {
                subkey
                    .keygrip()
                    .ok()
                    .and_then(|grip| Keygrip::parse(grip).ok())
            })
            .collect();
        if keygrips.is_empty() {
            bail!("the primary key has no keygrip to forget");
        }
        let agent = GpgAgentCache::from_env()
            .map_err(|error| anyhow::anyhow!("could not reach gpg-agent: {error}"))?;
        let mut rejected = 0usize;
        for keygrip in &keygrips {
            if let Err(error) = agent.clear_key(keygrip) {
                rejected += 1;
                tracing::warn!(%error, keygrip = %&keygrip.as_str()[..8], "gpg-agent did not clear a keygrip");
            }
        }
        let still_cached = agent
            .query_keys()
            .map_err(|error| anyhow::anyhow!("could not check gpg-agent's cache: {error}"))?
            .into_iter()
            .filter(|status| {
                status.state == KeyLockState::Unlocked && keygrips.contains(&status.keygrip)
            })
            .count();
        tracing::info!(
            key = %&fingerprint.as_str()[fingerprint.as_str().len() - 16..],
            keygrips = keygrips.len(),
            rejected,
            still_cached,
            "gpg-agent cache: forget passphrase"
        );
        if still_cached > 0 {
            bail!("gpg-agent still caches the passphrase of {still_cached} subkey(s)");
        }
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
