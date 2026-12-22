//! Bounded GPGME output sinks and the size-checked encrypt/decrypt paths.

use anyhow::{Result, bail};
use gpgme::{Context, Data, EncryptFlags, PassphraseRequest};
use kryptopass_core::RecipientSet;
use kryptopass_secure_memory::SensitiveBytes;
use std::io::{self, Write};

use super::engine::{PromptDismissed, is_user_dismissal, load_encryption_key, short_fingerprint};

pub(super) const MAX_BOUNDED_INITIAL_CAPACITY: usize = 64 * 1024;

struct SensitiveOutput {
    bytes: SensitiveBytes,
    maximum: usize,
}

impl Write for SensitiveOutput {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let length =
            self.bytes.len().checked_add(buffer.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "output size overflow")
            })?;
        if length > self.maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "OpenPGP output exceeds the maximum size",
            ));
        }
        self.bytes.try_extend_from_slice(buffer)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn ensure_payload_size(size: usize, maximum: usize, label: &str) -> Result<()> {
    if size > maximum {
        bail!("{label} exceeds the maximum size");
    }
    Ok(())
}

/// A GPGME output sink that refuses to retain more than its configured limit.
/// Its buffer is zeroized on errors and when ownership is not transferred.
pub(super) struct BoundedWriter {
    bytes: Vec<u8>,
    maximum: usize,
}

impl BoundedWriter {
    pub(super) fn new(maximum: usize) -> Self {
        Self::with_capacity(0, maximum)
    }

    pub(super) fn with_capacity(capacity: usize, maximum: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity.min(maximum)),
            maximum,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let new_length =
            self.bytes.len().checked_add(buffer.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "output size overflow")
            })?;
        if new_length > self.maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "OpenPGP output exceeds the maximum size",
            ));
        }

        self.bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for BoundedWriter {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}

pub(super) fn encrypt_bounded_in_context(
    context: &mut Context,
    plaintext: &[u8],
    recipients: &RecipientSet,
    maximum_plaintext: usize,
    maximum_ciphertext: usize,
    flags: EncryptFlags,
) -> Result<Vec<u8>> {
    ensure_payload_size(plaintext.len(), maximum_plaintext, "secret content")?;
    if recipients.as_slice().is_empty() {
        bail!("at least one OpenPGP recipient is required");
    }
    let keys = recipients
        .as_slice()
        .iter()
        .map(|fingerprint| load_encryption_key(context, fingerprint))
        .collect::<Result<Vec<_>>>()?;

    let mut ciphertext = BoundedWriter::new(maximum_ciphertext);
    let mut output = Data::from_writer(&mut ciphertext)
        .map_err(|_| anyhow::anyhow!("could not prepare bounded OpenPGP output"))?;
    let encryption_result = context.encrypt_with_flags(keys.iter(), plaintext, &mut output, flags);
    drop(output);
    // The cause is rarely the plaintext: GnuPG refuses recipients it cannot use. Name the
    // keys that are the user's own but not trusted as such, since the keyring manager can
    // fix exactly that, and say so in the error instead of hiding it.
    let untrusted_own: Vec<String> = keys
        .iter()
        .filter(|key| key.has_secret() && key.owner_trust() != gpgme::Validity::Ultimate)
        .filter_map(|key| key.fingerprint().ok().map(str::to_owned))
        .collect();
    let refusal = |detail: String| -> anyhow::Error {
        if let Some(fingerprint) = untrusted_own.first() {
            tracing::warn!(
                key = %short_fingerprint(fingerprint),
                detail = %detail,
                "OpenPGP encryption refused: the key is here with its private part but GnuPG does not trust it as the user's own"
            );
            let message = kryptopass_i18n::i18n!(
                "GnuPG cannot encrypt with key %1 because it is not marked as yours. Open it in Keys and choose “Mark as Mine”.",
                fingerprint.clone(),
            );
            anyhow::anyhow!("{message}")
        } else {
            tracing::warn!(detail = %detail, recipients = keys.len(), "OpenPGP encryption failed");
            anyhow::anyhow!("OpenPGP encryption failed: {detail}")
        }
    };
    let result = match encryption_result {
        Ok(result) => result,
        Err(error) => return Err(refusal(error.to_string())),
    };
    if let Some(invalid) = result.invalid_recipients().next() {
        let detail = match invalid.reason() {
            Some(error) => format!("recipient refused: {error}"),
            None => "recipient refused".to_owned(),
        };
        return Err(refusal(detail));
    }
    if ciphertext.is_empty() {
        return Err(refusal("empty ciphertext".to_owned()));
    }
    Ok(ciphertext.into_bytes())
}

pub(super) fn decrypt_bounded_in_context(
    context: &mut Context,
    ciphertext: &[u8],
    maximum_ciphertext: usize,
    maximum_plaintext: usize,
    passphrase: Option<&[u8]>,
) -> Result<SensitiveBytes> {
    let mut plaintext = SensitiveOutput {
        bytes: SensitiveBytes::try_with_capacity(
            maximum_plaintext.min(MAX_BOUNDED_INITIAL_CAPACITY),
        )?,
        maximum: maximum_plaintext,
    };
    decrypt_into(
        context,
        ciphertext,
        maximum_ciphertext,
        &mut plaintext,
        passphrase,
    )?;
    Ok(plaintext.bytes)
}

fn decrypt_into<W: Write + Send>(
    context: &mut Context,
    ciphertext: &[u8],
    maximum_ciphertext: usize,
    plaintext: &mut W,
    passphrase: Option<&[u8]>,
) -> Result<()> {
    if ciphertext.is_empty() {
        bail!("OpenPGP ciphertext is empty");
    }
    ensure_payload_size(ciphertext.len(), maximum_ciphertext, "encrypted payload")?;
    let mut output = Data::from_writer(plaintext)
        .map_err(|_| anyhow::anyhow!("could not prepare bounded OpenPGP output"))?;
    let decrypted = if let Some(passphrase) = passphrase {
        context.with_passphrase_provider(
            move |_: PassphraseRequest<'_>, target: &mut dyn Write| {
                target.write_all(passphrase)?;
                Ok(())
            },
            |context| context.decrypt(ciphertext, &mut output),
        )
    } else {
        context.decrypt(ciphertext, &mut output)
    };
    let result = decrypted.map_err(|error| {
        if is_user_dismissal(&error) {
            anyhow::Error::new(PromptDismissed)
        } else {
            anyhow::anyhow!("OpenPGP decryption failed")
        }
    })?;
    drop(output);
    if passphrase.is_none() {
        crate::key_times::used();
    }

    if result.is_legacy_cipher_no_mdc() {
        bail!("legacy OpenPGP ciphertext without integrity protection is not accepted");
    }
    if result.unsupported_algorithm_raw().is_some() {
        bail!("OpenPGP ciphertext uses an unsupported algorithm");
    }
    Ok(())
}
