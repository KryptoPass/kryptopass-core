//! Exporting a protected private key of the user's vault identity with a fresh
//! challenge for the paired phone.

use anyhow::{Result, bail};
use gpgme::{Data, EncryptFlags, ExportMode, Protocol};
use kryptopass_core::{KeyFingerprint, RecipientSet};
use sha2::{Digest, Sha256};

use super::bounded::{BoundedWriter, encrypt_bounded_in_context};
use super::engine::{GnuPgOpenPgp, decode_fingerprint, open_context};

/// Backend-only material for one key transfer: the synthetic fixture or the
/// vault identity. This type intentionally has no `Debug` implementation and
/// is never exposed through a CXX/QML property.
pub struct SyntheticTransferMaterial {
    pub fingerprint: Vec<u8>,
    pub protected_secret_key: zeroize::Zeroizing<Vec<u8>>,
    pub encrypted_challenge: Vec<u8>,
    pub challenge_sha256: [u8; 32],
}

/// Largest protected secret key accepted for a transfer, equal to the wire limit.
const MAX_TRANSFER_KEY_BYTES: usize = 1024 * 1024;
/// Largest encrypted challenge accepted by the offer.
const MAX_TRANSFER_CHALLENGE_BYTES: usize = 16 * 1024;

/// Exports the protected secret key of the selected identity from the user's
/// GnuPG keyring and encrypts a fresh challenge to it.
///
/// The cached passphrase is forgotten first, so gpg-agent always asks for it in
/// pinentry before exporting: the export needs the owner at this desk even
/// while the vault is unlocked. Afterwards the vault asks for the passphrase
/// again on its next decryption. The exported block stays protected by that
/// same passphrase; no temporary export file is created.
pub fn prepare_private_key_transfer(
    fingerprint: &KeyFingerprint,
) -> Result<SyntheticTransferMaterial> {
    let fingerprint_bytes = decode_fingerprint(fingerprint.as_str())?;
    if fingerprint_bytes.len() != 20 {
        bail!("only OpenPGP v4 identities can be sent to the phone");
    }
    let mut context = open_context()?;
    let key = context
        .get_secret_key(fingerprint.as_str())
        .map_err(|_| anyhow::anyhow!("the selected identity has no secret key in GnuPG"))?;
    let stored = key
        .fingerprint()
        .map_err(|_| anyhow::anyhow!("the selected identity is invalid"))?;
    if !stored.eq_ignore_ascii_case(fingerprint.as_str())
        || key.protocol() != Protocol::OpenPgp
        || key.is_bad()
        || key.is_invalid()
        || !key.can_encrypt()
        || !key
            .subkeys()
            .any(|subkey| subkey.can_encrypt() && !subkey.is_bad())
    {
        bail!("the selected identity cannot be sent");
    }
    // Fail closed: without a fresh prompt the export would not prove presence.
    GnuPgOpenPgp.forget_cached_passphrase(fingerprint)?;

    let mut exported = BoundedWriter::with_capacity(MAX_TRANSFER_KEY_BYTES, MAX_TRANSFER_KEY_BYTES);
    {
        let mut output = Data::from_writer(&mut exported)
            .map_err(|_| anyhow::anyhow!("could not prepare the key export"))?;
        context
            .export_keys([&key], ExportMode::SECRET, &mut output)
            .map_err(|_| anyhow::anyhow!("GnuPG did not export the selected identity"))?;
    }
    if exported.is_empty() {
        bail!("GnuPG did not export the selected identity");
    }
    let protected_secret_key = zeroize::Zeroizing::new(exported.into_bytes());

    let mut challenge = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut challenge[..])
        .map_err(|_| anyhow::anyhow!("could not create the transfer challenge"))?;
    let recipients = RecipientSet::new(vec![fingerprint.clone()])
        .map_err(|_| anyhow::anyhow!("the selected identity is not a valid recipient"))?;
    let encrypted_challenge = encrypt_bounded_in_context(
        &mut context,
        &challenge[..],
        &recipients,
        challenge.len(),
        MAX_TRANSFER_CHALLENGE_BYTES,
        EncryptFlags::NO_ENCRYPT_TO,
    )?;
    let challenge_sha256 = Sha256::digest(&challenge[..]).into();

    Ok(SyntheticTransferMaterial {
        fingerprint: fingerprint_bytes,
        protected_secret_key,
        encrypted_challenge,
        challenge_sha256,
    })
}
