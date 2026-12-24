//! Detached signatures over short statements, such as device certificates.

use gpgme::HashAlgorithm;
use tracing::{debug, info, instrument, warn};

use crate::backend::{self, subkey_fingerprint};
use crate::error::{Error, Result, Step, Unconfirmed, gpg};
use crate::keyring::Keyring;
use crate::types::Fingerprint;

impl Keyring {
    /// Signs `message` with `signer`: its primary key or a signing subkey, as
    /// GnuPG chooses. gpg-agent may ask for the passphrase.
    #[instrument(
        level = "debug",
        skip(self, message),
        fields(signer = %signer.key_id(), bytes = message.len())
    )]
    pub fn sign_detached(&self, signer: &Fingerprint, message: &[u8]) -> Result<Vec<u8>> {
        let mut session = self.session()?;
        let key = session.require(signer)?;
        backend::require_secret(&key, signer)?;
        if key.is_revoked() || key.is_disabled() || key.is_invalid() {
            return Err(Error::KeyUnusable(signer.clone()));
        }
        if key.is_expired() {
            return Err(Error::KeyExpired(signer.clone()));
        }
        session
            .context
            .add_signer(&key)
            .map_err(gpg(Step::SelectSigner))?;
        let mut signature = Vec::new();
        session
            .context
            .sign_detached(message, &mut signature)
            .map_err(gpg(Step::Sign))?;
        self.secret_used();
        if signature.is_empty() {
            return Err(Error::Unconfirmed(Unconfirmed::EmptyOutput));
        }
        info!(signer = %signer.key_id(), "Keyring: signed a statement");
        Ok(signature)
    }

    /// Whether `signature` is one detached signature of `message` made by the
    /// primary key `signer` or one of its subkeys.
    ///
    /// False when the key is not here or is revoked. A key that expired later
    /// still proves what it signed. It never goes to the network, whatever the
    /// person's GnuPG options say.
    #[instrument(
        level = "debug",
        skip(self, message, signature),
        fields(signer = %signer.key_id())
    )]
    pub fn verify_detached(
        &self,
        signer: &Fingerprint,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool> {
        let refused = |reason: &'static str| {
            warn!(signer = %signer.key_id(), reason, "Keyring: statement not verified");
            Ok(false)
        };
        let mut session = self.session()?;
        let Some(key) = session.find(signer)? else {
            return refused("key_missing");
        };
        if key.is_revoked() || key.is_invalid() {
            return refused("key_revoked");
        }
        session.context.set_offline(true);
        // Input GnuPG cannot read as a signature is an error to GPGME, and
        // only an unproven statement here.
        let Ok(result) = session.context.verify_detached(signature, message) else {
            return refused("malformed_signature");
        };
        let mut signatures = result.signatures();
        let (Some(found), None) = (signatures.next(), signatures.next()) else {
            return refused("signature_count");
        };
        if let Err(status) = found.status()
            && status.code() != gpgme::Error::KEY_EXPIRED.code()
        {
            return refused("bad_signature");
        }
        let strong = matches!(
            found.hash_algorithm(),
            HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512
        );
        if !strong || found.is_wrong_key_usage() {
            return refused("weak_signature");
        }
        let made_by = found
            .fingerprint()
            .ok()
            .and_then(|raw| Fingerprint::parse(raw).ok());
        let belongs = made_by.is_some()
            && key
                .subkeys()
                .any(|subkey| subkey_fingerprint(&subkey) == made_by);
        if !belongs {
            return refused("other_key");
        }
        debug!("Keyring: statement verified");
        Ok(true)
    }

    /// Whether the primary key is here and revoked.
    pub fn is_revoked(&self, fingerprint: &Fingerprint) -> Result<bool> {
        Ok(self
            .session()?
            .find(fingerprint)?
            .is_some_and(|key| key.is_revoked()))
    }
}
