//! Isolated GnuPG home for the debug synthetic fixture; never the user's keyring.

use anyhow::{Result, bail};
use gpgme::{Context, Data, EncryptFlags, PinentryMode, Protocol};
use kryptopass_core::{MAX_CONTENT_BYTES, RecipientSet};
use std::path::PathBuf;
use zeroize::Zeroize;

use super::bounded::encrypt_bounded_in_context;
use super::synthetic::SyntheticFixture;
use crate::infrastructure::MAX_CIPHERTEXT_BYTES;

pub struct IsolatedGnuPgOpenPgp {
    engine_home: PathBuf,
    passphrase: Vec<u8>,
}

impl IsolatedGnuPgOpenPgp {
    pub(super) fn open_synthetic_fixture_for_transfer(
        engine_home: PathBuf,
        mut fixture: SyntheticFixture,
    ) -> Result<(Self, zeroize::Zeroizing<Vec<u8>>)> {
        ensure_private_engine_home(&engine_home)?;
        let mut context = open_context_at(&engine_home, PinentryMode::Loopback)?;
        let protected_secret_key =
            zeroize::Zeroizing::new(std::mem::take(&mut fixture.secret_key_bytes));
        let key = match context.get_secret_key(fixture.fingerprint.as_str()) {
            Ok(key) => key,
            Err(_) => {
                let mut key_data = Data::from_bytes(protected_secret_key.as_slice())
                    .map_err(|_| anyhow::anyhow!("could not load synthetic OpenPGP fixture"))?;
                context
                    .import(&mut key_data)
                    .map_err(|_| anyhow::anyhow!("could not import synthetic OpenPGP fixture"))?;
                context
                    .get_secret_key(fixture.fingerprint.as_str())
                    .map_err(|_| anyhow::anyhow!("synthetic OpenPGP key is unavailable"))?
            }
        };
        let fingerprint = key
            .fingerprint()
            .map_err(|_| anyhow::anyhow!("synthetic OpenPGP key identity is invalid"))?;
        if !fingerprint.eq_ignore_ascii_case(fixture.fingerprint.as_str())
            || key.protocol() != Protocol::OpenPgp
            || key.is_bad()
            || key.is_revoked()
            || key.is_expired()
            || key.is_disabled()
            || !key.can_encrypt()
            || !key
                .subkeys()
                .any(|subkey| subkey.can_encrypt() && !subkey.is_bad())
        {
            bail!("synthetic OpenPGP key does not match the public fixture");
        }
        Ok((
            Self {
                engine_home,
                passphrase: std::mem::take(&mut fixture.passphrase),
            },
            protected_secret_key,
        ))
    }

    fn open_context(&self) -> Result<Context> {
        open_context_at(&self.engine_home, PinentryMode::Loopback)
    }
}

impl IsolatedGnuPgOpenPgp {
    pub fn encrypt(&self, plaintext: &[u8], recipients: &RecipientSet) -> Result<Vec<u8>> {
        encrypt_bounded_in_context(
            &mut self.open_context()?,
            plaintext,
            recipients,
            MAX_CONTENT_BYTES,
            MAX_CIPHERTEXT_BYTES,
            // This isolated home contains only the exact public fixture pinned above.
            // Its imported certificate has no ownertrust; normal keyrings keep their policy.
            EncryptFlags::NO_ENCRYPT_TO | EncryptFlags::ALWAYS_TRUST,
        )
    }
}

impl Drop for IsolatedGnuPgOpenPgp {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

fn open_context_at(home: &std::path::Path, pinentry: PinentryMode) -> Result<Context> {
    let home = home
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("isolated OpenPGP path is not valid UTF-8"))?;
    let mut context = Context::from_protocol(Protocol::OpenPgp)
        .map_err(|_| anyhow::anyhow!("could not initialize isolated OpenPGP"))?;
    context
        .set_engine_home_dir(home)
        .map_err(|_| anyhow::anyhow!("could not isolate OpenPGP keyring"))?;
    context
        .set_pinentry_mode(pinentry)
        .map_err(|_| anyhow::anyhow!("could not configure isolated OpenPGP"))?;
    Ok(context)
}

fn ensure_private_engine_home(path: &std::path::Path) -> Result<()> {
    use std::fs;

    if fs::symlink_metadata(path).is_err() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .map_err(|_| anyhow::anyhow!("could not create isolated OpenPGP home"))?;
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| anyhow::anyhow!("isolated OpenPGP home is unavailable"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("isolated OpenPGP home is not a real directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            bail!("isolated OpenPGP home permissions are not private");
        }
    }
    Ok(())
}
