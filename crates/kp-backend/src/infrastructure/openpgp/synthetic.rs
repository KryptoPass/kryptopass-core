//! Private synthetic OpenPGP fixture used only in debug builds.

use anyhow::{Result, bail};
use kryptopass_core::{KeyFingerprint, RecipientSet};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
use zeroize::Zeroize;

use super::engine::decode_fingerprint;
use super::isolated::IsolatedGnuPgOpenPgp;
use super::transfer::SyntheticTransferMaterial;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyntheticFixtureManifest {
    fixture_id: String,
    fingerprint: String,
    sha256: String,
    size: usize,
    passphrase: String,
    warning: String,
}

pub struct SyntheticFixture {
    pub(super) fingerprint: KeyFingerprint,
    pub(super) fingerprint_bytes: Vec<u8>,
    pub(super) secret_key_bytes: Vec<u8>,
    pub(super) passphrase: Vec<u8>,
}

/// Returns the validated public identity of the local debug fixture.
/// The private fixture bytes are checked and zeroized before returning.
pub fn synthetic_transfer_fingerprint() -> Result<String> {
    let fixture = SyntheticFixture::load()?;
    Ok(fixture.fingerprint().as_str().to_owned())
}

/// Loads the private synthetic fixture, prepares a protected-key export, and
/// encrypts a fresh challenge to that exact key in its isolated GnuPG home.
/// The secret key stays in zeroizing backend memory until the transfer owner
/// takes it; no temporary export file is created.
pub fn prepare_synthetic_transfer(expected_fingerprint: &str) -> Result<SyntheticTransferMaterial> {
    let fixture = SyntheticFixture::load()?;
    if !fixture
        .fingerprint()
        .as_str()
        .eq_ignore_ascii_case(expected_fingerprint)
    {
        bail!("synthetic OpenPGP fixture changed after local approval");
    }
    let fingerprint = fixture.fingerprint_bytes().to_vec();
    let engine_home =
        PathBuf::from(env!("KP_SYNTHETIC_FIXTURE_DIR")).join("synthetic-transfer-openpgp-v1");
    let fingerprint_key = fixture.fingerprint().clone();
    let (crypto, protected_secret_key) =
        IsolatedGnuPgOpenPgp::open_synthetic_fixture_for_transfer(engine_home, fixture)?;

    let mut challenge = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut challenge[..])
        .map_err(|_| anyhow::anyhow!("could not create synthetic OpenPGP challenge"))?;
    let recipients = RecipientSet::new(vec![fingerprint_key])
        .map_err(|_| anyhow::anyhow!("synthetic OpenPGP recipient is invalid"))?;
    let encrypted_challenge = crypto.encrypt(&challenge[..], &recipients)?;
    let challenge_sha256 = Sha256::digest(&challenge[..]).into();

    Ok(SyntheticTransferMaterial {
        fingerprint,
        protected_secret_key,
        encrypted_challenge,
        challenge_sha256,
    })
}

impl SyntheticFixture {
    pub fn load() -> Result<Self> {
        let directory = PathBuf::from(env!("KP_SYNTHETIC_FIXTURE_DIR"));
        ensure_private_fixture_directory(&directory)?;
        let manifest_path = PathBuf::from(env!("KP_SYNTHETIC_FIXTURE_MANIFEST"));
        let key_path = directory.join("secret-key.pgp");
        let manifest_bytes = zeroize::Zeroizing::new(read_private_fixture_file(&manifest_path)?);
        let mut key_bytes = read_private_fixture_file(&key_path)?;
        let mut manifest: SyntheticFixtureManifest = match serde_json::from_slice(&manifest_bytes) {
            Ok(manifest) => manifest,
            Err(_) => {
                key_bytes.zeroize();
                bail!("synthetic OpenPGP fixture metadata is invalid");
            }
        };
        if manifest.fixture_id != "kp-synthetic-key-v1"
            || !manifest
                .warning
                .to_ascii_uppercase()
                .contains("PUBLIC SYNTHETIC")
            || !manifest.warning.to_ascii_uppercase().contains("NEVER USE")
            || manifest.size != key_bytes.len()
            || manifest.sha256.len() != 64
            || !manifest.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || format!("{:x}", Sha256::digest(&key_bytes)) != manifest.sha256.to_ascii_lowercase()
            || manifest.passphrase.is_empty()
        {
            key_bytes.zeroize();
            manifest.passphrase.zeroize();
            bail!("synthetic OpenPGP fixture metadata does not match its key");
        }
        let fingerprint = match KeyFingerprint::parse(&manifest.fingerprint) {
            Ok(fingerprint) => fingerprint,
            Err(_) => {
                key_bytes.zeroize();
                manifest.passphrase.zeroize();
                bail!("synthetic OpenPGP fixture fingerprint is invalid");
            }
        };
        let fingerprint_bytes = match decode_fingerprint(fingerprint.as_str()) {
            Ok(bytes) => bytes,
            Err(error) => {
                key_bytes.zeroize();
                manifest.passphrase.zeroize();
                return Err(error);
            }
        };
        Ok(Self {
            fingerprint,
            fingerprint_bytes,
            secret_key_bytes: key_bytes,
            passphrase: manifest.passphrase.into_bytes(),
        })
    }

    pub fn fingerprint(&self) -> &KeyFingerprint {
        &self.fingerprint
    }

    pub fn fingerprint_bytes(&self) -> &[u8] {
        &self.fingerprint_bytes
    }
}

impl Drop for SyntheticFixture {
    fn drop(&mut self) {
        self.secret_key_bytes.zeroize();
        self.passphrase.zeroize();
    }
}

fn ensure_private_fixture_directory(path: &std::path::Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| anyhow::anyhow!("synthetic OpenPGP fixture cache is unavailable"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("synthetic OpenPGP fixture cache is not a real directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o777 != 0o700 {
            bail!("synthetic OpenPGP fixture cache is not private");
        }
    }
    Ok(())
}

fn read_private_fixture_file(path: &std::path::Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| anyhow::anyhow!("synthetic OpenPGP fixture file is unavailable"))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("synthetic OpenPGP fixture file is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o777 != 0o600 {
            bail!("synthetic OpenPGP fixture file is not private");
        }
    }
    let maximum = match path.file_name().and_then(|name| name.to_str()) {
        Some("fixture.json") => 8 * 1024,
        Some("secret-key.pgp") => 1024 * 1024,
        _ => bail!("synthetic OpenPGP fixture filename is invalid"),
    };
    if metadata.len() == 0 || metadata.len() > maximum {
        bail!("synthetic OpenPGP fixture file size is invalid");
    }
    fs::read(path).map_err(|_| anyhow::anyhow!("could not read synthetic OpenPGP fixture file"))
}
