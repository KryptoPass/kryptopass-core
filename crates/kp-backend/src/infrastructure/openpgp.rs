//! OpenPGP operations backed by the user's GnuPG keyring.

use anyhow::{Result, bail};
use gpgme::{
    Context, Data, EncryptFlags, ExportMode, Key, PassphraseRequest, PinentryMode, Protocol,
};
use kryptopass_core::{KeyFingerprint, MAX_CONTENT_BYTES, RecipientSet};
use kryptopass_secure_memory::SensitiveBytes;
#[cfg(debug_assertions)]
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{self, Write};
#[cfg(debug_assertions)]
use std::{fs, path::PathBuf};
#[cfg(debug_assertions)]
use zeroize::Zeroize;

use super::MAX_CIPHERTEXT_BYTES;

const MAX_BOUNDED_INITIAL_CAPACITY: usize = 64 * 1024;

#[cfg(test)]
#[path = "../../tests/unit/infrastructure/openpgp.rs"]
mod tests;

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

    /// Decrypts a challenge that proves access to `recipients`, tagging the
    /// `gpg` process with a one-shot nonce so the pinentry can tell the person
    /// that KryptoPass itself asked. A failure to set the nonce only means the
    /// local dialog shows the process name instead.
    pub fn decrypt_unlock(
        &self,
        ciphertext: &[u8],
        recipients: &[KeyFingerprint],
    ) -> Result<SensitiveBytes> {
        let keygrips = self.keygrips(recipients).unwrap_or_default();
        let token =
            super::approvals::begin_token(keygrips, super::approvals::Operation::UnlockVault);
        let mut context = open_context()?;
        let _wrapper = token
            .as_ref()
            .and_then(|token| EngineWrapper::install(&mut context, token.value()).ok());
        decrypt_bounded_in_context(
            &mut context,
            ciphertext,
            MAX_CIPHERTEXT_BYTES,
            MAX_CONTENT_BYTES,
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
fn is_user_dismissal(error: &gpgme::Error) -> bool {
    let code = error.code();
    code == gpgme::Error::CANCELED.code()
        || code == gpgme::Error::FULLY_CANCELED.code()
        || code == gpgme::Error::ASS_CANCELED.code()
        || code == gpgme::Error::ECANCELED.code()
        || code == gpgme::Error::NOT_CONFIRMED.code()
}

/// OpenPGP adapter pinned to one private, isolated keyring directory.
/// Used only by the public synthetic Sync fixture; never points at the user's
/// normal GnuPG home.
#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
pub struct SyntheticFixture {
    fingerprint: KeyFingerprint,
    fingerprint_bytes: Vec<u8>,
    secret_key_bytes: Vec<u8>,
    passphrase: Vec<u8>,
}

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

/// Returns the validated public identity of the local debug fixture.
/// The private fixture bytes are checked and zeroized before returning.
#[cfg(debug_assertions)]
pub fn synthetic_transfer_fingerprint() -> Result<String> {
    let fixture = SyntheticFixture::load()?;
    Ok(fixture.fingerprint().as_str().to_owned())
}

/// Loads the private synthetic fixture, prepares a protected-key export, and
/// encrypts a fresh challenge to that exact key in its isolated GnuPG home.
/// The secret key stays in zeroizing backend memory until the transfer owner
/// takes it; no temporary export file is created.
#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
impl Drop for SyntheticFixture {
    fn drop(&mut self) {
        self.secret_key_bytes.zeroize();
        self.passphrase.zeroize();
    }
}

#[cfg(debug_assertions)]
pub struct IsolatedGnuPgOpenPgp {
    engine_home: PathBuf,
    passphrase: Vec<u8>,
}

#[cfg(debug_assertions)]
impl IsolatedGnuPgOpenPgp {
    fn open_synthetic_fixture_for_transfer(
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
impl Drop for IsolatedGnuPgOpenPgp {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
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
struct BoundedWriter {
    bytes: Vec<u8>,
    maximum: usize,
}

impl BoundedWriter {
    fn new(maximum: usize) -> Self {
        Self::with_capacity(0, maximum)
    }

    fn with_capacity(capacity: usize, maximum: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity.min(maximum)),
            maximum,
        }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn into_bytes(mut self) -> Vec<u8> {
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

fn open_context() -> Result<Context> {
    let mut context = Context::from_protocol(Protocol::OpenPgp)
        .map_err(|_| anyhow::anyhow!("could not initialize OpenPGP"))?;
    context
        .set_pinentry_mode(PinentryMode::Ask)
        .map_err(|_| anyhow::anyhow!("could not configure OpenPGP pinentry"))?;

    Ok(context)
}

/// A tiny `gpg` wrapper that exports the one-shot `PINENTRY_USER_DATA` nonce
/// for exactly one engine process. It avoids touching this process's global
/// environment, which other threads share.
struct EngineWrapper {
    path: std::path::PathBuf,
}

impl EngineWrapper {
    fn install(context: &mut Context, user_data: &str) -> Result<Self> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let program = context
            .engine_info()
            .path()
            .map_err(|_| anyhow::anyhow!("could not locate the OpenPGP engine"))?
            .to_owned();
        let directory = wrapper_directory()
            .ok_or_else(|| anyhow::anyhow!("no private runtime directory for the engine"))?;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow::anyhow!("could not name the engine wrapper"))?;
        let path = directory.join(format!("gpg-{}.sh", hex(&random)));
        let installed = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&path)
                .map_err(|_| anyhow::anyhow!("could not create the engine wrapper"))?;
            file.write_all(wrapper_script(&program, user_data).as_bytes())?;
            file.flush()?;
            drop(file);
            // A `noexec` runtime dir, a sandbox or a missing shell would make
            // every unlock fail if we pointed gpgme at an unrunnable wrapper.
            // Run it once; on failure the caller falls back to the real engine.
            let preflight = std::process::Command::new(&path)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|_| anyhow::anyhow!("could not run the engine wrapper"))?;
            if !preflight.success() {
                return Err(anyhow::anyhow!("the engine wrapper did not run"));
            }
            context
                .set_engine_path(
                    path.to_str()
                        .ok_or_else(|| anyhow::anyhow!("engine wrapper path is not UTF-8"))?,
                )
                .map_err(|_| anyhow::anyhow!("could not point the engine at the wrapper"))?;
            Ok(())
        })();
        if let Err(error) = installed {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        Ok(Self { path })
    }
}

impl Drop for EngineWrapper {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// `$XDG_RUNTIME_DIR/<app-id>/`, already used for `approval.sock`, created
/// and checked private before writing a wrapper there.
fn wrapper_directory() -> Option<std::path::PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let socket = kryptopass_approval::socket_path().ok()?;
    let directory = socket.parent()?.to_path_buf();
    match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let metadata = std::fs::symlink_metadata(&directory).ok()?;
    let uid = kryptopass_process::effective_uid();
    if metadata.is_dir()
        && !metadata.file_type().is_symlink()
        && metadata.uid() == uid
        && metadata.permissions().mode() & 0o077 == 0
    {
        remove_stale_wrappers(&directory);
        Some(directory)
    } else {
        None
    }
}

/// Wrappers left behind by a `SIGKILL`ed operation are removed lazily; a live
/// operation never lasts an hour, so the age check cannot hit one.
fn remove_stale_wrappers(directory: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !(name.starts_with("gpg-") && name.ends_with(".sh")) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let Ok(modified) = entry.metadata().and_then(|metadata| metadata.modified()) else {
            continue;
        };
        if now.duration_since(modified).unwrap_or_default() > std::time::Duration::from_secs(3600) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The wrapper's whole content: export the nonce, then hand over to the real
/// engine. Kept separate so the quoting can be tested without spawning.
fn wrapper_script(program: &str, user_data: &str) -> String {
    format!(
        "#!/bin/sh\nexport PINENTRY_USER_DATA={}\nexec {} \"$@\"\n",
        shell_quote(user_data),
        shell_quote(program)
    )
}

/// Quotes a value for `/bin/sh` with single quotes.
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    text
}

#[cfg(test)]
mod wrapper_tests {
    use super::{hex, shell_quote, wrapper_script};

    #[test]
    fn hex_is_lowercase_and_padded() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn wrapper_script_exports_the_nonce_and_execs_the_engine() {
        let script = wrapper_script("/usr/bin/gpg", "abc123");
        assert_eq!(
            script,
            "#!/bin/sh\nexport PINENTRY_USER_DATA='abc123'\nexec '/usr/bin/gpg' \"$@\"\n"
        );
    }
}

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

fn encrypt_bounded_in_context(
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
            let message = crate::i18n::trf(
                "GnuPG cannot encrypt with key %1 because it is not marked as yours. Open it in Keys and choose “Mark as Mine”.",
                std::slice::from_ref(fingerprint),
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

fn decrypt_bounded_in_context(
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

    if result.is_legacy_cipher_no_mdc() {
        bail!("legacy OpenPGP ciphertext without integrity protection is not accepted");
    }
    if result.unsupported_algorithm_raw().is_some() {
        bail!("OpenPGP ciphertext uses an unsupported algorithm");
    }
    Ok(())
}

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

fn decode_fingerprint(fingerprint: &str) -> Result<Vec<u8>> {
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

fn load_encryption_key(context: &mut Context, fingerprint: &KeyFingerprint) -> Result<Key> {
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

/// Receiving the vault identity from a paired phone (key transfer v3).
pub mod inbound_key;

/// Last 16 hex digits of a fingerprint: enough to tell keys apart in a log.
fn short_fingerprint(fingerprint: &str) -> &str {
    &fingerprint[fingerprint.len().saturating_sub(16)..]
}
