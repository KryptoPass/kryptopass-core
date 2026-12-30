#![cfg(unix)]

use super::{AccessProven, GnuPgOpenPgp};
use anyhow::{Context, Result, bail, ensure};
use kryptopass_core::{KeyFingerprint, RecipientSet};
use kryptopass_secure_memory::SensitiveText;
use std::{
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct TemporaryKeyring {
    path: PathBuf,
}

impl TemporaryKeyring {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("kp-gpg-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn cleanup(&self) -> Result<()> {
        let agent_result = Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.path)
            .args(["--kill", "gpg-agent"])
            .env("GNUPGHOME", &self.path)
            .output();
        // Directory cleanup is attempted even if agent shutdown fails.
        let directory_result = std::fs::remove_dir_all(&self.path);
        let output = agent_result?;
        ensure!(output.status.success(), "temporary agent cleanup failed");
        directory_result?;
        Ok(())
    }
}

impl Drop for TemporaryKeyring {
    fn drop(&mut self) {
        if self.path.exists()
            && let Err(error) = self.cleanup()
        {
            eprintln!("temporary test keyring cleanup failed: {error}");
        }
    }
}

fn tool_available(tool: &str) -> Result<bool> {
    match Command::new(tool).arg("--version").output() {
        Ok(output) => {
            ensure!(output.status.success(), "{tool} --version failed");
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[test]
fn protected_process_roundtrips_with_isolated_gpg_agent() -> Result<()> {
    run_isolated("infrastructure::openpgp::tests::isolated_gpg_roundtrip")
}

#[test]
fn unlocking_asks_once_and_only_trusts_the_person() -> Result<()> {
    run_isolated("infrastructure::openpgp::tests::isolated_unlock")
}

/// Runs one test of this file in its own process, with its own GnuPG home.
fn run_isolated(child: &str) -> Result<()> {
    for tool in ["gpg", "gpgconf"] {
        if !tool_available(tool)? {
            eprintln!("skipping isolated OpenPGP integration: {tool} is not installed");
            return Ok(());
        }
    }
    let keyring = TemporaryKeyring::new()?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", child, "--nocapture"])
        .env("XDG_DATA_HOME", &keyring.path)
        .env("GNUPGHOME", &keyring.path)
        .env("KRYPTO_ISOLATED_GPG_TEST", &keyring.path)
        .output()?;
    // Cleanup precedes reporting child failure; Drop retries cleanup on every error path.
    keyring.cleanup()?;
    ensure!(
        output.status.success(),
        "isolated OpenPGP integration failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn gpg(home: &Path, args: &[&str]) -> Result<Output> {
    let output = Command::new("gpg")
        .arg("--homedir")
        .arg(home)
        .args(args)
        .env("GNUPGHOME", home)
        .output()?;
    ensure!(
        output.status.success(),
        "temporary gpg operation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

#[test]
fn isolated_gpg_roundtrip() -> Result<()> {
    let Some(home) = std::env::var_os("KRYPTO_ISOLATED_GPG_TEST") else {
        return Ok(());
    };
    ensure!(std::env::var_os("GNUPGHOME").as_ref() == Some(&home));
    let home = PathBuf::from(home);
    ensure!(
        home.file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("kp-gpg-"))
    );
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: initialized limit is valid for this call; only this child is affected.
    ensure!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0);
    crate::process_security::initialize()?;
    gpg(
        &home,
        &[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "memory-test@example.invalid",
            "default",
            "default",
            "0",
        ],
    )?;
    let listing = gpg(&home, &["--batch", "--with-colons", "--list-keys"])?;
    let listing = std::str::from_utf8(&listing.stdout)?;
    let fingerprint = listing
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            (fields.next() == Some("fpr"))
                .then(|| fields.nth(8))
                .flatten()
        })
        .context("generated key has no fingerprint")?;
    let recipients = RecipientSet::new(vec![KeyFingerprint::parse(fingerprint)?])?;
    let plaintext = SensitiveText::from(
        "{\"password\":\"secreto-ñ-🦀\\n\\\"\\\\\",\"notes\":\"memory-marker\"}",
    );
    let adapter = GnuPgOpenPgp;
    adapter.validate_recipients(&recipients)?;
    let ciphertext = adapter.encrypt(plaintext.as_bytes(), &recipients)?;
    ensure!(!ciphertext.is_empty());
    let decrypted = adapter.decrypt(&ciphertext)?;
    ensure!(
        decrypted.as_slice() == plaintext.as_bytes(),
        "OpenPGP roundtrip mismatch"
    );
    match adapter.decrypt_bounded(&ciphertext, ciphertext.len(), 8) {
        Ok(_) => bail!("bounded decryption accepted oversized plaintext"),
        Err(error) => ensure!(!format!("{error:?}").contains("memory-marker")),
    }
    // The failed bounded operation must not corrupt the keyring or a later decryption.
    ensure!(adapter.decrypt(&ciphertext)?.as_slice() == plaintext.as_bytes());
    Ok(())
}

#[test]
fn user_dismissal_codes_are_recognized() {
    for dismissal in [
        gpgme::Error::CANCELED,
        gpgme::Error::FULLY_CANCELED,
        gpgme::Error::ASS_CANCELED,
        gpgme::Error::ECANCELED,
        gpgme::Error::NOT_CONFIRMED,
    ] {
        assert!(
            super::is_user_dismissal(&dismissal),
            "{dismissal:?} should be treated as a user dismissal"
        );
    }
    assert!(!super::is_user_dismissal(&gpgme::Error::GENERAL));
}

/// A pinentry that types the same passphrase and writes down each time.
fn install_pinentry(home: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let prompts = home.join("prompts");
    std::fs::write(&prompts, "")?;
    let program = home.join("pinentry");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho OK ready\nwhile read -r command rest; do\ncase $command in\n\
             GETPIN) echo x >> '{}'; echo 'D {UNLOCK_PASSPHRASE}'; echo OK;;\n\
             SETREPEAT*) echo 'ERR 280 not implemented';;\n\
             BYE) echo OK; exit 0;;\n*) echo OK;;\nesac\ndone\n",
            prompts.display()
        ),
    )?;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(
        home.join("gpg-agent.conf"),
        format!("pinentry-program {}\n", program.display()),
    )?;
    Ok(prompts)
}

const UNLOCK_PASSPHRASE: &str = "temporary-test-passphrase-4821";

/// A key whose encryption subkey has a passphrase and whose primary has none.
fn key_with_protected_subkey(home: &Path, user: &str) -> Result<KeyFingerprint> {
    let options = ["--batch", "--pinentry-mode", "loopback", "--passphrase", ""];
    let create = ["--quick-generate-key", user, "default", "default", "0"];
    gpg(home, &[&options[..], &create[..]].concat())?;
    let listing = gpg(
        home,
        &[
            "--batch",
            "--with-colons",
            "--with-keygrip",
            "--list-keys",
            user,
        ],
    )?;
    let listing = String::from_utf8(listing.stdout)?;
    let field = |record: &str| {
        listing
            .lines()
            .filter(|line| line.starts_with(record))
            .filter_map(|line| line.split(':').nth(9).map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let subkey = field("grp:").pop().context("the key has no subkey")?;
    let output = Command::new("gpg-connect-agent")
        .arg("--homedir")
        .arg(home)
        .args([format!("PASSWD {subkey}").as_str(), "/bye"])
        .output()?;
    ensure!(
        String::from_utf8_lossy(&output.stdout).contains("OK"),
        "the subkey got no passphrase"
    );
    let fingerprint = field("fpr:");
    Ok(KeyFingerprint::parse(
        fingerprint.first().context("the key has no fingerprint")?,
    )?)
}

#[test]
fn isolated_unlock() -> Result<()> {
    let Some(home) = std::env::var_os("KRYPTO_ISOLATED_GPG_TEST") else {
        return Ok(());
    };
    ensure!(std::env::var_os("GNUPGHOME").as_ref() == Some(&home));
    let home = PathBuf::from(home);
    let prompts = install_pinentry(&home)?;
    let vault = key_with_protected_subkey(&home, "vault@example.invalid")?;
    let other = key_with_protected_subkey(&home, "other@example.invalid")?;
    let asked = || -> Result<usize> {
        let count = std::fs::read_to_string(&prompts)?.lines().count();
        std::fs::write(&prompts, "")?;
        Ok(count)
    };
    asked()?;
    let adapter = GnuPgOpenPgp;
    let to = |key: &KeyFingerprint| RecipientSet::new(vec![key.clone()]);
    // GnuPG only compresses what gains from it, so this keeps its size.
    let proof: Vec<u8> = (0_u32..4096)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let mut message = adapter.encrypt(&proof, &to(&vault)?)?;
    let theirs = adapter.encrypt(b"other", &to(&other)?)?;
    let recipients = std::slice::from_ref(&vault);

    ensure!(adapter.decrypt_unlock(&message, recipients)?.as_slice() == proof);
    ensure!(asked()? == 1, "the first unlock must ask once");

    // The other key has the same passphrase, and gpg-agent tries the last one.
    adapter.forget_cached_passphrase(&vault)?;
    adapter.decrypt(&theirs)?;
    asked()?;
    ensure!(adapter.decrypt_unlock(&message, recipients)?.as_slice() == proof);
    ensure!(
        asked()? == 1,
        "a primary key without a passphrase must not excuse the subkey that opened"
    );

    let middle = message.len() / 2;
    message[middle] ^= 0xff;
    let error = adapter
        .decrypt_unlock(&message, recipients)
        .err()
        .context("a damaged message was accepted")?;
    ensure!(error.is::<AccessProven>(), "unexpected failure: {error:#}");
    ensure!(asked()? == 1, "a damaged message must ask once");
    Ok(())
}
