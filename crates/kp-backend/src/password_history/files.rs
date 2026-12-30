//! The history on disk: one encrypted log, and a file for each password that
//! has not been put in it yet.
//!
//! Adding only writes, so it works whatever happens to the rest. A file goes
//! away once the log that has it is on disk.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use kryptopass_core::RecipientSet;
use kryptopass_core::vault::{Cipher, CipherError};
use zeroize::Zeroizing;

use super::log::{GeneratedPassword, Log};

const LOG: &str = "history.pgp";
const LOCK: &str = "history.lock";
const EXTENSION: &str = "pgp";

pub(super) struct Files<'a, C> {
    pub(super) directory: PathBuf,
    pub(super) cipher: C,
    pub(super) recipients: &'a RecipientSet,
}

impl<C: Cipher> Files<'_, C> {
    /// It is on disk when this returns.
    pub(super) fn add(&self, entry: &GeneratedPassword) -> Result<()> {
        // It becomes part of a path.
        let id = uuid::Uuid::parse_str(&entry.id).context("not a UUID")?;
        self.prepare()?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            512 + 6 * (entry.password.len() + entry.user.len() + entry.origin.len()),
        ));
        serde_json::to_writer(&mut *plaintext, entry)?;
        self.write(&format!("{id}.{EXTENSION}"), &plaintext)
    }

    /// What there is, the newest first.
    pub(super) fn entries(&self) -> Result<Vec<GeneratedPassword>> {
        if !self.directory.try_exists()? {
            return Ok(Vec::new());
        }
        let _turn = self.turn()?;
        let (log, loose) = self.load()?;
        if let Err(error) = self.store(&log, &loose) {
            tracing::warn!(phase = "password", error = %format!("{error:#}"), "history not joined");
        }
        Ok(log.into_entries())
    }

    /// Changes it; fails if that is not on disk.
    pub(super) fn update<T>(&self, now: i64, change: impl FnOnce(&mut Log) -> T) -> Result<T>
    where
        T: Default,
    {
        if !self.directory.try_exists()? {
            return Ok(T::default());
        }
        let _turn = self.turn()?;
        let (mut log, loose) = self.load()?;
        let value = change(&mut log);
        if log.changed() {
            log.trim(now);
        }
        self.store(&log, &loose)?;
        Ok(value)
    }

    /// Another instance of the application may have the same vault. Released
    /// when dropped.
    fn turn(&self) -> Result<File> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.directory.join(LOCK))?;
        // `File::lock` needs Rust 1.89.
        // SAFETY: `lock` owns a valid descriptor for the whole call.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("history not locked");
        }
        Ok(lock)
    }

    /// The log with the loose ones in it, and the files they come from. Fails
    /// while the key is locked, instead of passing for an empty history.
    fn load(&self) -> Result<(Log, Vec<PathBuf>)> {
        let mut log = match fs::read(self.directory.join(LOG)) {
            Ok(message) => {
                let plaintext = self.cipher.decrypt(&message)?;
                serde_json::from_slice(plaintext.as_slice()).context("history not understood")?
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Log::default(),
            Err(error) => return Err(error.into()),
        };
        let mut loose = Vec::new();
        for file in fs::read_dir(&self.directory)? {
            let path = file?.path();
            let Some(id) = loose_id(&path) else {
                continue;
            };
            match self.open(&path, id) {
                Ok(entry) => {
                    log.add(entry);
                    loose.push(path);
                }
                Err(error)
                    if matches!(
                        error.downcast_ref(),
                        Some(CipherError::KeyUnavailable | CipherError::Canceled)
                    ) =>
                {
                    return Err(error);
                }
                // It stays where it is.
                Err(error) => {
                    tracing::warn!(phase = "password", error = %format!("{error:#}"), "generated password not opened");
                }
            }
        }
        Ok((log, loose))
    }

    fn open(&self, path: &Path, id: uuid::Uuid) -> Result<GeneratedPassword> {
        let plaintext = self.cipher.decrypt(&fs::read(path)?)?;
        let mut entry: GeneratedPassword = serde_json::from_slice(plaintext.as_slice())?;
        entry.id = id.to_string();
        Ok(entry)
    }

    fn store(&self, log: &Log, loose: &[PathBuf]) -> Result<()> {
        if log.changed() {
            let mut plaintext = Zeroizing::new(Vec::with_capacity(log.size()));
            serde_json::to_writer(&mut *plaintext, log)?;
            self.write(LOG, &plaintext)?;
        }
        for path in loose {
            if let Err(error) = fs::remove_file(path) {
                tracing::warn!(phase = "password", %error, "file already in the history not removed");
            }
        }
        Ok(())
    }

    fn prepare(&self) -> Result<()> {
        match DirBuilder::new().mode(0o700).create(&self.directory) {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => Err(error.into()),
            _ => Ok(()),
        }
    }

    fn write(&self, name: &str, plaintext: &[u8]) -> Result<()> {
        let message = self.cipher.encrypt(plaintext, self.recipients)?;
        let path = self.directory.join(name);
        let temporary = path.with_extension("tmp");
        let written = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .and_then(|mut file| {
                file.write_all(&message)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&temporary, &path))
            .and_then(|()| File::open(&self.directory)?.sync_all());
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written.context("history not written")
    }
}

/// `None` for the log and for anything that is not ours.
fn loose_id(path: &Path) -> Option<uuid::Uuid> {
    path.extension().filter(|found| *found == EXTENSION)?;
    uuid::Uuid::parse_str(path.file_stem()?.to_str()?).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use kryptopass_core::{KeyFingerprint, SensitiveBytes};

    use super::super::log::PasswordState;
    use super::*;

    /// Reverses the bytes. One that starts with `!` is not for this device, and
    /// the key of one that starts with `?` is locked.
    struct Reverse;

    impl Cipher for Reverse {
        fn check_recipients(&self, _: &RecipientSet) -> Result<(), CipherError> {
            Ok(())
        }
        fn encrypt(&self, plaintext: &[u8], _: &RecipientSet) -> Result<Vec<u8>, CipherError> {
            Ok(plaintext.iter().rev().copied().collect())
        }
        fn decrypt(&self, message: &[u8]) -> Result<SensitiveBytes, CipherError> {
            match message.first() {
                Some(b'!') => return Err(CipherError::NotARecipient),
                Some(b'?') => return Err(CipherError::KeyUnavailable),
                _ => {}
            }
            Ok(message.iter().rev().copied().collect::<Vec<_>>().into())
        }
        fn encrypt_index(&self, _: &[u8], _: &KeyFingerprint) -> Result<Vec<u8>, CipherError> {
            Err(CipherError::KeyUnavailable)
        }
        fn decrypt_index(&self, _: &[u8]) -> Result<SensitiveBytes, CipherError> {
            Err(CipherError::KeyUnavailable)
        }
        fn secret_keys(&self) -> Result<Vec<KeyFingerprint>, CipherError> {
            Ok(Vec::new())
        }
    }

    fn recipients() -> RecipientSet {
        RecipientSet::new(vec![KeyFingerprint::parse(&"A".repeat(40)).unwrap()]).unwrap()
    }

    fn with_files(test: impl FnOnce(&Files<'_, Reverse>)) {
        let directory = std::env::temp_dir().join(format!("kp-history-{}", uuid::Uuid::new_v4()));
        test(&Files {
            directory: directory.clone(),
            cipher: Reverse,
            recipients: &recipients(),
        });
        fs::remove_dir_all(directory).unwrap();
    }

    fn entry(created: i64) -> GeneratedPassword {
        // As the versions without a log wrote them.
        let mut entry: GeneratedPassword = serde_json::from_value(serde_json::json!({
            "origin": "https://example.org",
            "user": "",
            "item": null,
            "created": created,
            "password": format!("secret {created}"),
        }))
        .unwrap();
        entry.id = uuid::Uuid::new_v4().to_string();
        entry
    }

    fn loose(files: &Files<'_, Reverse>) -> usize {
        fs::read_dir(&files.directory)
            .unwrap()
            .filter(|file| loose_id(&file.as_ref().unwrap().path()).is_some())
            .count()
    }

    #[test]
    fn reading_joins_the_loose_ones_without_losing_any() {
        with_files(|files| {
            (0..3).for_each(|at| files.add(&entry(at)).unwrap());
            assert_eq!(loose(files), 3);
            let read = files.entries().unwrap();
            assert_eq!(loose(files), 0);
            files.add(&entry(3)).unwrap();
            let all = files.entries().unwrap();
            assert_eq!(read.len(), 3);
            let passwords = all.iter().map(|one| one.password.as_str());
            assert!(passwords.eq(["secret 3", "secret 2", "secret 1", "secret 0"]));
            assert!(all.iter().all(|one| one.state == PasswordState::Unsaved));
        });
    }

    #[test]
    fn a_change_reaches_one_that_is_still_loose() {
        with_files(|files| {
            let one = entry(0);
            files.add(&one).unwrap();
            files.update(5, |log| log.save(&one.id, "item", 5)).unwrap();
            // As if its removal had failed: what the log says goes first.
            files.add(&one).unwrap();
            let read = files.entries().unwrap();
            assert_eq!(read.len(), 1);
            assert_eq!(read[0].state, PasswordState::Saved);
            assert_eq!(read[0].item.as_deref(), Some("item"));
            assert_eq!(loose(files), 0);
        });
    }

    #[test]
    fn what_does_not_open_stays_on_disk() {
        with_files(|files| {
            files.add(&entry(0)).unwrap();
            let name = format!("{}.{EXTENSION}", uuid::Uuid::new_v4());
            fs::write(files.directory.join(name), b"!").unwrap();
            assert_eq!(files.entries().unwrap().len(), 1);
            assert_eq!(loose(files), 1);

            fs::write(files.directory.join(LOG), b"!").unwrap();
            files.add(&entry(1)).unwrap();
            assert!(files.entries().is_err());
            assert!(files.update(0, |log| log.tell().count()).is_err());
            assert_eq!(fs::read(files.directory.join(LOG)).unwrap(), b"!");
            assert_eq!(loose(files), 2);
        });
    }

    #[test]
    fn with_the_key_locked_it_is_not_empty() {
        with_files(|files| {
            files.add(&entry(0)).unwrap();
            let name = format!("{}.{EXTENSION}", uuid::Uuid::new_v4());
            fs::write(files.directory.join(name), b"?").unwrap();
            assert!(files.entries().is_err());
            assert!(files.update(0, |log| log.tell().count()).is_err());
            assert_eq!(loose(files), 2);
        });
    }
}
