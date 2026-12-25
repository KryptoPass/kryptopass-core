//! Site icons kept on disk between runs.
//!
//! An icon shows which site it belongs to, so a readable cache would list the
//! person's accounts while the vault is locked. Each file is named with a MAC
//! of the host and sealed with a key the caller only has while the vault is
//! open. Sizes are padded, as a picture's exact size also identifies it. The
//! number of files and their dates stay visible.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The vault's icon key; the ones in use are derived from it.
pub type CacheKey = Zeroizing<[u8; 32]>;

/// Largest icon kept.
pub const MAX_ICON_BYTES: usize = 512 * 1024;

const EXTENSION: &str = "icon";
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const LENGTH_BYTES: usize = 4;
const SMALLEST_PADDED: usize = 4 * 1024;
const MAX_FILE_BYTES: u64 =
    (NONCE_BYTES + TAG_BYTES + (LENGTH_BYTES + MAX_ICON_BYTES).next_power_of_two()) as u64;

/// The icons in one directory, which belongs to this cache alone.
pub struct IconCache {
    directory: PathBuf,
}

impl IconCache {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// The icon of `host`, if it is stored and was sealed with `key`.
    pub fn read(&self, key: &CacheKey, host: &str) -> Option<Vec<u8>> {
        let mut sealed = Vec::new();
        File::open(self.path(key, host))
            .ok()?
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut sealed)
            .ok()?;
        if sealed.len() as u64 > MAX_FILE_BYTES {
            return None;
        }
        open(key, host, &sealed)
    }

    /// Stores the icon of `host`, replacing the previous one.
    pub fn write(&self, key: &CacheKey, host: &str, icon: &[u8]) -> io::Result<()> {
        let sealed = seal(key, host, icon)?;
        fs::create_dir_all(&self.directory)?;
        // Created private, and complete before it takes the final name.
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(&sealed)?;
        file.persist(self.path(key, host))
            .map_err(|error| error.error)?;
        Ok(())
    }

    /// Changes whenever the icon of `host` does, without reading it.
    pub fn stamp(&self, key: &CacheKey, host: &str) -> Option<u64> {
        let metadata = fs::symlink_metadata(self.path(key, host)).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some((modified.as_millis() as u64).max(1))
    }

    fn path(&self, key: &CacheKey, host: &str) -> PathBuf {
        let name: String = derive(key, "name", host.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.directory.join(name).with_extension(EXTENSION)
    }
}

/// Deletes the readable cache of earlier versions: its PNG files, named with
/// an unkeyed hash of the site, and the directory if nothing else is in it.
pub fn remove_readable_cache(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut removed = 0_usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let ours = name
            .to_str()
            .and_then(|name| name.strip_suffix(".png"))
            .is_some_and(|name| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()));
        if ours && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    let _ = fs::remove_dir(directory);
    tracing::info!(removed, "Readable site icons removed from disk");
}

/// A key or name for one purpose, so none is used for two.
fn derive(key: &CacheKey, purpose: &str, value: &[u8]) -> Zeroizing<[u8; 32]> {
    #[expect(clippy::expect_used, reason = "HMAC takes keys of any length")]
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_slice()).expect("any key length");
    mac.update(purpose.as_bytes());
    mac.update(&[0]);
    mac.update(value);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn cipher(key: &CacheKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(derive(key, "content", &[]).as_slice().into())
}

/// `nonce || ciphertext`, over the icon's length, the icon and zeros.
fn seal(key: &CacheKey, host: &str, icon: &[u8]) -> io::Result<Vec<u8>> {
    if icon.is_empty() || icon.len() > MAX_ICON_BYTES {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let padded = (LENGTH_BYTES + icon.len())
        .next_power_of_two()
        .max(SMALLEST_PADDED);
    let mut plaintext = Vec::with_capacity(padded);
    plaintext.extend_from_slice(&(icon.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(icon);
    plaintext.resize(padded, 0);

    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let ciphertext = cipher(key)
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: host.as_bytes(),
            },
        )
        .map_err(|_| io::Error::other("the icon was not sealed"))?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

fn open(key: &CacheKey, host: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_BYTES)?;
    let plaintext = cipher(key)
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: host.as_bytes(),
            },
        )
        .ok()?;
    let (length, rest) = plaintext.split_first_chunk::<LENGTH_BYTES>()?;
    rest.get(..u32::from_le_bytes(*length) as usize)
        .map(<[u8]>::to_vec)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests assert their setup")]
mod tests {
    use super::*;

    fn key(byte: u8) -> CacheKey {
        Zeroizing::new([byte; 32])
    }

    fn only_file(directory: &Path) -> PathBuf {
        let files: Vec<_> = fs::read_dir(directory)
            .expect("list")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert_eq!(files.len(), 1);
        files[0].clone()
    }

    #[test]
    fn an_icon_returns_only_with_its_key_and_host() {
        let home = tempfile::tempdir().expect("directory");
        let cache = IconCache::new(home.path().join("icons"));
        assert_eq!(cache.stamp(&key(1), "alpha.org"), None);
        cache
            .write(&key(1), "alpha.org", b"picture")
            .expect("write");

        assert_eq!(
            cache.read(&key(1), "alpha.org").as_deref(),
            Some(&b"picture"[..])
        );
        assert!(cache.stamp(&key(1), "alpha.org").is_some());
        assert_eq!(cache.read(&key(2), "alpha.org"), None);
        assert_eq!(cache.read(&key(1), "beta.org"), None);

        // Renamed over another site's icon, it does not pass for it.
        let stored = only_file(&home.path().join("icons"));
        fs::rename(stored, cache.path(&key(1), "beta.org")).expect("rename");
        assert_eq!(cache.read(&key(1), "beta.org"), None);
    }

    #[test]
    fn the_file_tells_neither_the_site_nor_the_size() {
        let home = tempfile::tempdir().expect("directory");
        let mut sizes = Vec::new();
        for icon in [&[7_u8; 300][..], &[7_u8; 3000][..]] {
            let directory = home.path().join(icon.len().to_string());
            let cache = IconCache::new(directory.clone());
            cache.write(&key(1), "alpha.org", icon).expect("write");
            let bytes = fs::read(only_file(&directory)).expect("read");
            assert!(!bytes.windows(16).any(|window| window == [7_u8; 16]));
            sizes.push(bytes.len());
        }
        assert_eq!(sizes[0], sizes[1]);
        let cache = IconCache::new(PathBuf::new());
        assert_ne!(
            cache.path(&key(1), "alpha.org"),
            cache.path(&key(2), "alpha.org")
        );
    }

    #[test]
    fn a_damaged_or_oversized_file_is_no_icon() {
        let home = tempfile::tempdir().expect("directory");
        let cache = IconCache::new(home.path().to_path_buf());
        let largest = vec![1; MAX_ICON_BYTES];
        cache.write(&key(1), "alpha.org", &largest).expect("write");
        assert_eq!(cache.read(&key(1), "alpha.org"), Some(largest));
        assert!(
            cache
                .write(&key(1), "alpha.org", &vec![1; MAX_ICON_BYTES + 1])
                .is_err()
        );
        fs::write(cache.path(&key(1), "alpha.org"), b"short").expect("damage");
        assert_eq!(cache.read(&key(1), "alpha.org"), None);
    }

    #[test]
    fn the_readable_cache_goes_and_other_files_stay() {
        let home = tempfile::tempdir().expect("directory");
        let old = home.path().join("favicons");
        fs::create_dir(&old).expect("create");
        fs::write(old.join(format!("{}.png", "a1".repeat(32))), b"png").expect("write");
        fs::write(old.join("note.txt"), b"kept").expect("write");
        remove_readable_cache(&old);
        assert_eq!(only_file(&old), old.join("note.txt"));
        fs::remove_file(old.join("note.txt")).expect("remove");
        remove_readable_cache(&old);
        assert!(!old.exists());
    }
}
