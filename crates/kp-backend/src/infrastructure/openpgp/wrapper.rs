//! Engine wrapper that carries the one-shot approval nonce in the environment
//! of exactly one gpg process.

use anyhow::Result;
use gpgme::Context;
use std::io::Write;

/// A tiny `gpg` wrapper that exports the one-shot `PINENTRY_USER_DATA` nonce
/// for exactly one engine process. It avoids touching this process's global
/// environment, which other threads share.
pub(super) struct EngineWrapper {
    path: std::path::PathBuf,
}

impl EngineWrapper {
    pub(super) fn install(context: &mut Context, user_data: &str) -> Result<Self> {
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
