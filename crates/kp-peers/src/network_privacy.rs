//! Persisted local network privacy choices of the pairing profile.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use kryptopass_lan::SignalingServer;
use kryptopass_net::NetworkPrivacyPolicy;

use super::PeerError;

/// Persisted file name; renaming it drops the choices saved under the old one.
const FILE: &str = "network-settings-v3.json";
/// Longest interface name kept; Linux allows 15 bytes.
const MAX_INTERFACE_NAME: usize = 64;
const MAX_BYTES: u64 = 16 * 1024;

/// Durable, local-only network settings: the two switches, the signaling
/// server and, in Advanced, the LAN interface. Nothing else is a choice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkPrivacySettings {
    /// Persisted switches applied before network operations.
    pub policy: NetworkPrivacyPolicy,
    /// The one interface to listen and offer on; `None` is «All».
    pub lan_interface: Option<String>,
    /// Signaling server (relay and TURN broker); the official one by default.
    pub server: SignalingServer,
}

/// Load the settings next to the pairing profile. Missing settings are the
/// defaults: Internet by any route, LAN also with a VPN, every interface.
/// Relay-only is honoured in debug builds only.
pub fn load_network_privacy_settings(
    profile_directory: &Path,
) -> Result<NetworkPrivacySettings, PeerError> {
    let path = settings_path(profile_directory)?;
    validate_target(&path)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(NetworkPrivacySettings::default());
        }
        Err(_) => return Err(PeerError::Profile),
    };
    if bytes.len() as u64 > MAX_BYTES {
        return Err(PeerError::Profile);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| PeerError::Profile)?;
    let fields = value.as_object().ok_or(PeerError::Profile)?;
    if fields.len() != 4 || value["v"].as_u64() != Some(3) {
        return Err(PeerError::Profile);
    }
    let mut policy: NetworkPrivacyPolicy =
        serde_json::from_value(value["policy"].clone()).map_err(|_| PeerError::Profile)?;
    policy.relay_only &= cfg!(debug_assertions);
    let lan_interface = match &value["lan_interface"] {
        serde_json::Value::Null => None,
        serde_json::Value::String(name) if valid_interface_name(name) => Some(name.clone()),
        _ => return Err(PeerError::Profile),
    };
    let server = value["server"]
        .as_str()
        .and_then(|host| SignalingServer::parse(host).ok())
        .ok_or(PeerError::Profile)?;
    Ok(NetworkPrivacySettings {
        policy,
        lan_interface,
        server,
    })
}

/// Atomically save the local privacy selection next to the profile. The
/// profile directory may not exist yet; its app-owned parent must already
/// exist so selecting a policy never initializes an identity or trust store.
pub fn save_network_privacy_settings(
    profile_directory: &Path,
    settings: &NetworkPrivacySettings,
) -> Result<(), PeerError> {
    if settings
        .lan_interface
        .as_deref()
        .is_some_and(|name| !valid_interface_name(name))
    {
        return Err(PeerError::Profile);
    }
    let path = settings_path(profile_directory)?;
    let directory = path.parent().ok_or(PeerError::Profile)?;
    let value = serde_json::json!({
        "v": 3,
        "policy": settings.policy,
        "lan_interface": settings.lan_interface,
        "server": settings.server.host(),
    });
    let bytes = serde_json::to_vec(&value).map_err(|_| PeerError::Profile)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(PeerError::Profile);
    }
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| PeerError::Profile)?;
    let temporary = directory.join(format!(".network-privacy-{}.tmp", super::hex(&nonce)));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temporary).map_err(|_| PeerError::Profile)?;
        file.write_all(&bytes).map_err(|_| PeerError::Profile)?;
        file.sync_all().map_err(|_| PeerError::Profile)?;
        validate_target(&path)?;
        fs::rename(&temporary, &path).map_err(|_| PeerError::Profile)?;
        fs::File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| PeerError::Profile)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// A plain interface name: no path separators or control characters.
fn valid_interface_name(name: &str) -> bool {
    (1..=MAX_INTERFACE_NAME).contains(&name.len())
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
        && name != "."
        && name != ".."
}

fn settings_path(profile_directory: &Path) -> Result<PathBuf, PeerError> {
    profile_directory
        .parent()
        .map(|directory| directory.join(FILE))
        .ok_or(PeerError::Profile)
}

fn validate_target(path: &Path) -> Result<(), PeerError> {
    match fs::symlink_metadata(path) {
        Ok(_) => super::validate_private_artifact(path, MAX_BYTES),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(PeerError::Profile),
    }
}
