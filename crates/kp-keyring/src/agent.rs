//! The gpg-agent passphrase cache, read and cleared over its Assuan socket.
//!
//! A short-lived [`UnixStream`] speaks the few commands needed to know whether
//! a key is cached (`KEYINFO`) and to drop it (`CLEAR_PASSPHRASE`,
//! `RELOADAGENT`). The only process spawned is one `gpgconf --list-dirs` when
//! the cache is created, to find the socket. Only metadata crosses this
//! module; passphrases are never requested, set or returned.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::UnixStream,
    },
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

/// Assuan allows 1000 bytes per line; accept some slack before giving up.
const MAX_LINE: usize = 4096;
/// A local agent answers in microseconds; this only bounds a stuck peer.
const TIMEOUT: Duration = Duration::from_secs(2);

/// The 40 hexadecimal digits gpg-agent uses to identify a secret key.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Keygrip(String);

impl Keygrip {
    /// Parses 40 hexadecimal digits in either case and stores them upper case.
    pub fn parse(input: &str) -> Result<Self, AgentCacheError> {
        let bytes = input.as_bytes();
        if bytes.len() != 40 || !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(AgentCacheError::InvalidKeygrip);
        }
        Ok(Self(input.to_ascii_uppercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Keygrip {
    type Err = AgentCacheError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl fmt::Display for Keygrip {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What the agent reports about one key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyLockState {
    /// The passphrase is not cached.
    Locked,
    /// The passphrase is cached (`CACHED == 1`).
    Unlocked,
    /// The key has no passphrase (`PROTECTION == 'C'`).
    Unprotected,
    /// A smartcard key whose card is inserted.
    SmartcardPresent,
    /// A smartcard key whose card is missing.
    SmartcardMissing,
}

/// One key as reported by `KEYINFO`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyStatus {
    pub keygrip: Keygrip,
    pub state: KeyLockState,
    pub is_ssh: bool,
}

/// A fail-closed view of the cache. When the agent cannot be reached every
/// key is absent and therefore reported as locked.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeyCacheSnapshot {
    /// Monotonic; changes only when `keys` or `agent_reachable` really change.
    pub revision: u64,
    pub agent_reachable: bool,
    pub keys: BTreeMap<Keygrip, KeyStatus>,
}

/// The operations the synchronizer needs; a test can implement it in memory.
pub trait AgentCachePort: Send + Sync {
    fn query_keys(&self) -> Result<Vec<KeyStatus>, AgentCacheError>;
    fn clear_key(&self, keygrip: &Keygrip) -> Result<(), AgentCacheError>;
    fn reload_agent(&self) -> Result<(), AgentCacheError>;

    /// Directories whose changes may mean new keys or a restarted agent.
    fn watch_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentCacheError {
    #[error("a keygrip needs 40 hexadecimal digits")]
    InvalidKeygrip,
    #[error("the gpg-agent socket is not safe to use")]
    UnsafeSocket,
    #[error("gpg-agent is not reachable")]
    Unreachable,
    #[error("gpg-agent rejected the request")]
    Rejected,
    #[error("gpg-agent returned malformed data")]
    Protocol,
    #[error("gpg-agent I/O failed")]
    Io(#[from] io::Error),
}

/// The socket of the agent for this profile.
///
/// Asks `gpgconf --list-dirs`, which knows GnuPG's rules: with a non-default
/// `GNUPGHOME` and a runtime directory the socket is in
/// `/run/user/<uid>/gnupg/d.<hash>/`, which cannot be guessed. Without
/// `gpgconf` the default layout is assumed.
pub fn agent_socket_path() -> Result<PathBuf, AgentCacheError> {
    if let Some(socket) = gpgconf_dirs().and_then(|dirs| dirs.agent_socket) {
        return Ok(socket);
    }
    guessed_socket_path()
}

fn guessed_socket_path() -> Result<PathBuf, AgentCacheError> {
    if let Some(home) = std::env::var_os("GNUPGHOME") {
        return Ok(PathBuf::from(home).join("S.gpg-agent"));
    }
    // GnuPG uses /run/user/<uid>/gnupg when it exists, whatever
    // XDG_RUNTIME_DIR says.
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let runtime = PathBuf::from(format!("/run/user/{uid}/gnupg"));
    if runtime.is_dir() {
        return Ok(runtime.join("S.gpg-agent"));
    }
    let home = std::env::var_os("HOME").ok_or(AgentCacheError::Unreachable)?;
    Ok(PathBuf::from(home).join(".gnupg").join("S.gpg-agent"))
}

fn gpg_home_path() -> Option<PathBuf> {
    if let Some(home) = gpgconf_dirs().and_then(|dirs| dirs.homedir) {
        return Some(home);
    }
    if let Some(home) = std::env::var_os("GNUPGHOME") {
        Some(PathBuf::from(home))
    } else {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".gnupg"))
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct GpgconfDirs {
    agent_socket: Option<PathBuf>,
    homedir: Option<PathBuf>,
}

fn gpgconf_dirs() -> Option<GpgconfDirs> {
    let output = std::process::Command::new("gpgconf")
        .arg("--list-dirs")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > MAX_LINE * 16 {
        return None;
    }
    Some(parse_gpgconf_dirs(&String::from_utf8_lossy(&output.stdout)))
}

/// `name:value` lines; values escape `:` and `%` as `%3a` and `%25`. Only
/// absolute paths are kept.
fn parse_gpgconf_dirs(output: &str) -> GpgconfDirs {
    let mut dirs = GpgconfDirs::default();
    for line in output.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let path = PathBuf::from(percent_unescape(value));
        if !path.is_absolute() {
            continue;
        }
        match name {
            "agent-socket" => dirs.agent_socket = Some(path),
            "homedir" => dirs.homedir = Some(path),
            _ => {}
        }
    }
    dirs
}

fn percent_unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(hex) = bytes.get(index + 1..index + 3)
            && let Ok(hex) = std::str::from_utf8(hex)
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A minimal Assuan client for `S.gpg-agent`.
pub struct GpgAgentCache {
    socket: PathBuf,
}

impl GpgAgentCache {
    /// Uses the socket GnuPG would use for the current environment.
    pub fn from_env() -> Result<Self, AgentCacheError> {
        Ok(Self {
            socket: agent_socket_path()?,
        })
    }

    /// Stores the socket path; it is validated on every connection so a
    /// replaced file is never trusted.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    fn connect(&self) -> Result<UnixStream, AgentCacheError> {
        check_socket(&self.socket)?;
        let stream = UnixStream::connect(&self.socket).map_err(|_| AgentCacheError::Unreachable)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        check_peer(&stream)?;
        Ok(stream)
    }

    /// Sends one command and returns its `S` lines. `eof_ok` covers
    /// `RELOADAGENT`, after which the agent may close without an `OK`.
    fn request(&self, command: &str, eof_ok: bool) -> Result<Vec<String>, AgentCacheError> {
        let mut stream = self.connect()?;
        request_on(&mut stream, command, eof_ok)
    }
}

impl AgentCachePort for GpgAgentCache {
    fn query_keys(&self) -> Result<Vec<KeyStatus>, AgentCacheError> {
        let mut stream = self.connect()?;
        let mut keys = BTreeMap::new();
        for line in request_on(&mut stream, "KEYINFO --list", false)? {
            if let Some(status) = parse_keyinfo(&line, false)? {
                keys.insert(status.keygrip.clone(), status);
            }
        }
        // SSH support is optional; an older agent may reject `--ssh-list`.
        if let Ok(lines) = request_on(&mut stream, "KEYINFO --ssh-list", false) {
            for line in lines {
                if let Some(status) = parse_keyinfo(&line, true)? {
                    keys.entry(status.keygrip.clone()).or_insert(status);
                }
            }
        }
        Ok(keys.into_values().collect())
    }

    fn clear_key(&self, keygrip: &Keygrip) -> Result<(), AgentCacheError> {
        self.request(&format!("CLEAR_PASSPHRASE --mode=normal {keygrip}"), false)?;
        Ok(())
    }

    fn reload_agent(&self) -> Result<(), AgentCacheError> {
        self.request("RELOADAGENT", true)?;
        Ok(())
    }

    fn watch_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(home) = gpg_home_path() {
            // The home directory lets the watcher recover when
            // `private-keys-v1.d` is created after startup; inotify has no
            // watch for a path that does not exist yet.
            paths.push(home.join("private-keys-v1.d"));
            paths.push(home);
        }
        if let Some(parent) = self.socket.parent() {
            paths.push(parent.to_path_buf());
        }
        paths.sort_unstable();
        paths.dedup();
        paths
    }
}

fn request_on(
    stream: &mut UnixStream,
    command: &str,
    eof_ok: bool,
) -> Result<Vec<String>, AgentCacheError> {
    stream.write_all(command.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let Some(line) = read_bounded_line(&mut reader)? else {
            if eof_ok {
                return Ok(lines);
            }
            return Err(AgentCacheError::Protocol);
        };
        if let Some(rest) = line.strip_prefix("S ") {
            lines.push(rest.to_owned());
        } else if line.starts_with("OK") {
            return Ok(lines);
        } else if line.starts_with("ERR") {
            return Err(AgentCacheError::Rejected);
        }
    }
}

fn read_bounded_line(reader: &mut impl BufRead) -> Result<Option<String>, AgentCacheError> {
    let mut bytes = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if available.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (taken, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(newline) => (newline + 1, true),
            None => (available.len(), false),
        };
        bytes.extend_from_slice(&available[..taken]);
        reader.consume(taken);
        if bytes.len() > MAX_LINE {
            return Err(AgentCacheError::Protocol);
        }
        if done {
            break;
        }
    }
    let line = String::from_utf8_lossy(&bytes);
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
}

/// Parses one `KEYINFO` result (already without the leading `S `).
fn parse_keyinfo(line: &str, is_ssh: bool) -> Result<Option<KeyStatus>, AgentCacheError> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.first() != Some(&"KEYINFO") {
        return Ok(None);
    }
    let Some(raw_keygrip) = fields.get(1) else {
        return Err(AgentCacheError::Protocol);
    };
    let keygrip = Keygrip::parse(raw_keygrip)?;
    let kind = fields.get(2).copied().unwrap_or("-");
    let serial = fields.get(3).copied().unwrap_or("-");
    let cached = fields.get(5).copied().unwrap_or("-");
    let protection = fields.get(6).copied().unwrap_or("-");
    let state = if kind == "T" {
        if serial.is_empty() || serial == "-" {
            KeyLockState::SmartcardMissing
        } else {
            KeyLockState::SmartcardPresent
        }
    } else if protection == "C" {
        KeyLockState::Unprotected
    } else if cached == "1" {
        KeyLockState::Unlocked
    } else {
        KeyLockState::Locked
    };
    Ok(Some(KeyStatus {
        keygrip,
        state,
        is_ssh,
    }))
}

fn check_socket(path: &Path) -> Result<(), AgentCacheError> {
    let parent = path.parent().ok_or(AgentCacheError::UnsafeSocket)?;
    let directory = std::fs::symlink_metadata(parent).map_err(|_| AgentCacheError::Unreachable)?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !directory.is_dir()
        || directory.file_type().is_symlink()
        || directory.uid() != uid
        || directory.permissions().mode() & 0o077 != 0
    {
        return Err(AgentCacheError::UnsafeSocket);
    }
    let socket = std::fs::symlink_metadata(path).map_err(|_| AgentCacheError::Unreachable)?;
    if !socket.file_type().is_socket()
        || socket.file_type().is_symlink()
        || socket.uid() != uid
        || socket.permissions().mode() & 0o077 != 0
    {
        return Err(AgentCacheError::UnsafeSocket);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_peer(stream: &UnixStream) -> Result<(), AgentCacheError> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the buffer and length are valid for the lifetime of the call.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(AgentCacheError::Unreachable);
    }
    // SAFETY: geteuid has no preconditions.
    if credentials.uid != unsafe { libc::geteuid() } {
        return Err(AgentCacheError::UnsafeSocket);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn check_peer(_stream: &UnixStream) -> Result<(), AgentCacheError> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        thread,
    };

    use super::{
        AgentCacheError, AgentCachePort, GpgAgentCache, KeyLockState, Keygrip, parse_keyinfo,
    };

    fn grip(digit: char) -> Keygrip {
        Keygrip::parse(&digit.to_string().repeat(40)).expect("keygrip")
    }

    #[test]
    fn keygrip_needs_forty_hex_digits_and_normalizes_case() {
        assert_eq!(
            grip('a').as_str(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        assert!(Keygrip::parse("deadbeef").is_err());
        assert!(Keygrip::parse(&"g".repeat(40)).is_err());
    }

    #[test]
    fn keyinfo_maps_cached_unprotected_and_smartcard_states() {
        let unlocked = parse_keyinfo(
            "KEYINFO AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA D 0000000000000000 user 1 P 0000000000000000000000000000000000000000 0",
            false,
        )
        .expect("parse")
        .expect("status");
        assert_eq!(unlocked.state, KeyLockState::Unlocked);

        let unprotected = parse_keyinfo(
            "KEYINFO BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB D - user - C - -",
            false,
        )
        .expect("parse")
        .expect("status");
        assert_eq!(unprotected.state, KeyLockState::Unprotected);

        let present = parse_keyinfo(
            "KEYINFO CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC T SERIAL card - - - -",
            false,
        )
        .expect("parse")
        .expect("status");
        assert_eq!(present.state, KeyLockState::SmartcardPresent);

        let missing = parse_keyinfo(
            "KEYINFO DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD T - card - - - -",
            false,
        )
        .expect("parse")
        .expect("status");
        assert_eq!(missing.state, KeyLockState::SmartcardMissing);

        let locked = parse_keyinfo(
            "KEYINFO EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE D - user - P - -",
            false,
        )
        .expect("parse")
        .expect("status");
        assert_eq!(locked.state, KeyLockState::Locked);
    }

    #[test]
    fn fake_agent_is_queried_without_spawning_processes() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("dir permissions");
        let socket = directory.path().join("S.gpg-agent");
        let listener = UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .expect("socket permissions");
        let openpgp_grip = grip('a');
        let ssh_grip = grip('b');
        let expected_grip = openpgp_grip.clone();
        let expected_ssh = ssh_grip.clone();
        let agent = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            for _ in 0..2 {
                let mut command = String::new();
                reader.read_line(&mut command).expect("read command");
                if command.contains("--ssh-list") {
                    writeln!(stream, "S KEYINFO {expected_ssh} D - ssh 0 P - -")
                        .expect("write ssh");
                } else {
                    writeln!(stream, "S KEYINFO {expected_grip} D - user 1 P - -")
                        .expect("write openpgp");
                }
                stream.write_all(b"OK\n").expect("write ok");
            }
        });

        let cache = GpgAgentCache::new(&socket);
        let keys = cache.query_keys().expect("query");
        agent.join().expect("agent thread");
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().any(|status| status.keygrip == openpgp_grip
            && status.state == KeyLockState::Unlocked
            && !status.is_ssh));
        assert!(keys.iter().any(|status| status.keygrip == ssh_grip
            && status.state == KeyLockState::Locked
            && status.is_ssh));
    }

    #[test]
    fn gpgconf_dirs_are_unescaped_and_must_be_absolute() {
        let dirs = super::parse_gpgconf_dirs(
            "sysconfdir:/etc/gnupg\nhomedir:/home/me/with%3acolon%25\n\
             agent-socket:/run/user/1000/gnupg/d.abc/S.gpg-agent\nbindir:relative\n",
        );
        assert_eq!(
            dirs.agent_socket.as_deref(),
            Some(std::path::Path::new(
                "/run/user/1000/gnupg/d.abc/S.gpg-agent"
            ))
        );
        assert_eq!(
            dirs.homedir.as_deref(),
            Some(std::path::Path::new("/home/me/with:colon%"))
        );
        let relative = super::parse_gpgconf_dirs("agent-socket:S.gpg-agent\n");
        assert_eq!(relative.agent_socket, None);
    }

    #[test]
    #[ignore = "requires a running gpg-agent"]
    fn real_agent_roundtrip() {
        let cache = GpgAgentCache::from_env().expect("agent socket");
        let keys = cache.query_keys().expect("query real agent");
        for key in keys {
            assert_eq!(key.keygrip.as_str().len(), 40);
        }
    }

    #[test]
    fn unsafe_socket_permissions_are_refused_before_connecting() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777))
            .expect("dir permissions");
        let socket = directory.path().join("S.gpg-agent");
        let _listener = UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .expect("socket permissions");
        let cache = GpgAgentCache::new(socket);
        assert!(matches!(
            cache.query_keys(),
            Err(AgentCacheError::UnsafeSocket)
        ));
    }
}
