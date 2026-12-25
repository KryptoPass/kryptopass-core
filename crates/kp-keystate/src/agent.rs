//! The two gpg-agent commands this crate needs, over the agent's socket.
//!
//! The only process spawned is one `gpgconf --list-dirs`, to find the socket.
//! Only metadata crosses this module; passphrases are never requested, set or
//! returned.

use std::{
    fmt,
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};

/// Assuan allows 1000 bytes per line; accept some slack before giving up.
const MAX_LINE: usize = 4096;
/// A local agent answers in microseconds; this only bounds a stuck peer.
const TIMEOUT: Duration = Duration::from_secs(2);
const GPG_ERR_NOT_FOUND: u32 = 27;

/// The 40 hexadecimal digits gpg-agent uses to identify a secret key.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Keygrip(String);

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

impl fmt::Display for Keygrip {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentCacheError {
    #[error("a keygrip needs 40 hexadecimal digits")]
    InvalidKeygrip,
    #[error("the gpg-agent socket is not safe to use")]
    UnsafeSocket,
    #[error("gpg-agent is not running")]
    NotRunning,
    #[error("gpg-agent is not reachable")]
    Unreachable,
    #[error("gpg-agent does not have the key")]
    NotFound,
    #[error("gpg-agent rejected the request")]
    Rejected,
    #[error("gpg-agent returned malformed data")]
    Protocol,
    #[error("gpg-agent I/O failed")]
    Io(#[from] io::Error),
}

/// The socket of the agent that serves `home`, or the default GnuPG home.
///
/// Asks `gpgconf --list-dirs`, which knows GnuPG's rules: with another home
/// and a runtime directory the socket is in
/// `/run/user/<uid>/gnupg/d.<hash>/`, which cannot be guessed. Without
/// `gpgconf` the default layout is assumed.
fn agent_socket_path(home: Option<&Path>) -> Result<PathBuf, AgentCacheError> {
    if let Some(socket) = gpgconf_agent_socket(home) {
        return Ok(socket);
    }
    if let Some(home) = home {
        return Ok(home.join("S.gpg-agent"));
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

fn gpgconf_agent_socket(home: Option<&Path>) -> Option<PathBuf> {
    let mut command = std::process::Command::new("gpgconf");
    if let Some(home) = home {
        command.arg("--homedir").arg(home);
    }
    let output = command
        .arg("--list-dirs")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > MAX_LINE * 16 {
        return None;
    }
    parse_agent_socket(&String::from_utf8_lossy(&output.stdout))
}

/// `name:value` lines; values escape `:` and `%` as `%3a` and `%25`. Only an
/// absolute path is accepted.
fn parse_agent_socket(output: &str) -> Option<PathBuf> {
    output
        .lines()
        .find_map(|line| line.strip_prefix("agent-socket:"))
        .map(|value| PathBuf::from(percent_unescape(value)))
        .filter(|path| path.is_absolute())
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
#[derive(Debug)]
pub(crate) struct Agent {
    socket: PathBuf,
}

impl Agent {
    /// The agent GnuPG would use for `home`.
    pub fn of(home: Option<&Path>) -> Result<Self, AgentCacheError> {
        Ok(Self {
            socket: agent_socket_path(home)?,
        })
    }

    fn connect(&self) -> Result<UnixStream, AgentCacheError> {
        check_socket(&self.socket)?;
        let stream = UnixStream::connect(&self.socket).map_err(unreachable)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        check_peer(&stream)?;
        Ok(stream)
    }

    /// Drops the passphrase cached for one keygrip. The agent answers `OK`
    /// also when there was none, or when `--mode=normal` is missing and the
    /// passphrase stays: check with [`Self::is_cached`].
    pub fn clear(&self, keygrip: &Keygrip) -> Result<(), AgentCacheError> {
        self.request(&format!("CLEAR_PASSPHRASE --mode=normal {keygrip}"))?;
        Ok(())
    }

    /// Whether the passphrase of one keygrip is cached.
    ///
    /// Asking counts as using it: the agent restarts the idle time of a cached
    /// passphrase. Never call this in a loop, nor use `KEYINFO --list`, which
    /// does it to every key of the person.
    pub fn is_cached(&self, keygrip: &Keygrip) -> Result<bool, AgentCacheError> {
        match self.request(&format!("KEYINFO {keygrip}")) {
            Ok(lines) => lines
                .iter()
                .find_map(|line| parse_cached(line, keygrip))
                .ok_or(AgentCacheError::Protocol),
            Err(AgentCacheError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The keygrips of every key whose passphrase is cached, SSH ones included.
    ///
    /// This restarts the idle time of all of them: only for forgetting them.
    pub fn all_cached(&self) -> Result<Vec<Keygrip>, AgentCacheError> {
        let lines = match self.request("KEYINFO --list") {
            Ok(lines) => lines,
            Err(AgentCacheError::NotFound) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut cached = Vec::new();
        for line in &lines {
            let Some(grip) = line.split_whitespace().nth(1) else {
                continue;
            };
            let keygrip = Keygrip::parse(grip)?;
            if parse_cached(line, &keygrip) == Some(true) {
                cached.push(keygrip);
            }
        }
        Ok(cached)
    }

    /// Whether using one key needs a passphrase: `None` when the agent does not
    /// have it, `Some(false)` for a key without one or on a card.
    pub fn needs_passphrase(&self, keygrip: &Keygrip) -> Result<Option<bool>, AgentCacheError> {
        match self.request(&format!("KEYINFO {keygrip}")) {
            Ok(lines) => lines
                .iter()
                .find_map(|line| parse_protected(line, keygrip))
                .map(Some)
                .ok_or(AgentCacheError::Protocol),
            Err(AgentCacheError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Sends one command and returns its `S` lines.
    fn request(&self, command: &str) -> Result<Vec<String>, AgentCacheError> {
        let mut stream = self.connect()?;
        stream.write_all(command.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        let mut lines = Vec::new();
        let mut greeted = false;
        loop {
            let Some(line) = read_bounded_line(&mut reader)? else {
                return Err(AgentCacheError::Protocol);
            };
            if let Some(rest) = line.strip_prefix("S ") {
                lines.push(rest.to_owned());
            } else if line.starts_with("OK") {
                // The greeting is the first `OK`; the answer ends with another.
                if greeted {
                    return Ok(lines);
                }
                greeted = true;
            } else if let Some(rest) = line.strip_prefix("ERR") {
                return Err(agent_error(rest));
            }
        }
    }
}

/// The error code is in the low 16 bits; the rest says who raised it.
fn agent_error(answer: &str) -> AgentCacheError {
    let code = answer
        .split_whitespace()
        .next()
        .and_then(|code| code.parse::<u32>().ok())
        .map(|code| code & 0xffff);
    match code {
        Some(GPG_ERR_NOT_FOUND) => AgentCacheError::NotFound,
        _ => AgentCacheError::Rejected,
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

/// The `CACHED` field of the `KEYINFO` line of `keygrip`:
/// `KEYINFO <keygrip> <type> <serial> <idstr> <cached> <protection> …`.
fn parse_cached(line: &str, keygrip: &Keygrip) -> Option<bool> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some("KEYINFO") || fields.next() != Some(keygrip.as_str()) {
        return None;
    }
    fields.nth(3).map(|cached| cached == "1")
}

/// Whether the `KEYINFO` line of `keygrip` tells of a key on disk (`D`) that a
/// passphrase protects. Only `C` means that none does.
fn parse_protected(line: &str, keygrip: &Keygrip) -> Option<bool> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some("KEYINFO") || fields.next() != Some(keygrip.as_str()) {
        return None;
    }
    let on_disk = fields.next()? == "D";
    fields.nth(3).map(|protection| on_disk && protection != "C")
}

/// No socket, or one nobody listens on, means there is no agent.
fn unreachable(error: io::Error) -> AgentCacheError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => AgentCacheError::NotRunning,
        _ => AgentCacheError::Unreachable,
    }
}

fn check_socket(path: &Path) -> Result<(), AgentCacheError> {
    let parent = path.parent().ok_or(AgentCacheError::UnsafeSocket)?;
    let directory = std::fs::symlink_metadata(parent).map_err(unreachable)?;
    let uid = kryptopass_process::effective_uid();
    if !directory.is_dir()
        || directory.file_type().is_symlink()
        || directory.uid() != uid
        || directory.permissions().mode() & 0o077 != 0
    {
        return Err(AgentCacheError::UnsafeSocket);
    }
    let socket = std::fs::symlink_metadata(path).map_err(unreachable)?;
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
    if credentials.uid != kryptopass_process::effective_uid() {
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
        path::Path,
        thread,
    };

    use super::{Agent, AgentCacheError, Keygrip, parse_agent_socket};

    fn grip(digit: char) -> Keygrip {
        Keygrip::parse(&digit.to_string().repeat(40)).expect("keygrip")
    }

    fn socket_in(directory: &Path, mode: u32) -> (Agent, UnixListener) {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode))
            .expect("dir permissions");
        let socket = directory.join("S.gpg-agent");
        let listener = UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .expect("socket permissions");
        (Agent { socket }, listener)
    }

    #[test]
    fn keygrip_needs_forty_hex_digits_and_normalizes_case() {
        assert_eq!(grip('a').as_str(), "A".repeat(40));
        assert!(Keygrip::parse("deadbeef").is_err());
        assert!(Keygrip::parse(&"g".repeat(40)).is_err());
    }

    #[test]
    fn the_greeting_is_not_taken_for_the_answer() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (agent, listener) = socket_in(directory.path(), 0o700);
        let cached = grip('a');
        let answers = [
            format!("S KEYINFO {cached} D - - 1 P - - -\nOK\n"),
            format!("S KEYINFO {cached} D - - - P - - -\nOK\n"),
            "ERR 67108891 Not found <GPG Agent>\n".to_owned(),
            "ERR 67109139 Unknown IPC command <GPG Agent>\n".to_owned(),
        ];
        let server = thread::spawn(move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().expect("accept");
                stream
                    .write_all(b"OK Pleased to meet you\n")
                    .expect("greeting");
                let mut command = String::new();
                BufReader::new(stream.try_clone().expect("clone"))
                    .read_line(&mut command)
                    .expect("read command");
                stream.write_all(answer.as_bytes()).expect("answer");
            }
        });
        assert!(agent.is_cached(&cached).expect("cached"));
        assert!(!agent.is_cached(&cached).expect("not cached"));
        assert!(!agent.is_cached(&cached).expect("unknown key"));
        assert!(matches!(
            agent.clear(&cached),
            Err(AgentCacheError::Rejected)
        ));
        server.join().expect("agent thread");
    }

    #[test]
    fn the_gpgconf_socket_is_unescaped_and_must_be_absolute() {
        assert_eq!(
            parse_agent_socket("homedir:/home/me\nagent-socket:/run/with%3acolon%25/S.gpg-agent\n")
                .as_deref(),
            Some(Path::new("/run/with:colon%/S.gpg-agent"))
        );
        assert_eq!(parse_agent_socket("agent-socket:S.gpg-agent\n"), None);
    }

    #[test]
    fn unsafe_socket_permissions_are_refused_before_connecting() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (agent, _listener) = socket_in(directory.path(), 0o777);
        assert!(matches!(
            agent.is_cached(&grip('a')),
            Err(AgentCacheError::UnsafeSocket)
        ));
    }
}
