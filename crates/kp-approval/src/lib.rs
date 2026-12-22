//! Approval requests from `kryptopass-pinentry` to the running KryptoPass app.
//!
//! The app listens on `$XDG_RUNTIME_DIR/<app-id>/approval.sock`; the pinentry
//! connects once per prompt, sends one [`Request`] and reads one [`Decision`].
//! Both frames are a big-endian `u32` length and a body; see
//! `docs/aprobacion-desde-telefono.md`. Anything unexpected is an error, and the
//! pinentry treats every error as "ask the local dialog".

use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use zeroize::{Zeroize, Zeroizing};

mod server;
pub use server::{Server, start};

pub mod caller;
pub use caller::{CallerAction, CallerContext, CallerContext as Caller, RiskLevel, inspect_owner};

use kryptopass_i18n::{Message, ki18n};

/// Shown, on the phone and in the local dialog, when a verified
/// `PINENTRY_USER_DATA` nonce proves KryptoPass itself started the `gpg`.
/// Vault unlock is the only operation that issues nonces, so the pinentry, which
/// only learns "verified", can name it too.
pub const TRUSTED_UNLOCK: Message = ki18n!("KryptoPass wants to unlock your vault");

/// The application whose socket both sides use.
pub const APP_ID: &str = env!("KP_APPROVAL_APP_ID");

const MAGIC: &str = "kryptopass-approval 1";
const MAX_FRAME: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// gpg-agent asks yes or no (`CONFIRM`).
    Confirm,
    /// gpg-agent asks for a passphrase (`GETPIN`).
    Passphrase,
    /// The pinentry asks whether a `PINENTRY_USER_DATA` nonce belongs to an
    /// operation this app started. Answered immediately, without a phone.
    Identify,
    /// The pinentry tells that a passphrase was just handed to gpg-agent for
    /// this key, never the passphrase itself. Answered immediately.
    Entered,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Confirm => "confirm",
            Kind::Passphrase => "passphrase",
            Kind::Identify => "identify",
            Kind::Entered => "entered",
        }
    }
}

/// What gpg-agent said about the prompt. Text fields keep gpg-agent's Assuan
/// escapes (`%0A`, `%25`); [`unescape`] turns them into display text.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub kind: Kind,
    /// `SETKEYINFO`: `n/<keygrip>`, `s/<keygrip>` (SSH) or `u/<id>`.
    pub key: Option<String>,
    /// `SETDESC`.
    pub description: String,
    /// `SETTITLE`.
    pub title: Option<String>,
    /// `OPTION owner=<pid>/<uid> <host>`: who asked gpg-agent.
    pub owner: Option<String>,
    /// gpg-agent rejected the previous answer (`SETERROR`).
    pub retry: bool,
    /// `OPTION pinentry-user-data=...`: the one-shot nonce KryptoPass put in
    /// the environment of the `gpg` process it launched. Treated as a bearer
    /// token, so it is redacted from `Debug` and never logged.
    pub user_data: Option<String>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Request")
            .field("kind", &self.kind)
            .field("key", &self.key)
            .field("description", &self.description)
            .field("title", &self.title)
            .field("owner", &self.owner)
            .field("retry", &self.retry)
            .field("user_data", &self.user_data.as_ref().map(|_| "<hidden>"))
            .finish()
    }
}

/// The answer. A passphrase is wiped when dropped.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Approved,
    Denied,
    Passphrase(Zeroizing<Vec<u8>>),
    /// Nobody can answer this one here: the pinentry shows its own dialog.
    Unavailable,
}

/// `$XDG_RUNTIME_DIR/<app-id>/approval.sock`, if the runtime directory is
/// private to this user.
pub fn socket_path() -> io::Result<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "XDG_RUNTIME_DIR is missing"))?;
    ensure_private_directory(&runtime)?;
    Ok(runtime.join(APP_ID).join("approval.sock"))
}

pub(crate) fn ensure_private_directory(path: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::symlink_metadata(path)?;
    let uid = kryptopass_process::effective_uid();
    if metadata.is_dir()
        && !metadata.file_type().is_symlink()
        && metadata.uid() == uid
        && metadata.permissions().mode() & 0o077 == 0
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a private directory", path.display()),
        ))
    }
}

/// A request sent to the app, waiting for its answer.
pub struct Asking {
    stream: std::os::unix::net::UnixStream,
}

impl Asking {
    /// A handle that withdraws the request from another thread: shutting it
    /// down tells the app the answer is no longer wanted.
    pub fn canceller(&self) -> io::Result<std::os::unix::net::UnixStream> {
        self.stream.try_clone()
    }

    /// Waits at most `timeout` for the answer.
    pub fn finish(mut self, timeout: std::time::Duration) -> io::Result<Decision> {
        self.stream.set_read_timeout(Some(timeout))?;
        let body = Zeroizing::new(read_frame(&mut self.stream)?);
        decode_decision(&body)
    }
}

/// Connects to the app and sends the request without waiting for the answer.
pub fn begin(request: &Request) -> io::Result<Asking> {
    let path = socket_path()?;
    if let Some(directory) = path.parent() {
        ensure_private_directory(directory)?;
    }
    let mut stream = std::os::unix::net::UnixStream::connect(&path)?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    write_frame(&mut stream, encode_request(request)?.as_slice())?;
    Ok(Asking { stream })
}

/// Asks the app and waits at most `timeout` for the answer.
pub fn ask(request: &Request, timeout: std::time::Duration) -> io::Result<Decision> {
    begin(request)?.finish(timeout)
}

pub(crate) fn encode_request(request: &Request) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(format!("{MAGIC}\nkind {}\n", request.kind.name()).into_bytes());
    let mut field = |name: &str, value: &str| -> io::Result<()> {
        if value.contains(['\n', '\r']) {
            return Err(invalid("a request field contains a line break"));
        }
        body.extend_from_slice(name.as_bytes());
        body.push(b' ');
        body.extend_from_slice(value.as_bytes());
        body.push(b'\n');
        Ok(())
    };
    if let Some(key) = &request.key {
        field("key", key)?;
    }
    if let Some(title) = &request.title {
        field("title", title)?;
    }
    if let Some(owner) = &request.owner {
        field("owner", owner)?;
    }
    if let Some(user_data) = &request.user_data {
        field("user_data", user_data)?;
    }
    if request.retry {
        field("retry", "1")?;
    }
    field("description", &request.description)?;
    Ok(body)
}

pub(crate) fn decode_request(body: &[u8]) -> io::Result<Request> {
    let text = std::str::from_utf8(body).map_err(|_| invalid("request is not UTF-8"))?;
    let mut lines = text.lines();
    if lines.next() != Some(MAGIC) {
        return Err(invalid("unknown request format"));
    }
    let mut request = Request {
        kind: Kind::Confirm,
        key: None,
        description: String::new(),
        title: None,
        owner: None,
        retry: false,
        user_data: None,
    };
    let mut kind = None;
    for line in lines {
        let (name, value) = line.split_once(' ').unwrap_or((line, ""));
        match name {
            "kind" => {
                kind = Some(match value {
                    "confirm" => Kind::Confirm,
                    "passphrase" => Kind::Passphrase,
                    "identify" => Kind::Identify,
                    "entered" => Kind::Entered,
                    _ => return Err(invalid("unknown request kind")),
                })
            }
            "key" => request.key = Some(value.to_owned()),
            "title" => request.title = Some(value.to_owned()),
            "owner" => request.owner = Some(value.to_owned()),
            "user_data" => {
                request.user_data = (!value.is_empty()).then(|| value.to_owned());
            }
            "retry" => request.retry = value == "1",
            "description" => request.description = value.to_owned(),
            // Newer pinentries may add fields; ignore what this side does not know.
            _ => {}
        }
    }
    request.kind = kind.ok_or_else(|| invalid("request kind is missing"))?;
    Ok(request)
}

pub(crate) fn encode_decision(decision: &Decision) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(Vec::new());
    match decision {
        Decision::Approved => body.push(1),
        Decision::Denied => body.push(2),
        Decision::Unavailable => body.push(3),
        Decision::Passphrase(secret) => {
            body.push(4);
            body.extend_from_slice(secret);
        }
    }
    body
}

fn decode_decision(body: &[u8]) -> io::Result<Decision> {
    match body {
        [1] => Ok(Decision::Approved),
        [2] => Ok(Decision::Denied),
        [3] => Ok(Decision::Unavailable),
        [4, secret @ ..] if !secret.is_empty() => {
            Ok(Decision::Passphrase(Zeroizing::new(secret.to_vec())))
        }
        _ => Err(invalid("unknown decision")),
    }
}

pub(crate) fn write_frame(out: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    let length = u32::try_from(body.len()).map_err(|_| invalid("frame too large"))?;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(body)?;
    out.flush()
}

pub(crate) fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    let mut body = vec![0; length];
    if let Err(error) = input.read_exact(&mut body) {
        body.zeroize();
        return Err(error);
    }
    Ok(body)
}

/// Decodes Assuan `%XX` escapes for display; invalid escapes stay as written.
pub fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(hex) = bytes.get(index + 1..index + 3)
            && let Ok(hex) = std::str::from_utf8(hex)
            && let Ok(value) = u8::from_str_radix(hex, 16)
        {
            out.push(value);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Encodes `%`, `\r` and `\n` as Assuan escapes; the inverse of [`unescape`].
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            _ => out.push(character),
        }
    }
    out
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{escape, unescape};

    #[test]
    fn escape_preserves_safe_chars() {
        assert_eq!(escape("hello world"), "hello world");
        assert_eq!(escape("foo-bar_baz"), "foo-bar_baz");
    }

    #[test]
    fn escape_percent() {
        assert_eq!(escape("100%"), "100%25");
        assert_eq!(escape("%"), "%25");
        assert_eq!(escape("%100%"), "%25100%25");
    }

    #[test]
    fn escape_newlines() {
        assert_eq!(escape("a\nb"), "a%0Ab");
        assert_eq!(escape("a\r\nb"), "a%0D%0Ab");
        assert_eq!(escape("a\rb"), "a%0Db");
    }

    #[test]
    fn escape_roundtrip() {
        let original = "hello%world\ntest\reñe";
        assert_eq!(unescape(&escape(original)), original);
    }

    #[test]
    fn escape_empty() {
        assert_eq!(escape(""), "");
        assert_eq!(unescape(""), "");
    }

    #[test]
    fn unescape_percent25() {
        assert_eq!(unescape("%25"), "%");
        assert_eq!(unescape("%2525"), "%25");
    }

    #[test]
    fn unescape_crlf() {
        assert_eq!(unescape("%0D%0A"), "\r\n");
        assert_eq!(unescape("%0A"), "\n");
        assert_eq!(unescape("%0D"), "\r");
    }

    #[test]
    fn unescape_partial_invalid() {
        assert_eq!(unescape("%0X"), "%0X");
        assert_eq!(unescape("%ZZ"), "%ZZ");
    }

    #[test]
    fn unescape_mixed_valid() {
        assert_eq!(unescape("a%0Ab%25c"), "a\nb%c");
    }

    #[test]
    fn request_user_data_roundtrips_and_stays_out_of_debug() {
        let request = super::Request {
            kind: super::Kind::Passphrase,
            key: Some("n/0123456789abcdef0123456789abcdef01234567".to_owned()),
            description: "Firmar".to_owned(),
            title: None,
            owner: Some("42/1000".to_owned()),
            retry: false,
            user_data: Some("feedfacecafebeef".to_owned()),
        };
        let encoded = super::encode_request(&request).expect("encode");
        let decoded = super::decode_request(&encoded).expect("decode");
        assert_eq!(decoded, request);
        let debug = format!("{request:?}");
        assert!(!debug.contains("feedfacecafebeef"), "{debug}");
        assert!(debug.contains("<hidden>"), "{debug}");
    }

    #[test]
    fn request_without_user_data_still_decodes() {
        let body = b"kryptopass-approval 1\nkind passphrase\ndescription Firmar\n";
        let decoded = super::decode_request(body).expect("decode");
        assert_eq!(decoded.user_data, None);
    }

    #[test]
    fn identify_roundtrips() {
        let request = super::Request {
            kind: super::Kind::Identify,
            key: Some("n/0123456789abcdef0123456789abcdef01234567".to_owned()),
            description: String::new(),
            title: None,
            owner: None,
            retry: false,
            user_data: Some("feedfacecafebeef".to_owned()),
        };
        let encoded = super::encode_request(&request).expect("encode");
        let decoded = super::decode_request(&encoded).expect("decode");
        assert_eq!(decoded.kind, super::Kind::Identify);
    }
}
