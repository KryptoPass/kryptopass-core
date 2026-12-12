//! Caller inspector: identify who asked gpg-agent to sign/decrypt/etc.
//!
//! [`inspect_owner`] parses the `owner=<pid>/<uid> <host>` string that
//! gpg-agent passes via `OPTION owner=` and walks the process tree to
//! determine which application is the true requester.
//!
//! Everything read from `/proc` or from the `owner` string is sanitized: ASCII
//! control characters and Unicode bidi controls are removed and every field is
//! truncated on a UTF-8 boundary. Unknown command-line arguments are never
//! copied: only an allowlist of flags and subcommands is interpreted.

use std::collections::HashSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Maximum number of processes walked from the requester to its ancestors.
const MAX_DEPTH: usize = 8;
/// Upper bound for `/proc/<pid>/status` reads.
const MAX_STATUS_BYTES: u64 = 16 * 1024;
/// Upper bound for `/proc/<pid>/cmdline` reads.
const MAX_CMDLINE_BYTES: u64 = 8 * 1024;
/// Upper bound for `/proc/<pid>/comm` and hostname reads.
const MAX_SMALL_FILE_BYTES: u64 = 4 * 1024;
/// Maximum bytes kept for an actor name.
const MAX_ACTOR_BYTES: usize = 64;
/// Maximum bytes kept for a target name.
const MAX_TARGET_BYTES: usize = 128;
/// Maximum bytes kept for one process-chain entry.
const MAX_CHAIN_ENTRY_BYTES: usize = 64;
/// Maximum process-chain entries.
const MAX_CHAIN_ENTRIES: usize = 8;
/// Directories whose name says nothing about the project, so they are never
/// reported as a target.
const GENERIC_CWD: &[&str] = &[
    "/", "/tmp", "/var", "/var/tmp", "/usr", "/opt", "/etc", "/home", "/root", "/run", "/boot",
    "/dev", "/proc", "/sys", "/srv", "/mnt", "/media",
];

/// Which cryptographic operation triggered the approval request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerAction {
    Unknown,
    GitCommitSign,
    GitTagSign,
    GpgSign,
    GpgDecrypt,
    GpgEncrypt,
    GpgExportSecretKey,
    GpgDeleteSecretKey,
    GpgChangePassphrase,
    SshAuth,
    RemoteRequest,
}

/// Risk level associated with a caller action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskLevel {
    Normal,
    Elevated,
    Critical,
}

/// Context extracted from a gpg-agent `owner` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    /// Clean application/agent name for the UI (e.g. `"OpenCode"`).
    pub actor: String,
    /// Cryptographic operation the caller is about to perform.
    pub action: CallerAction,
    /// Short project name or sanitized host. This is display text, not an
    /// Assuan token: callers embedding it in `SETDESC` must run it through
    /// [`crate::escape`] first, since literal `%` sequences are preserved.
    pub target: Option<String>,
    /// Risk level derived from [`CallerAction`].
    pub risk: RiskLevel,
    /// Sanitized executable names from the outermost process to the leaf.
    pub process_chain: Vec<String>,
    /// PID reported by gpg-agent in the `owner` option.
    pub pid: u32,
}

impl CallerContext {
    /// The sentence for the `requester` field and the local dialog, in the
    /// English source language. Use [`Self::summary_with`] to translate it.
    ///
    /// The result is plain text (no Assuan escapes); escape it with
    /// [`crate::escape`] before placing it in a pinentry `SETDESC` command.
    pub fn summary(&self) -> String {
        self.summary_with(str::to_owned)
    }

    /// [`Self::summary`] with `translate` applied to the source template before
    /// `%1` (actor) and `%2` (target) are filled in; a remote request has only
    /// `%1` (host). The arguments are never
    /// interpreted, so a `%` in a directory name stays literal.
    pub fn summary_with(&self, translate: impl Fn(&str) -> String) -> String {
        let target = self.target.as_deref().filter(|target| !target.is_empty());
        let template = match (self.action, target.is_some()) {
            (CallerAction::GitCommitSign, true) => tr_noop("%1 wants to sign a commit in %2"),
            (CallerAction::GitCommitSign, false) => tr_noop("%1 wants to sign a commit"),
            (CallerAction::GitTagSign, true) => tr_noop("%1 wants to sign a tag in %2"),
            (CallerAction::GitTagSign, false) => tr_noop("%1 wants to sign a tag"),
            (CallerAction::GpgSign, true) => tr_noop("%1 wants to sign data in %2"),
            (CallerAction::GpgSign, false) => tr_noop("%1 wants to sign data"),
            (CallerAction::GpgDecrypt, true) => tr_noop("%1 wants to decrypt data in %2"),
            (CallerAction::GpgDecrypt, false) => tr_noop("%1 wants to decrypt data"),
            (CallerAction::GpgEncrypt, true) => tr_noop("%1 wants to encrypt data in %2"),
            (CallerAction::GpgEncrypt, false) => tr_noop("%1 wants to encrypt data"),
            (CallerAction::GpgExportSecretKey, _) => {
                tr_noop("Warning: %1 is trying to export your private key")
            }
            (CallerAction::GpgDeleteSecretKey, _) => {
                tr_noop("Warning: %1 is trying to delete your private key")
            }
            (CallerAction::GpgChangePassphrase, _) => {
                tr_noop("Warning: %1 is trying to change your key's passphrase")
            }
            (CallerAction::SshAuth, true) => tr_noop("%1 wants to authenticate over SSH to %2"),
            (CallerAction::SshAuth, false) => tr_noop("%1 wants to authenticate over SSH"),
            // A remote request has no local actor: the host (%1) is the only fact.
            (CallerAction::RemoteRequest, true) => {
                tr_noop("An application on %1 asks to use your key")
            }
            (CallerAction::RemoteRequest, false) => {
                tr_noop("A remote application asks to use your key")
            }
            (CallerAction::Unknown, true) => tr_noop("%1 asks to use your key in %2"),
            (CallerAction::Unknown, false) => tr_noop("%1 asks to use your key"),
        };
        let target = target.unwrap_or("");
        let arguments: &[&str] = if self.action == CallerAction::RemoteRequest {
            &[target]
        } else {
            &[&self.actor, target]
        };
        fill(&translate(template), arguments)
    }
}

/// Marks a source text for extraction (`Messages.sh` in Desktop collects
/// `tr_noop` from every core crate) and returns it unchanged.
pub const fn tr_noop(source: &'static str) -> &'static str {
    source
}

/// Replaces `%1`, `%2`, ... in one pass; argument text is copied verbatim.
fn fill(template: &str, arguments: &[&str]) -> String {
    let mut output = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        rest = &rest[start + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let argument = rest[..digits]
            .parse::<usize>()
            .ok()
            .and_then(|number| number.checked_sub(1))
            .and_then(|index| arguments.get(index));
        match argument {
            Some(argument) => {
                output.push_str(argument);
                rest = &rest[digits..];
            }
            None => output.push('%'),
        }
    }
    output.push_str(rest);
    output
}

impl CallerAction {
    fn risk(self) -> RiskLevel {
        match self {
            CallerAction::Unknown
            | CallerAction::GitCommitSign
            | CallerAction::GitTagSign
            | CallerAction::GpgSign
            | CallerAction::GpgEncrypt => RiskLevel::Normal,
            CallerAction::GpgDecrypt | CallerAction::SshAuth | CallerAction::RemoteRequest => {
                RiskLevel::Elevated
            }
            CallerAction::GpgExportSecretKey
            | CallerAction::GpgDeleteSecretKey
            | CallerAction::GpgChangePassphrase => RiskLevel::Critical,
        }
    }
}

/// Abstraction over `/proc` reads so every edge case is testable without the
/// real process table or root privileges.
trait ProcSource {
    fn read_status(&self, pid: u32) -> io::Result<String>;
    fn read_exe(&self, pid: u32) -> io::Result<PathBuf>;
    fn read_comm(&self, pid: u32) -> io::Result<String>;
    fn read_cwd(&self, pid: u32) -> io::Result<PathBuf>;
    fn read_cmdline(&self, pid: u32) -> io::Result<Vec<u8>>;
    /// Start time in clock ticks since boot (`/proc/<pid>/stat` field 22). A
    /// recycled PID gets a new start time even when the UID is the same.
    fn read_start_time(&self, pid: u32) -> io::Result<u64>;
    fn hostname(&self) -> io::Result<String>;
    fn current_uid(&self) -> u32;
    /// Home directory of the user running the agent, used to avoid showing the
    /// bare account name as a project target.
    fn home_dir(&self) -> Option<PathBuf>;
}

/// Reads from the real `/proc` filesystem.
struct RealProc;

fn read_bounded(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut buffer = Vec::new();
    file.by_ref().take(limit).read_to_end(&mut buffer)?;
    Ok(buffer)
}

impl ProcSource for RealProc {
    fn read_status(&self, pid: u32) -> io::Result<String> {
        let bytes = read_bounded(&format!("/proc/{pid}/status"), MAX_STATUS_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_exe(&self, pid: u32) -> io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe"))
    }

    fn read_comm(&self, pid: u32) -> io::Result<String> {
        let bytes = read_bounded(&format!("/proc/{pid}/comm"), MAX_SMALL_FILE_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
    }

    fn read_cwd(&self, pid: u32) -> io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/cwd"))
    }

    fn read_cmdline(&self, pid: u32) -> io::Result<Vec<u8>> {
        read_bounded(&format!("/proc/{pid}/cmdline"), MAX_CMDLINE_BYTES)
    }

    fn read_start_time(&self, pid: u32) -> io::Result<u64> {
        let bytes = read_bounded(&format!("/proc/{pid}/stat"), MAX_STATUS_BYTES)?;
        parse_start_time(&String::from_utf8_lossy(&bytes))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    }

    fn hostname(&self) -> io::Result<String> {
        let bytes = read_bounded("/proc/sys/kernel/hostname", MAX_SMALL_FILE_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
    }

    fn current_uid(&self) -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn home_dir(&self) -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

fn sanitize_string(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    *c,
                    '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect()
}

/// Truncates at a UTF-8 boundary, never splitting a character.
fn truncate_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn sanitize_actor(input: &str) -> String {
    truncate_bytes(&sanitize_string(input), MAX_ACTOR_BYTES).to_owned()
}

fn sanitize_target(input: &str) -> String {
    truncate_bytes(&sanitize_string(input), MAX_TARGET_BYTES).to_owned()
}

/// Derives a project name from a working directory, or `None` when the
/// directory is the home folder or a generic system path (for example the bare
/// account name `undead34` from `$HOME` is not a project).
fn project_target<S: ProcSource>(source: &S, cwd: &Path) -> Option<String> {
    if is_generic_cwd(source, cwd) {
        return None;
    }
    let name = cwd.file_name()?.to_string_lossy();
    let name = sanitize_target(&name);
    (!name.is_empty()).then_some(name)
}

fn is_generic_cwd<S: ProcSource>(source: &S, cwd: &Path) -> bool {
    if source.home_dir().as_deref() == Some(cwd) {
        return true;
    }
    cwd.to_str().is_some_and(|path| GENERIC_CWD.contains(&path))
}

fn sanitize_chain_entry(input: &str) -> String {
    truncate_bytes(&sanitize_string(input), MAX_CHAIN_ENTRY_BYTES).to_owned()
}

fn status_field(status: &str, key: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name != key {
            return None;
        }
        value.split_whitespace().next()?.parse::<u32>().ok()
    })
}

/// Field 22 of `/proc/<pid>/stat`. The command name (field 2) may contain
/// spaces and parentheses, so counting starts after the last `)`.
fn parse_start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // `rest` starts at field 3 (state); field 22 is 19 fields later.
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn status_uid(status: &str) -> Option<u32> {
    status_field(status, "Uid")
}

fn status_ppid(status: &str) -> Option<u32> {
    status_field(status, "PPid")
}

fn exe_basename(exe: &Path) -> String {
    exe.file_name()
        .map(|name| {
            let name = name.to_string_lossy();
            name.strip_suffix(" (deleted)").unwrap_or(&name).to_owned()
        })
        .unwrap_or_default()
}

const ROOT_PROCESSES: &[&str] = &[
    "systemd",
    "init",
    "dbus-daemon",
    "dbus-broker",
    "kwin_wayland",
    "kwin_x11",
    "plasmashell",
    "gnome-shell",
    "sddm",
    "gdm",
    "login",
    "supervisord",
];

const SHELLS: &[&str] = &[
    "sh", "dash", "bash", "zsh", "fish", "ash", "ksh", "nu", "pwsh",
];

fn actor_name(binary: &str) -> String {
    if SHELLS.contains(&binary) {
        return "Terminal".to_owned();
    }
    match binary {
        "opencode" => "OpenCode".to_owned(),
        "claude" => "Claude Code".to_owned(),
        "code" | "code-oss" => "VS Code".to_owned(),
        "zed" | "zed-editor" => "Zed".to_owned(),
        "konsole" => "Konsole".to_owned(),
        "alacritty" => "Alacritty".to_owned(),
        "kitty" => "Kitty".to_owned(),
        "wezterm-gui" => "WezTerm".to_owned(),
        "foot" => "Foot".to_owned(),
        "ghostty" => "Ghostty".to_owned(),
        "gnome-terminal-server" => "Terminal".to_owned(),
        "tmux" => "tmux".to_owned(),
        "sshd" => "SSH".to_owned(),
        "git" => "Git".to_owned(),
        "gpg" | "gpg2" => "GnuPG".to_owned(),
        "ssh" => "SSH".to_owned(),
        "python" | "python3" => "Python".to_owned(),
        "node" => "Node.js".to_owned(),
        _ => binary.to_owned(),
    }
}

const GIT_GLOBAL_VALUE_ARGS: &[&str] = &["--git-dir", "--work-tree", "--namespace", "--config-env"];

const SSH_VALUE_ARGS: &[&str] = &[
    "-i", "-o", "-p", "-l", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-I", "-m", "-O",
    "-Q", "-S", "-w",
];

const GPG_LONG_VALUE_FLAGS: &[&str] = &[
    "local-user",
    "output",
    "recipient",
    "homedir",
    "status-fd",
    "passphrase-fd",
    "command-fd",
    "default-key",
    "keyring",
    "secret-keyring",
    "options",
    "set-filename",
    "comment",
    "logger-fd",
    "attribute-fd",
];

struct ProcEntry {
    pid: u32,
    binary: String,
}

/// Parses the `owner` string from gpg-agent and returns a caller context.
pub fn inspect_owner(owner: &str) -> Option<CallerContext> {
    inspect_owner_with(&RealProc, owner)
}

fn inspect_owner_with<S: ProcSource>(source: &S, owner: &str) -> Option<CallerContext> {
    let owner = owner.trim();
    if owner.is_empty() {
        return None;
    }

    let (pid_uid, host) = match owner.split_once(' ') {
        Some((pid_uid, host)) => (pid_uid, Some(host.trim()).filter(|h| !h.is_empty())),
        None => (owner, None),
    };

    let (pid_text, uid_text) = pid_uid.split_once('/')?;
    let pid = pid_text.parse::<u32>().ok()?;
    let uid = uid_text.parse::<u32>().ok()?;
    if pid == 0 {
        return None;
    }

    // Remote detection comes first: never read a local PID that may belong to
    // an unrelated process when the request was forwarded over SSH.
    if let Some(host) = host {
        let local = source
            .hostname()
            .ok()
            .map(|name| name.trim().to_owned())
            .unwrap_or_default();
        if host != local {
            return Some(CallerContext {
                actor: String::new(),
                action: CallerAction::RemoteRequest,
                target: Some(sanitize_target(host)),
                risk: RiskLevel::Elevated,
                process_chain: Vec::new(),
                pid,
            });
        }
    }

    // The process must belong to the same user that runs the app.
    let status = source.read_status(pid).ok()?;
    let process_uid = status_uid(&status)?;
    if uid != source.current_uid() || process_uid != uid {
        return None;
    }
    let started = source.read_start_time(pid).ok()?;

    let mut entries: Vec<ProcEntry> = Vec::new();
    let mut visited: HashSet<u32> = HashSet::new();
    visited.insert(pid);
    let mut current = pid;

    for _ in 0..MAX_DEPTH {
        let status = match source.read_status(current) {
            Ok(status) => status,
            Err(_) => break,
        };
        match status_uid(&status) {
            Some(entry_uid) if entry_uid == uid => {}
            _ => break,
        }

        let binary = read_binary(source, current);
        if binary.is_empty() || ROOT_PROCESSES.contains(&binary.as_str()) {
            break;
        }
        entries.push(ProcEntry {
            pid: current,
            binary,
        });

        let ppid = status_ppid(&status).unwrap_or(0);
        if ppid <= 1 || !visited.insert(ppid) {
            break;
        }
        current = ppid;
    }

    if entries.is_empty() {
        return None;
    }

    // The process may have exited or had its PID recycled while we walked the
    // tree (TOCTOU). Re-check that the requester still exists and still belongs
    // to the expected UID and start time; otherwise fail closed instead of
    // showing stale data. The start time catches a PID reused by another
    // process of the same user.
    let recheck = source.read_status(pid).ok()?;
    if status_uid(&recheck)? != uid || source.read_start_time(pid).ok()? != started {
        return None;
    }

    entries.reverse();

    let collapsed = collapse_shells(&entries);
    let leaf = collapsed.last()?;
    let actor = actor_name(&pick_actor(&collapsed)?.binary);
    let (action, ssh_target) = detect_action(&collapsed, source);
    let risk = action.risk();

    let target = if action == CallerAction::SshAuth {
        ssh_target
    } else {
        source
            .read_cwd(leaf.pid)
            .ok()
            .and_then(|path| project_target(source, &path))
    };

    let process_chain: Vec<String> = collapsed
        .iter()
        .take(MAX_CHAIN_ENTRIES)
        .map(|entry| sanitize_chain_entry(&entry.binary))
        .filter(|entry| !entry.is_empty())
        .collect();

    Some(CallerContext {
        actor: sanitize_actor(&actor),
        action,
        risk,
        target,
        process_chain,
        pid,
    })
}

/// Runtimes whose executable says nothing about the program they run. Such
/// programs usually set their process title (`comm`), e.g. Claude Code runs
/// as `node` with the title `claude`.
const INTERPRETERS: &[&str] = &[
    "node", "bun", "deno", "python", "python3", "ruby", "perl", "java",
];

fn read_binary<S: ProcSource>(source: &S, pid: u32) -> String {
    match source.read_exe(pid) {
        Ok(path) => {
            let name = exe_basename(&path);
            if name.is_empty() {
                source.read_comm(pid).unwrap_or_default()
            } else if INTERPRETERS.contains(&name.as_str()) {
                // Keep the runtime when the title is missing or is the runtime
                // itself (`python3` reports `python3`).
                match source.read_comm(pid) {
                    Ok(comm) if !comm.is_empty() && !name.starts_with(comm.as_str()) => comm,
                    _ => name,
                }
            } else {
                name
            }
        }
        Err(_) => source.read_comm(pid).unwrap_or_default(),
    }
}

/// Programs that carry out a request but never decide to make it: the actor
/// is whoever started them.
const TOOLS: &[&str] = &[
    "git", "gpg", "gpg2", "ssh", "tmux", "screen", "env", "nohup", "timeout", "xargs", "make",
    "just", "sudo", "doas",
];

/// The application closest to the request: walking from the leaf up, the first
/// process that is neither a tool nor a shell. In `konsole → zsh → claude →
/// git → gpg` that is Claude Code, not the terminal. When the chain holds only
/// tools and shells, the outermost one is reported, as before.
fn pick_actor(chain: &[ProcEntry]) -> Option<&ProcEntry> {
    chain
        .iter()
        .rev()
        .find(|entry| {
            let binary = entry.binary.as_str();
            !TOOLS.contains(&binary) && !SHELLS.contains(&binary)
        })
        .or_else(|| chain.first())
}

/// Drops shells that sit strictly between two relevant processes.
fn collapse_shells(entries: &[ProcEntry]) -> Vec<ProcEntry> {
    entries
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            !(SHELLS.contains(&entry.binary.as_str()) && *index > 0 && *index + 1 < entries.len())
        })
        .map(|(_, entry)| ProcEntry {
            pid: entry.pid,
            binary: entry.binary.clone(),
        })
        .collect()
}

fn split_cmdline(cmdline: &[u8]) -> Vec<&[u8]> {
    cmdline
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
        .collect()
}

fn is_gpg(binary: &str) -> bool {
    matches!(binary, "gpg" | "gpg2")
}

fn is_git(binary: &str) -> bool {
    binary == "git"
}

fn is_ssh(binary: &str) -> bool {
    binary == "ssh"
}

fn detect_action<S: ProcSource>(chain: &[ProcEntry], source: &S) -> (CallerAction, Option<String>) {
    let Some(leaf) = chain.last() else {
        return (CallerAction::Unknown, None);
    };
    let leaf_cmdline = source.read_cmdline(leaf.pid).ok();
    let parts = leaf_cmdline
        .as_deref()
        .map(split_cmdline)
        .unwrap_or_default();

    if is_ssh(&leaf.binary) {
        return match parse_ssh_host(&parts) {
            Some(host) => (CallerAction::SshAuth, Some(host)),
            None => (CallerAction::Unknown, None),
        };
    }

    if is_gpg(&leaf.binary) {
        let action = parse_gpg_action(&parts);
        if action == CallerAction::GpgSign {
            if let Some(git) = chain.iter().find(|entry| is_git(&entry.binary)) {
                if let Ok(git_cmdline) = source.read_cmdline(git.pid) {
                    let git_parts = split_cmdline(&git_cmdline);
                    let git_action = parse_git_action(&git_parts);
                    if matches!(
                        git_action,
                        CallerAction::GitCommitSign | CallerAction::GitTagSign
                    ) {
                        return (git_action, None);
                    }
                }
            }
        }
        return (action, None);
    }

    if is_git(&leaf.binary) {
        return (parse_git_action(&parts), None);
    }

    (CallerAction::Unknown, None)
}

fn parse_gpg_action(parts: &[&[u8]]) -> CallerAction {
    let mut short_flags: Vec<char> = Vec::new();
    let mut long_flags: Vec<String> = Vec::new();
    let mut skip_next = false;
    let mut passed_double_dash = false;

    for &part in parts {
        let s = match std::str::from_utf8(part) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if passed_double_dash {
            break;
        }
        if s == "--" {
            passed_double_dash = true;
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }

        if let Some(long) = s.strip_prefix("--") {
            let (name, inline_value) = match long.split_once('=') {
                Some((name, _)) => (name, true),
                None => (long, false),
            };
            long_flags.push(name.to_owned());
            if !inline_value && GPG_LONG_VALUE_FLAGS.contains(&name) {
                skip_next = true;
            }
        } else if let Some(short) = s.strip_prefix('-') {
            let mut chars = short.chars();
            while let Some(flag) = chars.next() {
                short_flags.push(flag);
                if matches!(flag, 'u' | 'o' | 'r') {
                    if chars.as_str().is_empty() {
                        skip_next = true;
                    }
                    break;
                }
            }
        }
    }

    let has_short = |flag: char| short_flags.contains(&flag);
    let has_long = |name: &str| long_flags.iter().any(|flag| flag == name);

    if has_long("delete-secret-key")
        || has_long("delete-secret-keys")
        || has_long("delete-secret-and-public-key")
    {
        return CallerAction::GpgDeleteSecretKey;
    }
    if has_long("export-secret-keys") || has_long("export-secret-subkeys") {
        return CallerAction::GpgExportSecretKey;
    }
    if has_long("passwd") {
        return CallerAction::GpgChangePassphrase;
    }
    if has_long("decrypt") || has_short('d') {
        return CallerAction::GpgDecrypt;
    }
    if has_long("sign")
        || has_long("detach-sign")
        || has_long("clearsign")
        || has_short('s')
        || has_short('b')
    {
        return CallerAction::GpgSign;
    }
    if has_long("encrypt") || has_long("symmetric") || has_short('e') || has_short('c') {
        return CallerAction::GpgEncrypt;
    }

    CallerAction::Unknown
}

fn parse_git_action(parts: &[&[u8]]) -> CallerAction {
    let mut index = 1;

    while index < parts.len() {
        let s = match std::str::from_utf8(parts[index]) {
            Ok(s) => s,
            Err(_) => {
                index += 1;
                continue;
            }
        };

        if s == "--" {
            index += 1;
            continue;
        }
        if s.starts_with("--") {
            if s.contains('=') || GIT_GLOBAL_VALUE_ARGS.contains(&s) {
                index += if s.contains('=') { 1 } else { 2 };
            } else {
                index += 1;
            }
            continue;
        }
        if s.starts_with('-') && s.len() > 1 {
            index += if s == "-C" || s == "-c" { 2 } else { 1 };
            continue;
        }

        return match s {
            "commit" => CallerAction::GitCommitSign,
            "tag" => CallerAction::GitTagSign,
            _ => CallerAction::Unknown,
        };
    }

    CallerAction::Unknown
}

fn parse_ssh_host(parts: &[&[u8]]) -> Option<String> {
    let mut index = 1;

    while index < parts.len() {
        let s = match std::str::from_utf8(parts[index]) {
            Ok(s) => s,
            Err(_) => {
                index += 1;
                continue;
            }
        };

        if s == "--" {
            index += 1;
            continue;
        }
        if s.starts_with('-') && s.len() > 1 {
            index += if SSH_VALUE_ARGS.contains(&s) { 2 } else { 1 };
            continue;
        }

        let host = match s.rsplit_once('@') {
            Some((_, host)) => host,
            None => s,
        };
        if host.is_empty() || host.len() > 64 || host.starts_with('-') {
            return None;
        }
        let valid = host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'));
        if !valid {
            return None;
        }
        return Some(host.to_owned());
    }

    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
