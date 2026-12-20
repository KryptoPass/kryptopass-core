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

mod recognize;

use std::path::Path;
use std::sync::OnceLock;

#[cfg(test)]
use kryptopass_process::desktop_entry::NoApps;
use kryptopass_process::desktop_entry::{AppCatalog, XdgApps};
use kryptopass_process::program::{NameSource, ProgramIdentity, identify_program};
use kryptopass_process::text::{sanitize, truncate_utf8};
use kryptopass_process::{Ancestor, ProcSource, Procfs, ancestors, status_uid};

#[cfg(test)]
use recognize::{parse_git_action, parse_gpg_action, parse_ssh_host};

/// Maximum number of processes walked from the requester to its ancestors.
const MAX_DEPTH: usize = 8;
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
    /// Git pushing over SSH (`git-receive-pack`).
    GitPush,
    /// Git fetching, pulling or cloning over SSH (`git-upload-pack`).
    GitFetch,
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
    /// The name to show for the requester: [`ProgramIdentity::display_name`]
    /// of [`Self::program`], or empty for a remote request.
    pub actor: String,
    /// Every name of the requesting application, for a UI that shows more
    /// than one (the application ID as secondary text).
    pub program: Option<ProgramIdentity>,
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
            (CallerAction::GitPush, true) => tr_noop("%1 wants to push changes to %2"),
            (CallerAction::GitPush, false) => tr_noop("%1 wants to push changes over SSH"),
            (CallerAction::GitFetch, true) => tr_noop("%1 wants to download from %2"),
            (CallerAction::GitFetch, false) => tr_noop("%1 wants to download over SSH"),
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
            | CallerAction::GpgEncrypt
            | CallerAction::GitFetch => RiskLevel::Normal,
            CallerAction::GpgDecrypt
            | CallerAction::SshAuth
            | CallerAction::GitPush
            | CallerAction::RemoteRequest => RiskLevel::Elevated,
            CallerAction::GpgExportSecretKey
            | CallerAction::GpgDeleteSecretKey
            | CallerAction::GpgChangePassphrase => RiskLevel::Critical,
        }
    }
}

fn sanitize_actor(input: &str) -> String {
    truncate_utf8(&sanitize(input), MAX_ACTOR_BYTES).to_owned()
}

fn sanitize_target(input: &str) -> String {
    truncate_utf8(&sanitize(input), MAX_TARGET_BYTES).to_owned()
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
    truncate_utf8(&sanitize(input), MAX_CHAIN_ENTRY_BYTES).to_owned()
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

/// Parses the `owner` string from gpg-agent and returns a caller context.
/// The requester is named from the installed applications' desktop entries.
pub fn inspect_owner(owner: &str) -> Option<CallerContext> {
    inspect_owner_in(&Procfs, &XdgApps::from_env(), owner)
}

#[cfg(test)]
fn inspect_owner_with<S: ProcSource>(source: &S, owner: &str) -> Option<CallerContext> {
    inspect_owner_in(source, &NoApps, owner)
}

fn inspect_owner_in<S: ProcSource, C: AppCatalog>(
    source: &S,
    catalog: &C,
    owner: &str,
) -> Option<CallerContext> {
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
                program: None,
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

    let mut entries = ancestors(source, pid, uid, MAX_DEPTH, ROOT_PROCESSES);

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
    let requester = pick_actor(&collapsed)?;
    let mut program = identify_program(source, catalog, requester.pid);
    // A program KryptoPass knows is shown by its product name.
    if let Some(program) = program.as_mut() {
        let known = [program.command.as_deref(), Some(requester.binary.as_str())]
            .into_iter()
            .flatten()
            .find_map(recognize::recognizer);
        if let Some(known) = known {
            program.display_name = known.product_name().to_owned();
            program.name_source = NameSource::Known;
        }
    }
    let actor = program.as_ref().map_or_else(
        || requester.binary.clone(),
        |program| program.display_name.clone(),
    );
    let recognize::Recognized {
        action,
        target: ssh_target,
    } = recognize::detect(&collapsed, |pid| source.read_cmdline(pid).ok());
    let risk = action.risk();

    // A host (and repository) read from ssh says more than the directory.
    let target = if ssh_target.is_some() {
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
        program,
        action,
        risk,
        target,
        process_chain,
        pid,
    })
}

/// Programs that only start others (wrappers, multiplexers, build runners):
/// they never decide to make a request, so the actor is whoever started them.
/// Recognized tools (git, gpg, ssh) too.
const WRAPPERS: &[&str] = &[
    "tmux", "screen", "env", "nohup", "timeout", "xargs", "make", "just", "sudo", "doas",
];

fn is_tool(binary: &str) -> bool {
    WRAPPERS.contains(&binary) || recognize::recognizer(binary).is_some_and(|known| known.is_tool())
}

/// A login shell: one of `/etc/shells`, or a common shell when that file is
/// missing or lists only some.
fn is_shell(binary: &str) -> bool {
    static LISTED: OnceLock<Vec<String>> = OnceLock::new();
    SHELLS.contains(&binary)
        || LISTED
            .get_or_init(|| {
                std::fs::read_to_string("/etc/shells")
                    .unwrap_or_default()
                    .lines()
                    .map(str::trim)
                    .filter(|line| line.starts_with('/'))
                    .filter_map(|line| line.rsplit('/').next())
                    .map(str::to_owned)
                    .collect()
            })
            .iter()
            .any(|shell| shell == binary)
}

/// The application closest to the request: walking from the leaf up, the first
/// process that is neither a tool nor a shell. In `konsole → zsh → claude →
/// git → gpg` that is Claude Code, not the terminal. When the chain holds only
/// tools and shells, the outermost one is reported, as before.
fn pick_actor(chain: &[Ancestor]) -> Option<&Ancestor> {
    chain
        .iter()
        .rev()
        .find(|entry| {
            let binary = entry.binary.as_str();
            !is_tool(binary) && !is_shell(binary)
        })
        .or_else(|| chain.first())
}

/// Drops shells that sit strictly between two relevant processes.
fn collapse_shells(entries: &[Ancestor]) -> Vec<Ancestor> {
    entries
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            !(is_shell(&entry.binary) && *index > 0 && *index + 1 < entries.len())
        })
        .map(|(_, entry)| Ancestor {
            pid: entry.pid,
            binary: entry.binary.clone(),
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
