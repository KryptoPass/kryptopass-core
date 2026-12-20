//! What to call a process in a UI, from freedesktop standards first and the
//! process's own names last.
//!
//! [`ProgramIdentity`] keeps every name it found apart, so a UI can show the
//! readable one and keep the long application ID as secondary text.
//! `display_name` is never empty and, unless the caller knows the program
//! ([`NameSource::Known`]), is chosen in this order, skipping names
//! that are not presentable (no letter, or a path):
//!
//! 1. `Name` of the program's desktop entry, in the person's language.
//! 2. Last segment of the application ID (`org.jdownloader.JDownloader` →
//!    `JDownloader`).
//! 3. The command it was started as (`argv[0]`), before the executable it
//!    resolves to: a link `claude → versions/2.1.353` keeps `claude`.
//! 4. The kernel's process name (`comm`), then the executable's file name.
//!
//! The application ID comes from the Flatpak sandbox (`/.flatpak-info`), from
//! the systemd scope a desktop launched it in (`app-<launcher>-<ID>-<n>.scope`)
//! when its desktop entry starts this very program, or from the desktop entry
//! that starts it.

use std::path::PathBuf;

use crate::desktop_entry::{AppCatalog, DesktopEntry};
use crate::text::{sanitize, truncate_utf8};
use crate::{INTERPRETERS, ProcSource, exe_basename, without_deleted};

/// Maximum bytes kept for a name or an ID.
const MAX_NAME_BYTES: usize = 64;
/// Maximum bytes kept for an application ID.
const MAX_ID_BYTES: usize = 255;

/// Where [`ProgramIdentity::display_name`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameSource {
    /// The product name the caller knows for this program (`Claude Code`).
    Known,
    DesktopEntry,
    AppIdTail,
    Command,
    Comm,
    Executable,
}

/// The sandbox a process runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sandbox {
    None,
    Flatpak,
    Snap,
}

/// Every name a process has, kept apart, and the one to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramIdentity {
    /// What a person reads. Never empty.
    pub display_name: String,
    pub name_source: NameSource,
    /// Application ID (`org.kde.konsole`): secondary text, never a name.
    pub app_id: Option<String>,
    /// File name of `argv[0]` (`claude`, `git`).
    pub command: Option<String>,
    /// The executable the kernel runs, resolved.
    pub executable: Option<PathBuf>,
    /// The kernel's process name (at most 15 bytes).
    pub comm: Option<String>,
    /// `Icon` of the desktop entry.
    pub icon: Option<String>,
    pub sandbox: Sandbox,
    pub pid: u32,
}

/// Names `pid`, or `None` when nothing about it can be read.
pub fn identify_program<S: ProcSource, C: AppCatalog>(
    source: &S,
    catalog: &C,
    pid: u32,
) -> Option<ProgramIdentity> {
    let executable = source.read_exe(pid).ok().map(|path| without_deleted(&path));
    let executable_name = executable
        .as_deref()
        .map(exe_basename)
        .filter(|name| !name.is_empty());
    let comm = source
        .read_comm(pid)
        .ok()
        .map(|comm| clean(&comm))
        .filter(|comm| !comm.is_empty());
    let command = source
        .read_cmdline(pid)
        .ok()
        .and_then(|cmdline| argv0_name(&cmdline));

    let programs: Vec<&str> = [&command, &executable_name, &comm]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();

    let (sandbox, sandbox_id) = sandbox_app(source, pid);
    let mut entry: Option<DesktopEntry> = None;
    let mut app_id = sandbox_id;
    if let Some(id) = &app_id {
        entry = catalog.by_id(id);
    } else if let Some(id) = source
        .read_cgroup(pid)
        .ok()
        .and_then(|cgroup| scope_app_id(&cgroup))
    {
        // A scope holds every process started from the app (a terminal's
        // shells and commands too): the ID is this process's only when its
        // entry starts this very program.
        if let Some(found) = catalog
            .by_id(&id)
            .filter(|found| programs.iter().any(|program| found.starts(program)))
        {
            app_id = Some(id);
            entry = Some(found);
        }
    }
    if entry.is_none() && app_id.is_none() {
        entry = programs
            .iter()
            .find_map(|program| catalog.by_program(program));
        app_id = entry.as_ref().map(|entry| entry.id.clone());
    }
    let app_id = app_id
        .map(|id| truncate_utf8(&sanitize(&id), MAX_ID_BYTES).to_owned())
        .filter(|id| !id.is_empty());

    // An interpreter's command (`node`) says less than the title it set.
    let command_is_runtime = command
        .as_deref()
        .is_some_and(|command| INTERPRETERS.contains(&command));
    let mut candidates: Vec<(NameSource, Option<String>)> = vec![
        (
            NameSource::DesktopEntry,
            entry.as_ref().map(|entry| clean(&entry.name)),
        ),
        (NameSource::AppIdTail, app_id.as_deref().map(app_id_tail)),
    ];
    if command_is_runtime {
        candidates.push((NameSource::Comm, comm.clone()));
        candidates.push((NameSource::Command, command.clone()));
    } else {
        candidates.push((NameSource::Command, command.clone()));
        candidates.push((NameSource::Comm, comm.clone()));
    }
    candidates.push((NameSource::Executable, executable_name.clone()));

    let (name_source, display_name) = candidates
        .iter()
        .find_map(|(source, name)| {
            name.as_ref()
                .filter(|name| is_presentable(name))
                .map(|name| (*source, name.clone()))
        })
        .or_else(|| {
            candidates.iter().find_map(|(source, name)| {
                name.as_ref()
                    .filter(|name| !name.is_empty())
                    .map(|name| (*source, name.clone()))
            })
        })?;

    Some(ProgramIdentity {
        display_name,
        name_source,
        app_id,
        command,
        executable,
        comm,
        icon: entry.and_then(|entry| entry.icon).map(|icon| clean(&icon)),
        sandbox,
        pid,
    })
}

fn clean(text: &str) -> String {
    truncate_utf8(sanitize(text).trim(), MAX_NAME_BYTES).to_owned()
}

/// A name a person can read: it has a letter and is not a path.
fn is_presentable(name: &str) -> bool {
    !name.contains('/') && name.chars().any(char::is_alphabetic)
}

/// File name of the first `cmdline` word, without the `-` of a login shell.
fn argv0_name(cmdline: &[u8]) -> Option<String> {
    let first = cmdline.split(|&byte| byte == 0).next()?;
    let first = String::from_utf8_lossy(first);
    let name = first.rsplit('/').next()?;
    let name = name.strip_prefix('-').unwrap_or(name);
    // Some programs rewrite argv[0] into a title with arguments.
    let name = name.split_whitespace().next().unwrap_or("");
    let name = clean(name);
    (!name.is_empty()).then_some(name)
}

/// `org.jdownloader.JDownloader` → `JDownloader`; an ID without dots stays whole.
fn app_id_tail(id: &str) -> String {
    clean(id.rsplit('.').next().unwrap_or(id))
}

/// The sandbox and the application ID it declares.
fn sandbox_app<S: ProcSource>(source: &S, pid: u32) -> (Sandbox, Option<String>) {
    if let Some(id) = source
        .read_flatpak_info(pid)
        .ok()
        .and_then(|info| flatpak_app_id(&info))
    {
        return (Sandbox::Flatpak, Some(id));
    }
    if let Some(id) = source
        .read_cgroup(pid)
        .ok()
        .and_then(|cgroup| snap_app_id(&cgroup))
    {
        return (Sandbox::Snap, Some(id));
    }
    (Sandbox::None, None)
}

/// `name=` of the `[Application]` group of `/.flatpak-info`.
fn flatpak_app_id(info: &str) -> Option<String> {
    let mut in_group = false;
    for line in info.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_group = line == "[Application]";
        } else if in_group && let Some(id) = line.strip_prefix("name=") {
            let id = id.trim();
            return is_app_id(id).then(|| id.to_owned());
        }
    }
    None
}

/// The unified-hierarchy path of `/proc/<pid>/cgroup` (`0::/...`).
fn unified_path(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| line.strip_prefix("0::"))
}

/// The application ID in a systemd unit a desktop started:
/// `app[-<launcher>]-<ID>-<random>.scope` or
/// `app[-<launcher>]-<ID>[@<random>].service`, the ID with `-` escaped as
/// `\x2d`. The innermost such unit wins.
fn scope_app_id(cgroup: &str) -> Option<String> {
    let unit = unified_path(cgroup)?
        .split('/')
        .rev()
        .find(|unit| unit.starts_with("app-"))?;
    let (body, is_scope) = if let Some(body) = unit.strip_suffix(".scope") {
        (body, true)
    } else {
        (unit.strip_suffix(".service")?, false)
    };
    let body = body.strip_prefix("app-")?;
    let body = body.split('@').next()?;
    let mut parts: Vec<&str> = body.split('-').collect();
    if is_scope && parts.len() > 1 {
        parts.pop();
    }
    let id = unescape_unit(parts.last()?);
    is_app_id(&id).then_some(id)
}

/// `snap.<name>.<app>-<random>.scope` → `<name>_<app>`, the snap's desktop ID.
fn snap_app_id(cgroup: &str) -> Option<String> {
    let unit = unified_path(cgroup)?
        .split('/')
        .rev()
        .find(|unit| unit.starts_with("snap."))?;
    let body = unit.strip_prefix("snap.")?;
    let body = body.split_once('-').map_or(body, |(body, _)| body);
    let (name, app) = body.split_once('.')?;
    let id = format!("{name}_{}", app.trim_end_matches(".scope"));
    is_app_id(&id).then_some(id)
}

/// systemd's `\xNN` escapes in a unit name.
fn unescape_unit(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find("\\x") {
        output.push_str(&rest[..index]);
        let code = rest.get(index + 2..index + 4);
        match code.and_then(|code| u8::from_str_radix(code, 16).ok()) {
            Some(byte) if byte.is_ascii() => {
                output.push(char::from(byte));
                rest = &rest[index + 4..];
            }
            _ => {
                output.push_str("\\x");
                rest = &rest[index + 2..];
            }
        }
    }
    output.push_str(rest);
    output
}

fn is_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
