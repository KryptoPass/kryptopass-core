//! Who a local process is, read from `/proc`.
//!
//! Everything here is a fact about a process of this machine: its user, when it
//! started, its executable and its ancestors. Policy (which processes may do
//! what) belongs to the caller: `kp-approval` names the program behind a
//! gpg-agent prompt, and the KRunner bridge accepts only the expected binaries.
//!
//! A PID alone is not an identity: it can be recycled. [`Identity`] keeps the
//! start time, and [`is_still`] checks it again after the facts were read, so a
//! decision is never made about a process that already exited.

use std::collections::HashSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub mod desktop_entry;
pub mod program;
pub mod text;

/// Upper bound for `/proc/<pid>/status` and `/proc/<pid>/stat` reads.
const MAX_STATUS_BYTES: u64 = 16 * 1024;
/// Upper bound for `/proc/<pid>/cmdline` reads.
const MAX_CMDLINE_BYTES: u64 = 8 * 1024;
/// Upper bound for `/proc/<pid>/comm` and hostname reads.
const MAX_SMALL_FILE_BYTES: u64 = 4 * 1024;

/// Suffix the kernel appends to `/proc/<pid>/exe` when the file was replaced
/// on disk after the process started, for example by a package upgrade.
const DELETED_SUFFIX: &str = " (deleted)";

/// Runtimes whose executable says nothing about the program they run. Such
/// programs usually set their process title (`comm`), e.g. Claude Code runs
/// as `node` with the title `claude`.
const INTERPRETERS: &[&str] = &[
    "node", "bun", "deno", "python", "python3", "ruby", "perl", "java",
];

/// The effective user ID of this process.
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Reads about processes. [`Procfs`] is the real one; tests provide their own
/// so every edge case runs without the real process table.
pub trait ProcSource {
    fn read_status(&self, pid: u32) -> io::Result<String>;
    fn read_exe(&self, pid: u32) -> io::Result<PathBuf>;
    /// Whether the file `pid` executes is the one this process finds at `path`.
    fn executes_file_at(&self, _pid: u32, _path: &Path) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether the file `pid` executes no longer has any name on disk.
    fn executes_removed_file(&self, _pid: u32) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether `pid` sees the same mounts as this process.
    fn shares_mounts(&self, _pid: u32) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn read_comm(&self, pid: u32) -> io::Result<String>;
    fn read_cwd(&self, pid: u32) -> io::Result<PathBuf>;
    fn read_cmdline(&self, pid: u32) -> io::Result<Vec<u8>>;
    /// Start time in clock ticks since boot (`/proc/<pid>/stat` field 22). A
    /// recycled PID gets a new start time even when the UID is the same.
    fn read_start_time(&self, pid: u32) -> io::Result<u64>;
    fn hostname(&self) -> io::Result<String>;
    fn current_uid(&self) -> u32;
    /// Home directory of the user running this process.
    fn home_dir(&self) -> Option<PathBuf>;
    /// `/proc/<pid>/cgroup`: the systemd units the process runs in.
    fn read_cgroup(&self, _pid: u32) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// `/.flatpak-info` as the process sees it; absent outside Flatpak.
    fn read_flatpak_info(&self, _pid: u32) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The real `/proc` filesystem. Every read is bounded.
pub struct Procfs;

fn read_bounded(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut buffer = Vec::new();
    file.by_ref().take(limit).read_to_end(&mut buffer)?;
    Ok(buffer)
}

impl ProcSource for Procfs {
    fn read_status(&self, pid: u32) -> io::Result<String> {
        let bytes = read_bounded(&format!("/proc/{pid}/status"), MAX_STATUS_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_exe(&self, pid: u32) -> io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe"))
    }

    fn executes_file_at(&self, pid: u32, path: &Path) -> io::Result<bool> {
        // The kernel resolves this link to the file itself, not to its path.
        same_file(Path::new(&format!("/proc/{pid}/exe")), path)
    }

    fn executes_removed_file(&self, pid: u32) -> io::Result<bool> {
        Ok(rustix::fs::stat(format!("/proc/{pid}/exe"))?.st_nlink == 0)
    }

    fn shares_mounts(&self, pid: u32) -> io::Result<bool> {
        same_file(
            Path::new(&format!("/proc/{pid}/ns/mnt")),
            Path::new("/proc/self/ns/mnt"),
        )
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
        effective_uid()
    }

    fn home_dir(&self) -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }

    fn read_cgroup(&self, pid: u32) -> io::Result<String> {
        let bytes = read_bounded(&format!("/proc/{pid}/cgroup"), MAX_SMALL_FILE_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_flatpak_info(&self, pid: u32) -> io::Result<String> {
        let bytes = read_bounded(&format!("/proc/{pid}/root/.flatpak-info"), MAX_STATUS_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn same_file(one: &Path, other: &Path) -> io::Result<bool> {
    let (one, other) = (rustix::fs::stat(one)?, rustix::fs::stat(other)?);
    Ok((one.st_dev, one.st_ino) == (other.st_dev, other.st_ino))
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

/// The real UID in a `/proc/<pid>/status` text.
pub fn status_uid(status: &str) -> Option<u32> {
    status_field(status, "Uid")
}

/// The parent PID in a `/proc/<pid>/status` text.
pub fn status_ppid(status: &str) -> Option<u32> {
    status_field(status, "PPid")
}

/// Field 22 of `/proc/<pid>/stat`. The command name (field 2) may contain
/// spaces and parentheses, so counting starts after the last `)`.
pub fn parse_start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // `rest` starts at field 3 (state); field 22 is 19 fields later.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The executable path as the kernel reports it, without the `(deleted)` mark
/// of a file replaced on disk.
fn without_deleted(exe: &Path) -> PathBuf {
    match exe
        .to_str()
        .and_then(|path| path.strip_suffix(DELETED_SUFFIX))
    {
        Some(path) => PathBuf::from(path),
        None => exe.to_path_buf(),
    }
}

/// File name of an executable path, without the `(deleted)` mark.
pub fn exe_basename(exe: &Path) -> String {
    without_deleted(exe)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The program a process runs: the executable name, or for an interpreter the
/// process title it set (`node` titled `claude` is `claude`). Falls back to
/// `comm` when the executable cannot be read.
pub fn binary_name<S: ProcSource>(source: &S, pid: u32) -> String {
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

/// One process of a chain of ancestors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub binary: String,
}

/// `pid` and its parents, leaf first, while they belong to `uid`. The walk stops
/// after `max_depth` processes, at PID 1, at a loop, at a process it cannot
/// read, and before the first process whose binary is in `stop` (session roots
/// such as `systemd` or `plasmashell`, which say nothing about the requester).
pub fn ancestors<S: ProcSource>(
    source: &S,
    pid: u32,
    uid: u32,
    max_depth: usize,
    stop: &[&str],
) -> Vec<Ancestor> {
    let mut entries = Vec::new();
    let mut visited = HashSet::from([pid]);
    let mut current = pid;
    for _ in 0..max_depth {
        let Ok(status) = source.read_status(current) else {
            break;
        };
        if status_uid(&status) != Some(uid) {
            break;
        }
        let binary = binary_name(source, current);
        if binary.is_empty() || stop.contains(&binary.as_str()) {
            break;
        }
        entries.push(Ancestor {
            pid: current,
            binary,
        });
        let ppid = status_ppid(&status).unwrap_or(0);
        if ppid <= 1 || !visited.insert(ppid) {
            break;
        }
        current = ppid;
    }
    entries
}

/// A process pinned by its start time, so a recycled PID is not mistaken for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    /// The executable, without the `(deleted)` mark of a file replaced on disk.
    pub exe: PathBuf,
}

/// Reads who `pid` is, or `None` when any fact is missing. Call [`is_still`]
/// after acting on the facts: the process may have exited in between.
pub fn identify<S: ProcSource>(source: &S, pid: u32) -> Option<Identity> {
    if pid == 0 {
        return None;
    }
    let uid = status_uid(&source.read_status(pid).ok()?)?;
    let start_time = source.read_start_time(pid).ok()?;
    let exe = without_deleted(&source.read_exe(pid).ok()?);
    Some(Identity {
        pid,
        uid,
        start_time,
        exe,
    })
}

/// Whether `identity.pid` is still the same process: same user, same start
/// time. False when it exited or its PID was given to another process.
pub fn is_still<S: ProcSource>(source: &S, identity: &Identity) -> bool {
    source
        .read_status(identity.pid)
        .ok()
        .and_then(|status| status_uid(&status))
        == Some(identity.uid)
        && source.read_start_time(identity.pid).ok() == Some(identity.start_time)
}

/// Whether `identity.exe` is true. The path alone proves nothing: without any
/// privilege, a process can mount its own file over another program's path in a
/// mount namespace of its own, and `/proc` shows that path.
///
/// A program replaced on disk while it runs, as an upgrade does, no longer has a
/// file to compare; its path counts only if it sees the same mounts as we do.
/// The `(deleted)` mark is not enough: a file can be named like that.
pub fn runs_what_it_shows<S: ProcSource>(source: &S, identity: &Identity) -> bool {
    if source
        .executes_file_at(identity.pid, &identity.exe)
        .unwrap_or(false)
    {
        return true;
    }
    source.executes_removed_file(identity.pid).unwrap_or(false)
        && source.shares_mounts(identity.pid).unwrap_or(false)
}

/// Whether the process runs as this user and its executable is exactly one of
/// `allowed` (absolute paths, compared without resolving anything else).
///
/// A file replaced on disk keeps its old path with a `(deleted)` mark, which
/// [`identify`] removes: only whoever can write that path (for system binaries,
/// root) can replace it, so the process still is what was installed there.
pub fn runs_one_of<S: ProcSource>(source: &S, identity: &Identity, allowed: &[&Path]) -> bool {
    identity.uid == source.current_uid()
        && allowed
            .iter()
            .any(|path| path.is_absolute() && *path == identity.exe.as_path())
}
