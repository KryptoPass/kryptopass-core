//! OpenSSH: authenticating to a host, read from the destination argument.
//!
//! Git runs its transfers over ssh with a standard remote command, whatever
//! the server: `git-receive-pack '<repo>'` to push, `git-upload-pack` or
//! `git-upload-archive` to fetch, pull or clone. That command says which one
//! it is and on which repository, for any program that started git.

use crate::caller::CallerAction;

use super::{Recognized, Recognizer};

/// `ssh`.
pub(in crate::caller) struct Ssh;

impl Recognizer for Ssh {
    fn programs(&self) -> &'static [&'static str] {
        &["ssh"]
    }

    fn product_name(&self) -> &'static str {
        "OpenSSH"
    }

    fn action(&self, arguments: &[&[u8]]) -> Recognized {
        let Some((host, command)) = parse_ssh_destination(arguments) else {
            return Recognized {
                action: CallerAction::Unknown,
                target: None,
            };
        };
        let (action, repository) = match git_transfer(&command) {
            Some((action, repository)) => (action, repository),
            None => (CallerAction::SshAuth, None),
        };
        // `host:repository`, the form git itself writes an SSH remote in.
        let target = match repository {
            Some(repository) => format!("{host}:{repository}"),
            None => host,
        };
        Recognized {
            action,
            target: Some(target),
        }
    }
}

const SSH_VALUE_ARGS: &[&str] = &[
    "-i", "-o", "-p", "-l", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-I", "-m", "-O",
    "-Q", "-S", "-w",
];

/// Longest repository path kept.
const MAX_REPOSITORY_BYTES: usize = 128;

#[cfg(test)]
pub(in crate::caller) fn parse_ssh_host(parts: &[&[u8]]) -> Option<String> {
    parse_ssh_destination(parts).map(|(host, _)| host)
}

/// The push or fetch a git remote command asks for, and its repository.
fn git_transfer(command: &str) -> Option<(CallerAction, Option<String>)> {
    let (service, path) = command
        .trim()
        .split_once(char::is_whitespace)
        .unwrap_or((command.trim(), ""));
    let action = match service {
        "git-receive-pack" => CallerAction::GitPush,
        "git-upload-pack" | "git-upload-archive" => CallerAction::GitFetch,
        _ => return None,
    };
    Some((action, repository(path)))
}

/// `'KryptoPass/kryptopass-core.git'` → `KryptoPass/kryptopass-core`, or
/// `None` when it holds anything but a plain path.
fn repository(path: &str) -> Option<String> {
    let path = path
        .trim()
        .trim_matches(|quote| quote == '\'' || quote == '"');
    let path = path.trim_start_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let path = path.trim_end_matches('/');
    let valid = !path.is_empty()
        && path.len() <= MAX_REPOSITORY_BYTES
        && !path.split('/').any(|part| part == "..")
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b'~')
        });
    valid.then(|| path.to_owned())
}

/// The host and the remote command (every word after the host, joined).
fn parse_ssh_destination(parts: &[&[u8]]) -> Option<(String, String)> {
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
        let command = parts[index + 1..]
            .iter()
            .map(|part| String::from_utf8_lossy(part))
            .collect::<Vec<_>>()
            .join(" ");
        return Some((host.to_owned(), command));
    }

    None
}
