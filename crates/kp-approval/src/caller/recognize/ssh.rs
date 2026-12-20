//! OpenSSH: authenticating to a host, read from the destination argument.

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
        match parse_ssh_host(arguments) {
            Some(host) => Recognized {
                action: CallerAction::SshAuth,
                target: Some(host),
            },
            None => Recognized {
                action: CallerAction::Unknown,
                target: None,
            },
        }
    }
}

const SSH_VALUE_ARGS: &[&str] = &[
    "-i", "-o", "-p", "-l", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-I", "-m", "-O",
    "-Q", "-S", "-w",
];

pub(in crate::caller) fn parse_ssh_host(parts: &[&[u8]]) -> Option<String> {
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
