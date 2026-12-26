//! Programs KryptoPass knows: their product name, whether they only carry out
//! requests, and which operation their arguments ask for.
//!
//! A tool (git, gpg, ssh) carries out a request but never decides to make one,
//! so the requester is whoever started it. An application (Claude Code) makes
//! requests and is shown by its product name. Adding a program is a new file
//! here and one line in [`RECOGNIZERS`].

mod claude_code;
mod git;
mod gpg;
mod ssh;

use kryptopass_process::Ancestor;

use super::CallerAction;

#[cfg(test)]
pub(super) use git::parse_git_action;
#[cfg(test)]
pub(super) use gpg::parse_gpg_action;
#[cfg(test)]
pub(super) use ssh::parse_ssh_host;

pub(super) use gpg::PRODUCT_NAME as GNUPG;

/// What a program was asked to do, and on what (an SSH host, a new key's user ID).
pub(super) struct Recognized {
    pub action: CallerAction,
    pub target: Option<String>,
}

/// One program family whose arguments say which operation it performs.
pub(super) trait Recognizer: Sync {
    /// Executable or command names it understands.
    fn programs(&self) -> &'static [&'static str];

    /// The name shown for it: the product's own (`GnuPG`, `Claude Code`).
    fn product_name(&self) -> &'static str;

    /// Whether it only carries out requests that someone else makes.
    fn is_tool(&self) -> bool {
        true
    }

    /// The operation, from the arguments of the process that made the request
    /// (`argv[0]` included).
    fn action(&self, _arguments: &[&[u8]]) -> Recognized {
        Recognized {
            action: CallerAction::Unknown,
            target: None,
        }
    }

    /// A more precise operation when this program started the one that made
    /// the request, read from this program's arguments.
    fn refine(&self, _asked: CallerAction, _arguments: &[&[u8]]) -> Option<CallerAction> {
        None
    }
}

/// Every known program family.
const RECOGNIZERS: &[&dyn Recognizer] =
    &[&git::Git, &gpg::Gpg, &ssh::Ssh, &claude_code::ClaudeCode];

/// The recognizer for an executable name.
pub(super) fn recognizer(binary: &str) -> Option<&'static dyn Recognizer> {
    RECOGNIZERS
        .iter()
        .copied()
        .find(|recognizer| recognizer.programs().contains(&binary))
}

/// The operation behind a request made by the last process of `chain`
/// (outermost first), refined by the nearest recognized ancestor that knows
/// better. `read_arguments` gives a process's `cmdline`.
pub(super) fn detect(
    chain: &[Ancestor],
    read_arguments: impl Fn(u32) -> Option<Vec<u8>>,
) -> Recognized {
    let unknown = || Recognized {
        action: CallerAction::Unknown,
        target: None,
    };
    let Some((leaf, ancestors)) = chain.split_last() else {
        return unknown();
    };
    let Some(leaf_recognizer) = recognizer(&leaf.binary) else {
        return unknown();
    };
    let cmdline = read_arguments(leaf.pid).unwrap_or_default();
    let mut found = leaf_recognizer.action(&split_cmdline(&cmdline));
    for ancestor in ancestors.iter().rev() {
        let Some(recognizer) = recognizer(&ancestor.binary) else {
            continue;
        };
        let Some(cmdline) = read_arguments(ancestor.pid) else {
            continue;
        };
        if let Some(action) = recognizer.refine(found.action, &split_cmdline(&cmdline)) {
            found.action = action;
            break;
        }
    }
    found
}

fn split_cmdline(cmdline: &[u8]) -> Vec<&[u8]> {
    cmdline
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
        .collect()
}
