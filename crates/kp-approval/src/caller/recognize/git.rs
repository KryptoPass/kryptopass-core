//! Git: signing a commit or a tag, read from the subcommand.

use crate::caller::CallerAction;

use super::{Recognized, Recognizer};

/// `git`.
pub(in crate::caller) struct Git;

impl Recognizer for Git {
    fn programs(&self) -> &'static [&'static str] {
        &["git"]
    }

    fn product_name(&self) -> &'static str {
        "Git"
    }

    fn action(&self, arguments: &[&[u8]]) -> Recognized {
        Recognized {
            action: parse_git_action(arguments),
            target: None,
        }
    }

    /// Git running gpg to sign is signing a commit or a tag.
    fn refine(&self, asked: CallerAction, arguments: &[&[u8]]) -> Option<CallerAction> {
        if asked != CallerAction::GpgSign {
            return None;
        }
        let action = parse_git_action(arguments);
        matches!(
            action,
            CallerAction::GitCommitSign | CallerAction::GitTagSign
        )
        .then_some(action)
    }
}

const GIT_GLOBAL_VALUE_ARGS: &[&str] = &["--git-dir", "--work-tree", "--namespace", "--config-env"];

pub(in crate::caller) fn parse_git_action(parts: &[&[u8]]) -> CallerAction {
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
