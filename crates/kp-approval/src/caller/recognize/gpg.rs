//! GnuPG: what `gpg` was asked to do, from its command flags.

use crate::caller::CallerAction;

use super::{Recognized, Recognizer};
use crate::caller::sanitize_target;

pub(in crate::caller) const PRODUCT_NAME: &str = "GnuPG";

/// `gpg` and `gpg2`.
pub(in crate::caller) struct Gpg;

impl Recognizer for Gpg {
    fn programs(&self) -> &'static [&'static str] {
        &["gpg", "gpg2"]
    }

    fn product_name(&self) -> &'static str {
        PRODUCT_NAME
    }

    fn action(&self, arguments: &[&[u8]]) -> Recognized {
        let action = parse_gpg_action(arguments);
        Recognized {
            action,
            target: (action == CallerAction::GpgGenerateKey).then(|| new_user_id(arguments)),
        }
    }
}

/// The user ID of a new key, as gpgme passes it: the first argument after
/// `--`. Empty when it is not there, so the directory is not shown instead.
fn new_user_id(arguments: &[&[u8]]) -> String {
    arguments
        .iter()
        .skip_while(|argument| **argument != b"--")
        .nth(1)
        .map(|user_id| sanitize_target(&String::from_utf8_lossy(user_id)))
        .unwrap_or_default()
}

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

pub(in crate::caller) fn parse_gpg_action(parts: &[&[u8]]) -> CallerAction {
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
    if [
        "quick-gen-key",
        "quick-generate-key",
        "gen-key",
        "generate-key",
        "full-gen-key",
        "full-generate-key",
    ]
    .into_iter()
    .any(has_long)
    {
        return CallerAction::GpgGenerateKey;
    }
    if has_long("quick-addkey") || has_long("quick-add-key") {
        return CallerAction::GpgAddSubkey;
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
