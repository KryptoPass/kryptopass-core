//! GnuPG: what `gpg` was asked to do, from its command flags.

use crate::caller::CallerAction;

use super::{Recognized, Recognizer};

/// `gpg` and `gpg2`.
pub(in crate::caller) struct Gpg;

impl Recognizer for Gpg {
    fn programs(&self) -> &'static [&'static str] {
        &["gpg", "gpg2"]
    }

    fn product_name(&self) -> &'static str {
        "GnuPG"
    }

    fn action(&self, arguments: &[&[u8]]) -> Recognized {
        Recognized {
            action: parse_gpg_action(arguments),
            target: None,
        }
    }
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
