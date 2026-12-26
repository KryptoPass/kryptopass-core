//! What gpg-agent said about the prompt it is about to request, and how its
//! lines are read and logged without secrets.

use crate::assuan::Line;

/// Longest argument text copied into the log.
pub(crate) const LOG_ARGUMENT: usize = 300;

/// What gpg-agent said about the prompt it is about to request.
#[derive(Default)]
pub struct Prompt {
    pub key: Option<String>,
    pub owner: Option<String>,
    pub description: String,
    pub title: Option<String>,
    /// `SETPROMPT` from gpg-agent: the field label it chose.
    pub(crate) field_label: Option<String>,
    /// `OPTION pinentry-user-data=...`: one-shot nonce from the KryptoPass
    /// process that launched `gpg`, forwarded to the app for verification.
    pub user_data: Option<String>,
    /// A caller label already verified for this prompt (or a retry of it).
    /// Cleared by `RESET` or by a new key/nonce, so it cannot outlive the
    /// operation it was verified for.
    pub(crate) trusted_label: Option<String>,
    /// gpg-agent set an error: the previous answer was wrong.
    pub retry: bool,
    /// gpg-agent wants the passphrase twice: a new one is being chosen.
    pub repeat: bool,
    pub external_cache: bool,
    /// gpg-agent chose the accept button text itself; it is kept.
    pub(crate) ok_from_agent: bool,
    /// gpg-agent asked for a strength bar itself, so it also fills it.
    pub(crate) bar_from_agent: bool,
    /// A passphrase from the phone already answered a prompt on this connection.
    pub remote_passphrase_used: std::cell::Cell<bool>,
    pub last_command: String,
    pub(crate) last_argument: String,
}

impl Prompt {
    pub fn observe(&mut self, command: &Line) {
        let keyword = command.keyword();
        let argument = String::from_utf8_lossy(command.argument()).into_owned();
        match keyword.as_str() {
            "SETKEYINFO" => {
                let key = (!argument.is_empty() && argument != "--clear").then(|| argument.clone());
                if self.key != key {
                    self.trusted_label = None;
                }
                self.key = key;
            }
            "SETDESC" => self.description = argument.clone(),
            "SETTITLE" => self.title = (!argument.is_empty()).then(|| argument.clone()),
            "SETPROMPT" => self.field_label = (!argument.is_empty()).then(|| argument.clone()),
            "SETERROR" => self.retry = !argument.is_empty(),
            "SETREPEAT" => self.repeat = true,
            "SETOK" => self.ok_from_agent = true,
            "SETQUALITYBAR" => self.bar_from_agent = true,
            "RESET" => self.clear(),
            "OPTION" => {
                let (name, value) = split_option(&argument);
                if name.eq_ignore_ascii_case("owner") {
                    self.owner = value.map(str::to_owned);
                } else if name.eq_ignore_ascii_case("pinentry-user-data") {
                    let value = value.filter(|value| !value.is_empty()).map(str::to_owned);
                    if self.user_data != value {
                        self.trusted_label = None;
                    }
                    self.user_data = value;
                } else if name.eq_ignore_ascii_case("lc-messages") {
                    if let Some(locale) = value {
                        crate::i18n::set_messages_locale(locale);
                    }
                } else if name.eq_ignore_ascii_case("allow-external-password-cache") {
                    self.external_cache = true;
                }
            }
            _ => {}
        }
        self.last_command = keyword;
        self.last_argument = argument;
    }

    /// `MESSAGE` and `CONFIRM --one-button` only inform; there is nothing to approve.
    pub fn is_question(&self) -> bool {
        match self.last_command.as_str() {
            "GETPIN" => true,
            "CONFIRM" => !self.last_argument.contains("--one-button"),
            _ => false,
        }
    }

    pub(crate) fn summary(&self) -> String {
        format!(
            "{} key={} owner={} retry={} repeat={} external-cache={}",
            self.last_command,
            self.key.as_deref().unwrap_or("-"),
            self.owner.as_deref().unwrap_or("-"),
            self.retry,
            self.repeat,
            self.external_cache,
        )
    }

    /// `RESET` starts a new prompt; nothing from the previous one survives,
    /// including a label that was verified with the previous nonce.
    fn clear(&mut self) {
        self.key = None;
        self.owner = None;
        self.description.clear();
        self.title = None;
        self.user_data = None;
        self.retry = false;
        self.repeat = false;
        self.external_cache = false;
        self.ok_from_agent = false;
        self.bar_from_agent = false;
        self.trusted_label = None;
    }

    /// The command is over; per-prompt state starts clean for the next one.
    pub fn finish(&mut self) {
        if matches!(self.last_command.as_str(), "GETPIN" | "CONFIRM" | "MESSAGE") {
            self.retry = false;
            self.repeat = false;
        }
    }
}

/// Splits an Assuan option into its name and value. GnuPG uses `=`, but a
/// space is accepted too so a malformed nonce is still recognized and hidden.
fn split_option(argument: &str) -> (&str, Option<&str>) {
    if let Some((name, value)) = argument.split_once('=') {
        (name, Some(value))
    } else if let Some((name, value)) = argument.split_once(' ') {
        (name, Some(value))
    } else {
        (argument, None)
    }
}

/// `OPTION pinentry-user-data[=...]`, in any case: the one option the proxy
/// must consume itself instead of passing to the fallback.
fn is_user_data_argument(argument: &[u8]) -> bool {
    const NAME: &[u8] = b"pinentry-user-data";
    argument == NAME
        || (argument
            .get(..NAME.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(NAME))
            && matches!(argument.get(NAME.len()), Some(&b'=') | Some(&b' ')))
}

pub(crate) fn is_user_data_option(command: &Line) -> bool {
    command.keyword() == "OPTION" && is_user_data_argument(command.argument())
}

/// A loggable form of a line. Data lines and inquiry arguments can hold a
/// passphrase (`D <pin>`, `INQUIRE QUALITY <pin>`), so only their length shows.
pub(crate) fn describe(line: &Line, public_data: bool) -> String {
    let keyword = line.keyword();
    let argument = line.argument();
    match keyword.as_str() {
        "D" if !public_data => format!("D <{} bytes hidden>", argument.len()),
        "OPTION" if is_user_data_argument(argument) => {
            "OPTION pinentry-user-data=<hidden>".to_owned()
        }
        "INQUIRE" => {
            let what = argument.split(|byte| *byte == b' ').next().unwrap_or(&[]);
            format!(
                "INQUIRE {} <{} bytes hidden>",
                String::from_utf8_lossy(what),
                argument.len().saturating_sub(what.len())
            )
        }
        _ => {
            let shown = &argument[..argument.len().min(LOG_ARGUMENT)];
            let cut = if shown.len() < argument.len() {
                "…"
            } else {
                ""
            };
            format!("{keyword} {}{cut}", String::from_utf8_lossy(shown))
        }
    }
}
