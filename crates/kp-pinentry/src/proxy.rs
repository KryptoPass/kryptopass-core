//! Relays gpg-agent ⇄ fallback pinentry one command at a time.
//!
//! Before a `CONFIRM` or `GETPIN` reaches the fallback, the running KryptoPass
//! gets the chance to answer it (see [`crate::remote`]). Anything it cannot
//! answer goes to the fallback, so the local dialog is always the last word.

use std::io::{self, BufRead, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::assuan::{Line, Reply, classify, read_line};
use crate::fallback::{Event, Fallback};
use crate::purpose::{FALLBACK_TITLE, Purpose};
use crate::remote::Remote;
use crate::{log, remote};
use kryptopass_i18n::{Message, ki18nc};

/// How long the app gets to answer before the local dialog opens. An app
/// without a connected phone answers "unavailable" well within it.
const QUICK_ANSWER: Duration = Duration::from_millis(300);

/// Added to the local dialog while the phone can also answer. Joined to the
/// other parts with a single blank line, so it carries no leading separator.
/// English source; translated with the app's catalog where it is shown.
const PHONE_HINT: Message = ki18nc!("@info", "You can also answer on your phone.");

/// Shown before the phone hint, as its icon.
const PHONE_ICON: &str = "📱";
/// Field label while a key's passphrase is asked for (gpg-agent's own reads
/// "Passphrase:" in some languages without the article).
const PASSPHRASE_LABEL: Message = ki18nc!("@label:textbox", "Passphrase:");
/// Accept button for a new passphrase, and the one put back after a prompt.
const OK_BUTTON: Message = ki18nc!("@action:button", "OK");
/// Labels of the key IDs, grouped in fours.
const KEY_ID_LABEL: Message = ki18nc!("@label", "Key ID");
const PRIMARY_KEY_LABEL: Message = ki18nc!("@label", "Primary key");

/// Longest argument text copied into the log.
const LOG_ARGUMENT: usize = 300;

/// What gpg-agent said about the prompt it is about to request.
#[derive(Default)]
pub struct Prompt {
    pub key: Option<String>,
    pub owner: Option<String>,
    pub description: String,
    pub title: Option<String>,
    /// `SETPROMPT` from gpg-agent: the field label it chose.
    field_label: Option<String>,
    /// `OPTION pinentry-user-data=...`: one-shot nonce from the KryptoPass
    /// process that launched `gpg`, forwarded to the app for verification.
    pub user_data: Option<String>,
    /// A caller label already verified for this prompt (or a retry of it).
    /// Cleared by `RESET` or by a new key/nonce, so it cannot outlive the
    /// operation it was verified for.
    trusted_label: Option<String>,
    /// gpg-agent set an error: the previous answer was wrong.
    pub retry: bool,
    /// gpg-agent wants the passphrase twice: a new one is being chosen.
    pub repeat: bool,
    pub external_cache: bool,
    /// gpg-agent chose the accept button text itself; it is kept.
    ok_from_agent: bool,
    /// A passphrase from the phone already answered a prompt on this connection.
    pub remote_passphrase_used: std::cell::Cell<bool>,
    pub last_command: String,
    last_argument: String,
}

impl Prompt {
    fn observe(&mut self, command: &Line) {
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

    fn summary(&self) -> String {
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
        self.trusted_label = None;
    }

    /// The command is over; per-prompt state starts clean for the next one.
    fn finish(&mut self) {
        if matches!(self.last_command.as_str(), "GETPIN" | "CONFIRM" | "MESSAGE") {
            self.retry = false;
            self.repeat = false;
        }
    }
}

pub fn run(
    agent_in: &mut impl BufRead,
    agent_out: &mut impl Write,
    fallback: &mut Fallback,
    events: &Receiver<Event>,
) -> io::Result<()> {
    let mut prompt = Prompt::default();
    log::write("waiting for the fallback greeting");
    for line in fallback.start(events)? {
        send(agent_out, &line)?;
        log::write(format_args!("pinentry> {}", describe(&line, false)));
    }
    let mut number = 0_u64;
    loop {
        let Some(command) = read_line(agent_in)? else {
            log::write("gpg-agent closed the connection");
            return Ok(());
        };
        prompt.observe(&command);
        log::write(format_args!("agent> {}", describe(&command, false)));
        // The nonce is for the app, not for the fallback: answer it here so it
        // is neither forwarded nor replayed when the fallback restarts.
        if is_user_data_option(&command) {
            send(agent_out, &Line::from_bytes(b"OK\n"))?;
            continue;
        }
        fallback.remember(&command);
        if matches!(
            prompt.last_command.as_str(),
            "GETPIN" | "CONFIRM" | "MESSAGE"
        ) {
            log::write(format_args!("prompt {}", prompt.summary()));
        }
        if prompt.is_question() {
            number += 1;
            question(
                &command,
                &mut prompt,
                number,
                agent_in,
                agent_out,
                fallback,
                events,
            )?;
            prompt.finish();
            continue;
        }
        fallback.ensure_running(events)?;
        fallback.write(command.bytes())?;
        relay(agent_in, agent_out, fallback, events, &prompt, &mut None)?;
        prompt.finish();
        if prompt.last_command == "BYE" {
            return Ok(());
        }
    }
}

/// A `CONFIRM` or `GETPIN`: the phone and the local dialog race, the first
/// answer wins and the other is withdrawn.
fn question(
    command: &Line,
    prompt: &mut Prompt,
    number: u64,
    agent_in: &mut impl BufRead,
    agent_out: &mut impl Write,
    fallback: &mut Fallback,
    events: &Receiver<Event>,
) -> io::Result<()> {
    // Identify before the approval request, because that one consumes the
    // one-shot nonce. A verified label is cached for retries of the same
    // prompt, until RESET or a different key/nonce arrives.
    let trusted =
        prompt.trusted_label.is_some() || (prompt.user_data.is_some() && remote::identify(prompt));
    if trusted && prompt.trusted_label.is_none() {
        // Same text the phone shows: only a vault unlock issues nonces.
        prompt.trusted_label = Some(kryptopass_approval::TRUSTED_UNLOCK.to_string());
    }
    let mut pending = remote::start(prompt, number, fallback.events());
    if let Some(asked) = pending.take() {
        match wait_remote(events, fallback, asked.number, QUICK_ANSWER) {
            Some(Ok(decision)) => {
                if remote::reply(asked.kind, decision, prompt, agent_out)? {
                    return Ok(());
                }
            }
            Some(Err(error)) => log::write(format_args!("remote: failed ({error})")),
            None => pending = Some(asked),
        }
    }
    fallback.ensure_running(events)?;
    let hinted = pending.is_some();
    if hinted {
        log::write("remote: the phone may answer; local dialog opens too");
    }
    // The backend inspects the owner for the phone request; the pinentry is a
    // separate process, so it inspects it again to describe the local dialog.
    // Who asks and what for comes first; for the vault, the request itself.
    let context = if trusted {
        None
    } else {
        prompt
            .owner
            .as_deref()
            .and_then(kryptopass_approval::caller::inspect_owner)
    };
    let purpose = match (&context, trusted) {
        (_, true) => Purpose::Vault,
        (Some(context), false) => Purpose::Caller(context.action),
        (None, false) => Purpose::Unknown,
    };
    let caller_summary = if trusted {
        prompt.trusted_label.clone()
    } else {
        context
            .as_ref()
            .map(|context| context.message().to_string())
    };
    // The title names the action; gpg-agent's own title is put back after.
    let title = match purpose.title() {
        Some(title) => kryptopass_approval::escape(&title.to_string()),
        None => prompt
            .title
            .clone()
            .unwrap_or_else(|| FALLBACK_TITLE.to_owned()),
    };
    let title_modified = prompt.title.as_deref() != Some(title.as_str());
    if title_modified {
        set_title(fallback, events, &title)?;
    }
    let hint = hinted.then(|| kryptopass_approval::escape(&format!("{PHONE_ICON} {PHONE_HINT}")));
    let mut description_modified = false;
    let summarized = summarized_description(
        &prompt.description,
        caller_summary.as_deref(),
        hint.as_deref(),
    );
    let is_key_passphrase = summarized.is_some();
    let description = summarized.or_else(|| {
        augmented_description(
            &prompt.description,
            caller_summary.as_deref(),
            hint.as_deref(),
        )
    });
    if let Some(description) = description {
        set_description(fallback, events, &description)?;
        description_modified = true;
    }
    let asks_passphrase = prompt.last_command == "GETPIN";
    // The verb of the action on the accept button, unless gpg-agent named it.
    let ok_modified = asks_passphrase && !prompt.ok_from_agent;
    if ok_modified {
        let label = if prompt.repeat {
            OK_BUTTON
        } else {
            purpose.accept_button()
        };
        set_ok(fallback, events, &label.to_string())?;
    }
    // A key's passphrase, never a card PIN or a new passphrase.
    let label_modified = asks_passphrase
        && is_key_passphrase
        && !prompt.repeat
        && !prompt
            .field_label
            .as_deref()
            .is_some_and(|label| label.contains("PIN"));
    if label_modified {
        let label = kryptopass_approval::escape(&PASSPHRASE_LABEL.to_string());
        set_field_label(fallback, events, &label)?;
    }
    fallback.write(command.bytes())?;
    relay(agent_in, agent_out, fallback, events, prompt, &mut pending)?;
    if !fallback.is_running() {
        return Ok(());
    }
    if ok_modified {
        set_ok(fallback, events, &OK_BUTTON.to_string())?;
    }
    if label_modified {
        let label = prompt.field_label.clone().unwrap_or_default();
        set_field_label(fallback, events, &label)?;
    }
    if description_modified {
        set_description(fallback, events, &prompt.description)?;
    }
    if title_modified {
        let title = prompt.title.clone().unwrap_or_default();
        set_title(fallback, events, &title)?;
    }
    Ok(())
}

/// Assuan limits one `SETDESC <text>\\n` command to 980 bytes.
const MAX_SETDESC_COMMAND: usize = 980;
/// Room left for the description inside that command.
const MAX_SETDESC_TEXT: usize = MAX_SETDESC_COMMAND - "SETDESC ".len() - 1;

/// Builds the local dialog description with the caller summary and, when the
/// phone may answer, the hint. Returns `None` when there is nothing to add or
/// when even the truncated description would not fit.
/// `hint` is already an Assuan-escaped text, or `None` when the phone cannot answer.
fn augmented_description(
    description: &str,
    caller: Option<&str>,
    hint: Option<&str>,
) -> Option<String> {
    let cleaned = without_empty_comment(description);
    let description = trim_trailing_breaks(&cleaned);
    let escaped_caller = caller
        .map(kryptopass_approval::escape)
        .filter(|text| !text.is_empty());
    if escaped_caller.is_none() && hint.is_none() {
        return None;
    }

    if let Some(caller) = escaped_caller.as_deref() {
        // Who asks comes first; gpg-agent's own text follows.
        let augmented = join_parts(&[caller, description, hint.unwrap_or("")]);
        if augmented.len() <= MAX_SETDESC_TEXT {
            return Some(augmented);
        }
    }

    if let Some(hint) = hint {
        let without_caller = join_parts(&[description, hint]);
        if without_caller.len() <= MAX_SETDESC_TEXT {
            return Some(without_caller);
        }

        // Truncate the original description without splitting an Assuan %XX
        // escape, leaving room for the separator and the hint.
        let separator = "%0A%0A";
        let budget = MAX_SETDESC_TEXT
            .saturating_sub(hint.len())
            .saturating_sub(separator.len());
        let truncated = trim_trailing_breaks(truncate_without_escape(description, budget));
        let text = join_parts(&[truncated, hint]);
        return (text.len() <= MAX_SETDESC_TEXT).then_some(text);
    }

    None
}

/// gpg-agent's text without the line `()` it writes for an SSH key that has
/// no comment.
fn without_empty_comment(description: &str) -> String {
    description
        .split("%0A")
        .filter(|line| line.trim() != "()")
        .collect::<Vec<_>>()
        .join("%0A")
}

/// Joins non-empty Assuan fragments with exactly one blank line, so a
/// description that already ends in `%0A` does not leave a hole in the dialog.
fn join_parts(parts: &[&str]) -> String {
    let mut joined = String::new();
    for part in parts.iter().filter(|part| !part.is_empty()) {
        if !joined.is_empty() {
            joined.push_str("%0A%0A");
        }
        joined.push_str(part);
    }
    joined
}

/// Removes trailing Assuan line breaks (`%0A`/`%0D`, either hex case).
fn trim_trailing_breaks(mut text: &str) -> &str {
    loop {
        let stripped = text
            .strip_suffix("%0A")
            .or_else(|| text.strip_suffix("%0a"))
            .or_else(|| text.strip_suffix("%0D"))
            .or_else(|| text.strip_suffix("%0d"));
        match stripped {
            Some(rest) => text = rest,
            None => return text,
        }
    }
}

/// Truncates at a UTF-8 boundary and backs off a trailing partial `%XX`.
fn truncate_without_escape(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let bytes = text.as_bytes();
    if end >= 1 && bytes[end - 1] == b'%' {
        end -= 1;
    } else if end >= 2 && bytes[end - 2] == b'%' && bytes[end - 1].is_ascii_hexdigit() {
        end -= 2;
    }
    &text[..end]
}

/// Waits up to `timeout` for the answer to remote request `number`.
fn wait_remote(
    events: &Receiver<Event>,
    fallback: &mut Fallback,
    number: u64,
    timeout: Duration,
) -> Option<io::Result<kryptopass_approval::Decision>> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        match events.recv_timeout(left) {
            Ok(Event::Remote(answered, result)) if answered == number => return Some(result),
            Ok(Event::Closed(generation)) if generation == fallback.generation() => {
                fallback.closed()
            }
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => return None,
            Err(RecvTimeoutError::Disconnected) => {
                return Some(Err(io::ErrorKind::BrokenPipe.into()));
            }
        }
    }
}

/// Sends a description to the fallback only, swallowing its reply.
fn set_description(
    fallback: &mut Fallback,
    events: &Receiver<Event>,
    description: &str,
) -> io::Result<()> {
    fallback.write(format!("SETDESC {description}\n").as_bytes())?;
    fallback.read_reply(events)?;
    Ok(())
}

/// The local dialog text when gpg-agent described a key: who asks, the phone
/// hint, then the key in short lines. `None` when the key parts are not found
/// or the text would not fit, so the caller keeps gpg-agent's sentence.
fn summarized_description(
    description: &str,
    caller: Option<&str>,
    hint: Option<&str>,
) -> Option<String> {
    let summary = crate::key_summary::parse(description)?;
    let caller = caller.map(kryptopass_approval::escape).unwrap_or_default();
    // A user ID the first line already names is not repeated.
    let names_user = !caller.is_empty()
        && caller
            .to_lowercase()
            .contains(&summary.user_id().to_lowercase());
    let key = summary.render(
        kryptopass_i18n::format_date,
        &KEY_ID_LABEL.to_string(),
        &PRIMARY_KEY_LABEL.to_string(),
        !names_user,
    );
    // Who asks, the key, then the phone as the other way to answer.
    let text = join_parts(&[&caller, &key, hint.unwrap_or("")]);
    (text.len() <= MAX_SETDESC_TEXT).then_some(text)
}

/// Sends the field label to the fallback only; an empty one clears it.
fn set_field_label(
    fallback: &mut Fallback,
    events: &Receiver<Event>,
    label: &str,
) -> io::Result<()> {
    if label.is_empty() {
        fallback.write(b"SETPROMPT\n")?;
    } else {
        fallback.write(format!("SETPROMPT {label}\n").as_bytes())?;
    }
    fallback.read_reply(events)?;
    Ok(())
}

/// Sends the accept button text to the fallback only, swallowing its reply.
fn set_ok(fallback: &mut Fallback, events: &Receiver<Event>, label: &str) -> io::Result<()> {
    let label = kryptopass_approval::escape(label);
    fallback.write(format!("SETOK {label}\n").as_bytes())?;
    fallback.read_reply(events)?;
    Ok(())
}

/// Sends a window title to the fallback only; an empty title clears it.
fn set_title(fallback: &mut Fallback, events: &Receiver<Event>, title: &str) -> io::Result<()> {
    if title.is_empty() {
        fallback.write(b"SETTITLE\n")?;
    } else {
        fallback.write(format!("SETTITLE {title}\n").as_bytes())?;
    }
    fallback.read_reply(events)?;
    Ok(())
}

/// Copies the fallback's reply to gpg-agent until `OK` or `ERR`, passing any
/// `INQUIRE` exchange through. If the phone answers first, its answer goes to
/// gpg-agent instead and the dialog is closed.
fn relay(
    agent_in: &mut impl BufRead,
    agent_out: &mut impl Write,
    fallback: &mut Fallback,
    events: &Receiver<Event>,
    prompt: &Prompt,
    pending: &mut Option<Remote>,
) -> io::Result<()> {
    let public_data = prompt.last_command == "GETINFO";
    loop {
        let event = events
            .recv()
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        match event {
            Event::Line(generation, reply) if generation == fallback.generation() => {
                send(agent_out, &reply)?;
                log::write(format_args!("pinentry> {}", describe(&reply, public_data)));
                match classify(&reply) {
                    Reply::Final => {
                        if let Some(asked) = pending.take() {
                            log::write("remote: answered locally first; withdrawing");
                            asked.cancel();
                        }
                        return Ok(());
                    }
                    Reply::Inquire => relay_inquiry(agent_in, fallback)?,
                    Reply::Data | Reply::Other => {}
                }
            }
            Event::Closed(generation) if generation == fallback.generation() => {
                fallback.closed();
                log::write("the fallback pinentry exited in the middle of a command");
                if let Some(asked) = pending.take() {
                    asked.cancel();
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Event::Remote(number, result)
                if pending.as_ref().is_some_and(|asked| asked.number == number) =>
            {
                let Some(asked) = pending.take() else {
                    continue;
                };
                match result {
                    Ok(decision) => {
                        if remote::reply(asked.kind, decision, prompt, agent_out)? {
                            fallback.kill();
                            return Ok(());
                        }
                    }
                    Err(error) => log::write(format_args!("remote: failed ({error})")),
                }
                log::write("remote: no answer from the phone; the local dialog stays");
            }
            _ => {}
        }
    }
}

/// gpg-agent answers an `INQUIRE` with `D` lines and `END`, or with `CAN`.
fn relay_inquiry(agent_in: &mut impl BufRead, fallback: &mut Fallback) -> io::Result<()> {
    loop {
        let Some(answer) = read_line(agent_in)? else {
            log::write("gpg-agent closed the connection during an inquiry");
            return Err(io::ErrorKind::UnexpectedEof.into());
        };
        fallback.write(answer.bytes())?;
        log::write(format_args!("agent> {}", describe(&answer, false)));
        if matches!(answer.keyword().as_str(), "END" | "CAN") {
            return Ok(());
        }
    }
}

fn send(out: &mut impl Write, line: &Line) -> io::Result<()> {
    out.write_all(line.bytes())?;
    out.flush()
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

fn is_user_data_option(command: &Line) -> bool {
    command.keyword() == "OPTION" && is_user_data_argument(command.argument())
}

/// A loggable form of a line. Data lines and inquiry arguments can hold a
/// passphrase (`D <pin>`, `INQUIRE QUALITY <pin>`), so only their length shows.
fn describe(line: &Line, public_data: bool) -> String {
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{
        MAX_SETDESC_TEXT, PHONE_HINT, Prompt, augmented_description, describe, is_user_data_option,
        truncate_without_escape,
    };
    use crate::assuan::Line;

    #[test]
    fn option_user_data_is_captured_and_redacted() {
        let mut prompt = Prompt::default();
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=feedface\n"));
        assert_eq!(prompt.user_data.as_deref(), Some("feedface"));
        let line = Line::from_bytes(b"OPTION pinentry-user-data=feedface\n");
        let described = describe(&line, false);
        assert_eq!(described, "OPTION pinentry-user-data=<hidden>");
        assert!(!described.contains("feedface"));
    }

    #[test]
    fn empty_user_data_clears_the_token() {
        let mut prompt = Prompt::default();
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=feedface\n"));
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=\n"));
        assert_eq!(prompt.user_data, None);
    }

    #[test]
    fn reset_clears_prompt_state() {
        let mut prompt = Prompt::default();
        prompt.observe(&Line::from_bytes(
            b"SETKEYINFO n/0123456789abcdef0123456789abcdef01234567\n",
        ));
        prompt.observe(&Line::from_bytes(b"SETDESC Hola\n"));
        prompt.observe(&Line::from_bytes(b"SETTITLE Titulo\n"));
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=feedface\n"));
        prompt.observe(&Line::from_bytes(b"SETERROR mala\n"));
        prompt.trusted_label = Some("KryptoPass".to_owned());
        prompt.observe(&Line::from_bytes(b"RESET\n"));
        assert!(prompt.key.is_none());
        assert!(prompt.owner.is_none());
        assert!(prompt.description.is_empty());
        assert!(prompt.title.is_none());
        assert!(prompt.user_data.is_none());
        assert!(!prompt.retry);
        assert!(prompt.trusted_label.is_none());
    }

    #[test]
    fn changing_the_nonce_invalidates_the_verified_label() {
        let mut prompt = Prompt::default();
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=uno\n"));
        prompt.trusted_label = Some("KryptoPass".to_owned());
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=dos\n"));
        assert!(prompt.trusted_label.is_none());
    }

    #[test]
    fn same_nonce_keeps_the_verified_label() {
        let mut prompt = Prompt::default();
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=uno\n"));
        prompt.trusted_label = Some("KryptoPass".to_owned());
        prompt.observe(&Line::from_bytes(b"OPTION pinentry-user-data=uno\n"));
        assert_eq!(prompt.trusted_label.as_deref(), Some("KryptoPass"));
    }

    #[test]
    fn user_data_option_is_recognized_case_insensitively() {
        let option = Line::from_bytes(b"OPTION PinEntry-User-Data=feedface\n");
        assert!(is_user_data_option(&option));
        assert_eq!(
            describe(&option, false),
            "OPTION pinentry-user-data=<hidden>"
        );
        let clear = Line::from_bytes(b"option pinentry-user-data\n");
        assert!(is_user_data_option(&clear));
    }

    #[test]
    fn caller_summary_fits_without_hint() {
        let text = augmented_description("Firmar", Some("Git quiere firmar datos"), None)
            .expect("caller fits");
        assert_eq!(text, "Firmar%0A%0AGit quiere firmar datos");
        assert!(text.len() <= MAX_SETDESC_TEXT);
    }

    #[test]
    fn empty_description_has_no_leading_separator() {
        let text = augmented_description("", Some("Git"), None).expect("caller fits");
        assert_eq!(text, "Git");
    }

    #[test]
    fn hint_is_appended_only_when_requested() {
        let hinted =
            augmented_description("Firmar", Some("Git"), Some(PHONE_HINT.text())).expect("fits");
        assert_eq!(hinted, format!("Firmar%0A%0AGit%0A%0A{PHONE_HINT}"));
        let plain = augmented_description("Firmar", Some("Git"), None).expect("fits");
        assert!(!plain.contains("phone"));
    }

    #[test]
    fn trailing_breaks_do_not_leave_a_hole() {
        for description in ["Firmar%0A", "Firmar%0A%0A", "Firmar%0D%0A"] {
            let text = augmented_description(description, Some("Git"), None).expect("fits");
            assert_eq!(text, "Firmar%0A%0AGit", "{description}");
        }
    }

    #[test]
    fn hint_gets_exactly_one_separator() {
        let text =
            augmented_description("Firmar%0A", Some("Git"), Some(PHONE_HINT.text())).expect("fits");
        assert_eq!(text, format!("Firmar%0A%0AGit%0A%0A{PHONE_HINT}"));
    }

    #[test]
    fn caller_is_dropped_before_the_hint() {
        let description = "d".repeat(MAX_SETDESC_TEXT - "%0A%0A".len() - PHONE_HINT.text().len());
        let text = augmented_description(&description, Some("Git"), Some(PHONE_HINT.text()))
            .expect("hint fits");
        assert_eq!(text, format!("{description}%0A%0A{PHONE_HINT}"));
        assert!(!text.contains("Git"));
    }

    #[test]
    fn nothing_changes_without_caller_or_hint() {
        assert_eq!(augmented_description("Firmar", None, None), None);
        assert_eq!(augmented_description("Firmar", Some(""), None), None);
    }

    #[test]
    fn oversized_description_truncates_without_splitting_escapes() {
        let description = format!("{}%41", "d".repeat(MAX_SETDESC_TEXT));
        let text = augmented_description(&description, None, Some(PHONE_HINT.text()))
            .expect("truncated hint fits");
        assert!(text.len() <= MAX_SETDESC_TEXT);
        assert!(text.ends_with(PHONE_HINT.text()));
        let prefix = text
            .strip_suffix(&format!("%0A%0A{PHONE_HINT}"))
            .expect("hint suffix");
        assert!(!prefix.ends_with('%'));
    }

    #[test]
    fn truncate_keeps_utf8_boundaries() {
        assert_eq!(truncate_without_escape("aé", 2), "a");
        assert_eq!(truncate_without_escape("aé", 3), "aé");
    }
}
