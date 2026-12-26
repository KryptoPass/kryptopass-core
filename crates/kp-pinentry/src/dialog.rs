//! The local dialog around gpg-agent's prompt: who asks and what for, the key
//! summary, the phone hint, and the accept button and field label.

use std::io;
use std::sync::mpsc::Receiver;

use kryptopass_i18n::{Message, ki18nc};

use crate::fallback::{Event, Fallback};
use crate::guidance::{self, NewPassphrase};
use crate::prompt::Prompt;
use crate::purpose::{FALLBACK_TITLE, Purpose};

/// Added to the local dialog while the phone can also answer. Joined to the
/// other parts with a single blank line, so it carries no leading separator.
/// English source; translated with the app's catalog where it is shown.
pub(crate) const PHONE_HINT: Message = ki18nc!("@info", "You can also answer on your phone.");

/// Shown before the phone hint, as its icon.
const PHONE_ICON: &str = "📱";
/// Field label while a key's passphrase is asked for (gpg-agent's own reads
/// "Passphrase:" in some languages without the article).
const PASSPHRASE_LABEL: Message = ki18nc!("@label:textbox", "Passphrase:");
/// Under the second field when both texts differ.
const REPEAT_ERROR: Message = ki18nc!("@info", "The passphrases do not match");
/// Label and tooltip of the bar under a new passphrase.
const STRENGTH: Message = ki18nc!("@label passphrase strength bar", "Strength:");
const STRENGTH_TIP: Message = ki18nc!("@info:tooltip", "Grows with each different word you add.");
/// Accept button put back after a prompt.
const OK_BUTTON: Message = ki18nc!("@action:button", "OK");
/// Labels of the key IDs, grouped in fours.
const KEY_ID_LABEL: Message = ki18nc!("@label", "Key ID");
const PRIMARY_KEY_LABEL: Message = ki18nc!("@label", "Primary key");

/// Assuan limits one `SETDESC <text>\\n` command to 980 bytes.
const MAX_SETDESC_COMMAND: usize = 980;
/// Room left for the description inside that command.
pub(crate) const MAX_SETDESC_TEXT: usize = MAX_SETDESC_COMMAND - "SETDESC ".len() - 1;

/// A line break that ends the text leaves an empty line under it.
const BLANK_LINE: &str = "%0A";

/// Which dialog changes were applied, so they can be put back after the prompt.
pub(crate) struct DialogPlan {
    title_modified: bool,
    description_modified: bool,
    ok_modified: bool,
    label_modified: bool,
}

impl DialogPlan {
    /// Applies who asks, the key summary, the phone hint and the verb of the
    /// action before the prompt command reaches the fallback.
    pub(crate) fn apply(
        fallback: &mut Fallback,
        events: &Receiver<Event>,
        prompt: &Prompt,
        requester: &Requester,
        hinted: bool,
    ) -> io::Result<Self> {
        let purpose = requester.purpose;
        let caller_summary = requester.summary.as_deref();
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
        let hint =
            hinted.then(|| kryptopass_approval::escape(&format!("{PHONE_ICON} {PHONE_HINT}")));
        let mut description_modified = false;
        let summarized =
            summarized_description(&prompt.description, caller_summary, hint.as_deref());
        let is_key_passphrase = summarized.is_some();
        // For a new passphrase, KryptoPass explains it instead of gpg-agent.
        let is_guided = requester.new_passphrase.is_some();
        let description = requester
            .new_passphrase
            .as_ref()
            .map(guided_description)
            .or(summarized)
            .or_else(|| {
                augmented_description(&prompt.description, caller_summary, hint.as_deref())
            });
        if let Some(mut description) = description {
            // Pinentry leaves no room between the text and the first field.
            if prompt.last_command == "GETPIN"
                && description.len() + BLANK_LINE.len() <= MAX_SETDESC_TEXT
            {
                description.push_str(BLANK_LINE);
            }
            set_description(fallback, events, &description)?;
            description_modified = true;
        }
        let asks_passphrase = prompt.last_command == "GETPIN";
        // The verb of the action on the accept button, unless gpg-agent named it.
        let ok_modified = asks_passphrase && !prompt.ok_from_agent;
        if ok_modified {
            let label = if let Some(guided) = &requester.new_passphrase {
                guided.accept_button.clone()
            } else if prompt.repeat {
                OK_BUTTON
            } else {
                purpose.accept_button()
            };
            set_ok(fallback, events, &label.to_string())?;
        }
        // A key's passphrase, never a card PIN.
        let label_modified = asks_passphrase
            && (is_guided || (is_key_passphrase && !prompt.repeat))
            && !prompt
                .field_label
                .as_deref()
                .is_some_and(|label| label.contains("PIN"));
        if label_modified {
            let label = kryptopass_approval::escape(&PASSPHRASE_LABEL.to_string());
            set_field_label(fallback, events, &label)?;
        }
        // Pinentry only uses these while a passphrase is typed twice.
        if is_guided {
            for (setting, text) in [
                ("SETREPEATERROR", REPEAT_ERROR),
                ("SETQUALITYBAR", STRENGTH),
                ("SETQUALITYBAR_TT", STRENGTH_TIP),
            ] {
                set_text(fallback, events, setting, &text.to_string())?;
            }
        }
        Ok(Self {
            title_modified,
            description_modified,
            ok_modified,
            label_modified,
        })
    }

    /// Puts gpg-agent's own texts back after the prompt.
    pub(crate) fn restore(
        self,
        fallback: &mut Fallback,
        events: &Receiver<Event>,
        prompt: &Prompt,
    ) -> io::Result<()> {
        if !fallback.is_running() {
            return Ok(());
        }
        if self.ok_modified {
            set_ok(fallback, events, &OK_BUTTON.to_string())?;
        }
        if self.label_modified {
            let label = prompt.field_label.clone().unwrap_or_default();
            set_field_label(fallback, events, &label)?;
        }
        if self.description_modified {
            set_description(fallback, events, &prompt.description)?;
        }
        if self.title_modified {
            let title = prompt.title.clone().unwrap_or_default();
            set_title(fallback, events, &title)?;
        }
        Ok(())
    }
}

/// Who asks, what for, and what to tell the person about it.
pub(crate) struct Requester {
    pub(crate) purpose: Purpose,
    /// The first line of the dialog.
    summary: Option<String>,
    /// Replaces gpg-agent's text while a new passphrase is chosen.
    new_passphrase: Option<NewPassphrase>,
}

/// Who asks and what for: for a verified KryptoPass unlock, the request
/// itself; otherwise the inspected calling process.
pub(crate) fn requester(prompt: &Prompt, trusted: bool) -> Requester {
    // The backend inspects the owner for the phone request; the pinentry is a
    // separate process, so it inspects it again to describe the local dialog.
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
    let summary = if trusted {
        prompt.trusted_label.clone()
    } else {
        context
            .as_ref()
            .map(|context| guidance::existing_passphrase(context).to_string())
    };
    let new_passphrase = context
        .as_ref()
        .filter(|_| prompt.repeat && prompt.last_command == "GETPIN")
        .and_then(guidance::new_passphrase);
    Requester {
        purpose,
        summary,
        new_passphrase,
    }
}

/// Builds the local dialog description with the caller summary and, when the
/// phone may answer, the hint. Returns `None` when there is nothing to add or
/// when even the truncated description would not fit.
/// `hint` is already an Assuan-escaped text, or `None` when the phone cannot answer.
pub(crate) fn augmented_description(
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
pub(crate) fn truncate_without_escape(text: &str, max_bytes: usize) -> &str {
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

/// The heading and the advice for a new passphrase, Assuan-escaped.
fn guided_description(guided: &NewPassphrase) -> String {
    let mut parts = vec![kryptopass_approval::escape(&guided.heading.to_string())];
    parts.extend(guidance::ADVICE.iter().map(|group| {
        group
            .iter()
            .map(|line| kryptopass_approval::escape(&line.to_string()))
            .collect::<Vec<_>>()
            .join("%0A")
    }));
    join_parts(&parts.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Sends one text setting to the fallback only, swallowing its reply. An older
/// pinentry may refuse it; the dialog works without it.
fn set_text(
    fallback: &mut Fallback,
    events: &Receiver<Event>,
    setting: &str,
    text: &str,
) -> io::Result<()> {
    let text = kryptopass_approval::escape(text);
    fallback.write(format!("{setting} {text}\n").as_bytes())?;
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
