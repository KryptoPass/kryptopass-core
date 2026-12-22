//! Relays gpg-agent ⇄ fallback pinentry one command at a time.
//!
//! Before a `CONFIRM` or `GETPIN` reaches the fallback, the running KryptoPass
//! gets the chance to answer it (see [`crate::remote`]). Anything it cannot
//! answer goes to the fallback, so the local dialog is always the last word.
//! The prompt state lives in [`crate::prompt`], the dialog texts in
//! [`crate::dialog`] and the line copying in [`crate::relay`]; this module
//! coordinates them.

use std::io::{self, BufRead, Write};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use kryptopass_approval::Decision;

use crate::assuan::{Line, read_line};
use crate::dialog::{self, DialogPlan};
use crate::fallback::{Event, Fallback};
use crate::prompt::{Prompt, describe, is_user_data_option};
use crate::relay::{self, send};
use crate::{log, remote};

/// How long the app gets to answer before the local dialog opens. An app
/// without a connected phone answers "unavailable" well within it.
const QUICK_ANSWER: Duration = Duration::from_millis(300);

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
        relay::relay(agent_in, agent_out, fallback, events, &prompt, &mut None)?;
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
        match relay::wait_remote(events, fallback, asked.number, QUICK_ANSWER) {
            Some(Ok(decision)) => {
                let passphrase = matches!(decision, Decision::Passphrase(_));
                if remote::reply(asked.kind, decision, prompt, agent_out)? {
                    if passphrase {
                        remote::entered(prompt);
                    }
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
    let (purpose, caller_summary) = dialog::requester(prompt, trusted);
    let plan = DialogPlan::apply(
        fallback,
        events,
        prompt,
        purpose,
        caller_summary.as_deref(),
        hinted,
    )?;
    fallback.write(command.bytes())?;
    if relay::relay(agent_in, agent_out, fallback, events, prompt, &mut pending)? {
        remote::entered(prompt);
    }
    plan.restore(fallback, events, prompt)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use crate::assuan::Line;
    use crate::dialog::{
        MAX_SETDESC_TEXT, PHONE_HINT, augmented_description, truncate_without_escape,
    };
    use crate::prompt::{Prompt, describe, is_user_data_option};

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
        assert_eq!(text, "Git quiere firmar datos%0A%0AFirmar");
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
        assert_eq!(hinted, format!("Git%0A%0AFirmar%0A%0A{PHONE_HINT}"));
        let plain = augmented_description("Firmar", Some("Git"), None).expect("fits");
        assert!(!plain.contains("phone"));
    }

    #[test]
    fn trailing_breaks_do_not_leave_a_hole() {
        for description in ["Firmar%0A", "Firmar%0A%0A", "Firmar%0D%0A"] {
            let text = augmented_description(description, Some("Git"), None).expect("fits");
            assert_eq!(text, "Git%0A%0AFirmar", "{description}");
        }
    }

    #[test]
    fn hint_gets_exactly_one_separator() {
        let text =
            augmented_description("Firmar%0A", Some("Git"), Some(PHONE_HINT.text())).expect("fits");
        assert_eq!(text, format!("Git%0A%0AFirmar%0A%0A{PHONE_HINT}"));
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
