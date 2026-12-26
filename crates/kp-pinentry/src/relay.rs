//! Forwarding between gpg-agent and the fallback pinentry, and waiting for the
//! remote answer.

use std::io::{self, BufRead, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use kryptopass_approval::Decision;

use crate::assuan::{Line, Reply, classify, read_line};
use crate::fallback::{Event, Fallback};
use crate::log;
use crate::prompt::{Prompt, describe};
use crate::remote::{self, Remote};
use crate::strength;

/// Waits up to `timeout` for the answer to remote request `number`.
pub(crate) fn wait_remote(
    events: &Receiver<Event>,
    fallback: &mut Fallback,
    number: u64,
    timeout: Duration,
) -> Option<io::Result<Decision>> {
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

/// Copies the fallback's reply to gpg-agent until `OK` or `ERR`, passing any
/// `INQUIRE` exchange through. If the phone answers first, its answer goes to
/// gpg-agent instead and the dialog is closed.
///
/// Returns whether the command succeeded, whoever answered.
pub(crate) fn relay(
    agent_in: &mut impl BufRead,
    agent_out: &mut impl Write,
    fallback: &mut Fallback,
    events: &Receiver<Event>,
    prompt: &Prompt,
    pending: &mut Option<Remote>,
) -> io::Result<bool> {
    let public_data = prompt.last_command == "GETINFO";
    loop {
        let event = events
            .recv()
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        match event {
            Event::Line(generation, reply) if generation == fallback.generation() => {
                // The bar this program added is filled here: the passphrase goes
                // nowhere else while it is being typed.
                if let Some(typed) = quality_inquiry(&reply)
                    && !prompt.bar_from_agent
                {
                    let value = strength::bar_value(typed);
                    fallback.write(format!("D {value}\nEND\n").as_bytes())?;
                    continue;
                }
                send(agent_out, &reply)?;
                log::write(format_args!("pinentry> {}", describe(&reply, public_data)));
                match classify(&reply) {
                    Reply::Final => {
                        if let Some(asked) = pending.take() {
                            log::write("remote: answered locally first; withdrawing");
                            asked.cancel();
                        }
                        return Ok(reply.keyword() == "OK");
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
                        let accepted =
                            matches!(decision, Decision::Approved | Decision::Passphrase(_));
                        if remote::reply(asked.kind, decision, prompt, agent_out)? {
                            fallback.kill();
                            return Ok(accepted);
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

/// The passphrase typed so far, escaped, in `INQUIRE QUALITY <text>`.
fn quality_inquiry(reply: &Line) -> Option<&[u8]> {
    (reply.keyword() == "INQUIRE")
        .then(|| reply.argument().strip_prefix(b"QUALITY"))
        .flatten()
        .map(|typed| typed.strip_prefix(b" ").unwrap_or(typed))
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

pub(crate) fn send(out: &mut impl Write, line: &Line) -> io::Result<()> {
    out.write_all(line.bytes())?;
    out.flush()
}
