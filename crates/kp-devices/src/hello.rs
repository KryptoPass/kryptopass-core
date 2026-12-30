//! The first exchange of an authenticated session: versions and capabilities.

use super::*;

/// Wire limit of `SessionHello.device_name`.
const MAX_DEVICE_NAME_BYTES: usize = 64;

/// What the remote end said in its hello.
pub(crate) struct RemoteHello {
    pub(crate) reconnect_port: u16,
    pub(crate) sync_version: u32,
    pub(crate) sync_rounds_version: u32,
    pub(crate) synthetic_key_transfer_version: u32,
    pub(crate) vault_keys_version: u32,
    pub(crate) approval_version: u32,
    pub(crate) icons_version: u32,
    pub(crate) key_transfer_unavailable_reason: u32,
    /// Cleaned for display, or `None` when it sent nothing usable.
    pub(crate) device_name: Option<String>,
}

/// Makes a peer-chosen name safe to show: no control or invisible formatting
/// characters (which could reorder or hide text), single spaces, and at most
/// [`MAX_DEVICE_NAME_BYTES`] cut on a character boundary.
pub(crate) fn display_device_name(raw: &str) -> Option<String> {
    let invisible = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
    };
    let mut name = String::new();
    for word in raw
        .split(|c: char| c.is_whitespace() || invisible(c))
        .filter(|word| !word.is_empty())
    {
        let extra = usize::from(!name.is_empty()) + word.len();
        if name.len() + extra > MAX_DEVICE_NAME_BYTES {
            let room =
                MAX_DEVICE_NAME_BYTES.saturating_sub(name.len() + usize::from(!name.is_empty()));
            let cut = word
                .char_indices()
                .map(|(index, c)| index + c.len_utf8())
                .take_while(|end| *end <= room)
                .last()
                .unwrap_or(0);
            if cut > 0 {
                if !name.is_empty() {
                    name.push(' ');
                }
                name.push_str(&word[..cut]);
            }
            break;
        }
        if !name.is_empty() {
            name.push(' ');
        }
        name.push_str(word);
    }
    (!name.is_empty()).then_some(name)
}

/// This computer's name as the user sees it: the pretty hostname KDE and
/// systemd show, else the hostname.
fn local_device_name() -> String {
    let pretty = std::fs::read_to_string("/etc/machine-info")
        .ok()
        .and_then(|info| {
            info.lines().find_map(|line| {
                line.strip_prefix("PRETTY_HOSTNAME=")
                    .map(|value| value.trim().trim_matches('"').to_owned())
            })
        });
    pretty
        .and_then(|name| display_device_name(&name))
        .or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .and_then(|name| display_device_name(&name))
        })
        .unwrap_or_default()
}

pub(crate) struct SessionHelloContext<'a> {
    pub(crate) local_device_id: DeviceId,
    pub(crate) options: SessionOptions,
    pub(crate) sync_version: u32,
    pub(crate) sync_rounds_version: u32,
    pub(crate) synthetic_key_transfer_version: u32,
    pub(crate) icons_version: u32,
    pub(crate) expected_peer: PublicIdentity,
    pub(crate) generation: u64,
    pub(crate) directory: &'a DeviceDirectory,
}

pub(crate) async fn exchange_session_hello<T: PeerTransport>(
    session: &mut EstablishedSession<T>,
    context: &SessionHelloContext<'_>,
    directory_changes: &mut watch::Receiver<Arc<DeviceDirectorySnapshot>>,
    commands: &mut mpsc::Receiver<SessionCommand>,
) -> Result<RemoteHello, SessionExit> {
    let hello_deadline = Instant::now() + SESSION_HELLO_TIMEOUT;
    if !context
        .directory
        .session_is_current(&context.expected_peer, context.generation)
    {
        return Err(SessionExit::Disconnected(
            context
                .directory
                .session_termination_reason(&context.expected_peer, context.generation)
                .unwrap_or(SessionCloseReason::TrustRevoked),
            true,
        ));
    }
    let hello = proto::SessionHello {
        session_version: ACTIVE_SESSION_VERSION,
        device_id: context.local_device_id.as_bytes().to_vec(),
        reconnect_port: u32::from(context.options.reconnect_port),
        synthetic_key_transfer_version: context.synthetic_key_transfer_version,
        sync_version: context.sync_version,
        sync_rounds_version: context.sync_rounds_version,
        vault_keys_version: VAULT_KEYS_VERSION,
        approval_version: approvals::APPROVAL_VERSION,
        fill_version: 0,
        icons_version: context.icons_version,
        key_transfer_unavailable_reason: 0,
        device_name: local_device_name(),
    };
    let send = session.send_message(proto::MessageType::SessionHello, &hello);
    tokio::select! {
        result = send => result.map_err(|error| SessionExit::Failed(classify_pairing_error(error)))?,
        command = commands.recv() => return Err(SessionExit::Disconnected(
            command.map_or(SessionCloseReason::AppClosing, |SessionCommand::Disconnect(reason)| reason),
            true,
        )),
        termination = wait_for_session_termination(context.directory, directory_changes, &context.expected_peer, context.generation) => {
            return Err(termination.map_or_else(
                SessionExit::Failed,
                |reason| SessionExit::Disconnected(reason, true),
            ));
        }
        () = sleep_until(hello_deadline) => return Err(SessionExit::Failed(SessionFailure::HelloTimeout)),
    }

    let receive = session.receive_message();
    let message = tokio::select! {
        result = receive => result.map_err(|error| SessionExit::Failed(classify_pairing_error(error)))?,
        command = commands.recv() => return Err(SessionExit::Disconnected(
            command.map_or(SessionCloseReason::AppClosing, |SessionCommand::Disconnect(reason)| reason),
            true,
        )),
        termination = wait_for_session_termination(context.directory, directory_changes, &context.expected_peer, context.generation) => {
            return Err(termination.map_or_else(
                SessionExit::Failed,
                |reason| SessionExit::Disconnected(reason, true),
            ));
        }
        () = sleep_until(hello_deadline) => return Err(SessionExit::Failed(SessionFailure::HelloTimeout)),
    };
    match (message.message_type, message.payload) {
        (proto::MessageType::SessionHello, MessagePayload::SessionHello(hello)) => {
            if hello.session_version != ACTIVE_SESSION_VERSION
                || hello.reconnect_port > u32::from(u16::MAX)
                || hello.device_id.as_slice() != context.expected_peer.device_id.as_bytes()
            {
                return Err(SessionExit::Failed(SessionFailure::HelloRejected));
            }
            let remote = RemoteHello {
                reconnect_port: hello.reconnect_port as u16,
                sync_version: hello.sync_version,
                sync_rounds_version: hello.sync_rounds_version,
                synthetic_key_transfer_version: hello.synthetic_key_transfer_version,
                vault_keys_version: hello.vault_keys_version,
                approval_version: hello.approval_version,
                icons_version: hello.icons_version,
                key_transfer_unavailable_reason: hello.key_transfer_unavailable_reason,
                device_name: display_device_name(&hello.device_name),
            };
            announce_route(session, context.options.internet_route.as_ref()).await?;
            Ok(remote)
        }
        (proto::MessageType::SessionClose, MessagePayload::SessionClose(close)) => {
            let Some(reason) = SessionCloseReason::from_wire(close.reason) else {
                return Err(SessionExit::Failed(SessionFailure::Protocol));
            };
            Err(SessionExit::Disconnected(reason, false))
        }
        _ => Err(SessionExit::Failed(SessionFailure::HelloRejected)),
    }
}

/// Sends this device's Internet room for the peer, if it hosts one. The peer
/// saves it, so a device paired on the LAN can later connect from outside.
async fn announce_route<T: PeerTransport>(
    session: &mut EstablishedSession<T>,
    route: Option<&AnnouncedRoute>,
) -> Result<(), SessionExit> {
    let Some(route) = route else {
        tracing::info!("No Internet route to announce for this peer");
        return Ok(());
    };
    let message = proto::RouteAnnouncement {
        relay_origin: route.relay_origin.clone(),
        room: route.room.to_vec(),
    };
    session
        .send_message(proto::MessageType::RouteAnnouncement, &message)
        .await
        .map_err(|error| SessionExit::Failed(classify_pairing_error(error)))?;
    tracing::info!("Internet route announced to the peer");
    Ok(())
}

async fn wait_for_session_termination(
    directory: &DeviceDirectory,
    directory_changes: &mut watch::Receiver<Arc<DeviceDirectorySnapshot>>,
    peer: &PublicIdentity,
    generation: u64,
) -> Result<SessionCloseReason, SessionFailure> {
    loop {
        directory_changes
            .changed()
            .await
            .map_err(|_| SessionFailure::Protocol)?;
        if let Some(reason) = directory.session_termination_reason(peer, generation) {
            return Ok(reason);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::{DeviceDirectory, display_device_name};
    use kryptopass_identity::DeviceIdentity;

    #[test]
    fn device_names_are_cleaned_for_display() {
        assert_eq!(
            display_device_name("  Pixel   8\n"),
            Some("Pixel 8".to_owned())
        );
        assert_eq!(display_device_name(""), None);
        assert_eq!(display_device_name(" \t\u{200B} "), None);
        // A right-to-left override could make "exe.txt" read as something else.
        assert_eq!(
            display_device_name("work\u{202E}pc\u{0007}"),
            Some("work pc".to_owned())
        );
        let long = display_device_name(&"é".repeat(40)).expect("kept");
        assert!(long.len() <= 64);
        assert_eq!(long, "é".repeat(32));
    }

    #[test]
    fn a_peer_name_belongs_to_its_identity_and_generation() {
        let local = DeviceIdentity::generate().expect("identity");
        let peer = DeviceIdentity::generate()
            .expect("identity")
            .public_identity();
        let directory = DeviceDirectory::new(local.device_id());
        directory.replace_trusted(vec![peer]).expect("trusted");
        let generation = directory.begin_session(&peer).expect("session");
        assert!(
            directory
                .set_peer_name_for_generation(&peer, generation + 1, Some("old".to_owned()))
                .is_err(),
            "a stale session does not name the device"
        );
        directory
            .set_peer_name_for_generation(&peer, generation, Some("Pixel 8".to_owned()))
            .expect("named");
        assert_eq!(
            directory
                .snapshot()
                .peer_names
                .get(&peer.device_id)
                .map(String::as_str),
            Some("Pixel 8")
        );
        directory.replace_trusted(vec![peer]).expect("same trust");
        assert!(
            directory
                .snapshot()
                .peer_names
                .contains_key(&peer.device_id)
        );
        directory.replace_trusted(Vec::new()).expect("removed");
        assert!(
            directory.snapshot().peer_names.is_empty(),
            "removing trust forgets the name"
        );
    }
}
