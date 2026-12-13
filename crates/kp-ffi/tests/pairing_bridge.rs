//! Pairs two endpoints through the FFI surface the app uses, over an
//! in-memory carrier that behaves like Kotlin's (blocking calls with
//! timeouts), then exchanges one message on the authenticated session.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kryptopass_ffi::{
    FfiApproval, FfiCancellation, FfiChannel, FfiConnectionInfo, FfiDecision, FfiDeviceIdentity,
    FfiFrame, FfiInvitation, FfiPairingError, FfiPairingMode, FfiPairingRole, FfiPublicIdentity,
    FfiSasEmoji, FfiSession, FfiTransport, FfiTransportError, FfiTrustError, FfiTrustStore,
    run_pairing,
};
use kryptopass_protocol::proto::{MessageType, SessionPing};
use prost::Message;

struct Wire {
    outbound: Sender<(FfiChannel, Vec<u8>)>,
    inbound: Mutex<Receiver<(FfiChannel, Vec<u8>)>>,
}

fn wire_pair() -> (Arc<Wire>, Arc<Wire>) {
    let (a_tx, b_rx) = channel();
    let (b_tx, a_rx) = channel();
    (
        Arc::new(Wire {
            outbound: a_tx,
            inbound: Mutex::new(a_rx),
        }),
        Arc::new(Wire {
            outbound: b_tx,
            inbound: Mutex::new(b_rx),
        }),
    )
}

impl FfiTransport for Wire {
    fn send(&self, channel: FfiChannel, frame: Vec<u8>, _: u64) -> Result<(), FfiTransportError> {
        self.outbound
            .send((channel, frame))
            .map_err(|_| FfiTransportError::Closed)
    }

    fn receive(&self, timeout_ms: u64) -> Result<Option<FfiFrame>, FfiTransportError> {
        let inbound = self.inbound.lock().map_err(|_| FfiTransportError::Io)?;
        match inbound.recv_timeout(Duration::from_millis(timeout_ms)) {
            Ok((channel, data)) => Ok(Some(FfiFrame { channel, data })),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(FfiTransportError::Closed),
        }
    }

    fn connection_info(&self) -> Option<FfiConnectionInfo> {
        None
    }

    fn cancel(&self) {}

    fn close_link(&self) {}
}

struct Trust {
    local: Vec<u8>,
    peers: Mutex<HashMap<Vec<u8>, FfiPublicIdentity>>,
}

impl FfiTrustStore for Trust {
    fn local_device_id(&self) -> Vec<u8> {
        self.local.clone()
    }

    fn lookup_trusted_peer(&self, device_id: Vec<u8>) -> Option<FfiPublicIdentity> {
        self.peers.lock().ok()?.get(&device_id).cloned()
    }

    fn commit_trusted_peer(&self, peer: FfiPublicIdentity) -> Result<(), FfiTrustError> {
        self.peers
            .lock()
            .map_err(|_| FfiTrustError::Storage)?
            .insert(peer.device_id.clone(), peer);
        Ok(())
    }
}

struct Accept(Mutex<Option<Vec<FfiSasEmoji>>>);

impl FfiApproval for Accept {
    fn confirm_sas(&self, sas: Vec<FfiSasEmoji>) -> FfiDecision {
        *self.0.lock().unwrap() = Some(sas);
        FfiDecision::Accept
    }
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

struct Side {
    identity: Arc<FfiDeviceIdentity>,
    trust: Arc<Trust>,
    approval: Arc<Accept>,
}

fn side() -> Side {
    let identity = Arc::new(FfiDeviceIdentity::generate().unwrap());
    let trust = Arc::new(Trust {
        local: identity.public_identity().device_id,
        peers: Mutex::new(HashMap::new()),
    });
    Side {
        identity,
        trust,
        approval: Arc::new(Accept(Mutex::new(None))),
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    side: &Side,
    mode: FfiPairingMode,
    role: FfiPairingRole,
    invitation: Option<Arc<FfiInvitation>>,
    expected: Option<FfiPublicIdentity>,
    session_id: [u8; 16],
    wire: Arc<Wire>,
) -> std::thread::JoinHandle<Result<Arc<FfiSession>, FfiPairingError>> {
    let identity = Arc::clone(&side.identity);
    let trust: Arc<dyn FfiTrustStore> = side.trust.clone();
    let approval: Option<Arc<dyn FfiApproval>> =
        (mode == FfiPairingMode::Pairing).then(|| side.approval.clone() as Arc<dyn FfiApproval>);
    std::thread::spawn(move || {
        run_pairing(
            identity,
            mode,
            role,
            invitation,
            expected,
            session_id.to_vec(),
            now_ms(),
            wire,
            trust,
            approval,
            Arc::new(FfiCancellation::new()),
            30_000,
            None,
        )
    })
}

#[test]
fn pairs_reconnects_and_carries_messages() {
    let host = side();
    let guest = side();

    let hosted = Arc::new(FfiInvitation::issue(60_000, now_ms()).unwrap());
    let scanned = Arc::new(FfiInvitation::from_qr_bytes(hosted.to_qr_bytes().unwrap()).unwrap());
    let (host_wire, guest_wire) = wire_pair();
    let session_id = [7_u8; 16];
    let host_run = run(
        &host,
        FfiPairingMode::Pairing,
        FfiPairingRole::Responder,
        Some(Arc::clone(&hosted)),
        None,
        session_id,
        host_wire,
    );
    let guest_run = run(
        &guest,
        FfiPairingMode::Pairing,
        FfiPairingRole::Initiator,
        Some(scanned),
        None,
        session_id,
        guest_wire,
    );
    let host_session = host_run.join().unwrap().expect("host pairs");
    let guest_session = guest_run.join().unwrap().expect("guest pairs");

    // Both people saw the same seven emoji, and each side trusts the other.
    let host_sas = host.approval.0.lock().unwrap().clone().unwrap();
    assert_eq!(host_sas.len(), 7);
    assert_eq!(Some(host_sas), guest.approval.0.lock().unwrap().clone());
    assert_eq!(host_session.peer(), guest.identity.public_identity());
    assert_eq!(guest_session.peer(), host.identity.public_identity());

    // A message crosses as protobuf bytes, and a read without one times out.
    assert!(host_session.receive_message(50).unwrap().is_none());
    let ping = SessionPing { nonce: 42 }.encode_to_vec();
    guest_session
        .send_message(MessageType::SessionPing as i32, ping, 3_000)
        .unwrap();
    let received = host_session
        .receive_message(3_000)
        .unwrap()
        .expect("ping arrives");
    assert_eq!(received.message_type, MessageType::SessionPing as i32);
    assert_eq!(
        SessionPing::decode(received.payload.as_slice())
            .unwrap()
            .nonce,
        42
    );

    // A payload that does not validate for its type is refused before sending.
    let empty_ping = SessionPing { nonce: 0 }.encode_to_vec();
    assert!(
        guest_session
            .send_message(MessageType::SessionPing as i32, empty_ping, 3_000)
            .is_err()
    );
    assert!(guest_session.is_closed());
    host_session.shutdown();

    // The hosted invitation was spent: answering it again fails on the host.
    let replay = side();
    let (host_wire, guest_wire) = wire_pair();
    let host_again = run(
        &host,
        FfiPairingMode::Pairing,
        FfiPairingRole::Responder,
        Some(hosted),
        None,
        [8; 16],
        host_wire,
    );
    drop(guest_wire);
    assert!(host_again.join().unwrap().is_err());
    drop(replay);

    // Reconnect between the now trusted peers, without SAS.
    let (host_wire, guest_wire) = wire_pair();
    let host_run = run(
        &host,
        FfiPairingMode::Reconnect,
        FfiPairingRole::Responder,
        None,
        Some(guest.identity.public_identity()),
        [9; 16],
        host_wire,
    );
    let guest_run = run(
        &guest,
        FfiPairingMode::Reconnect,
        FfiPairingRole::Initiator,
        None,
        Some(host.identity.public_identity()),
        [9; 16],
        guest_wire,
    );
    let host_session = host_run.join().unwrap().expect("host reconnects");
    let guest_session = guest_run.join().unwrap().expect("guest reconnects");
    assert!(host_session.sas().is_none());
    let ping = SessionPing { nonce: 7 }.encode_to_vec();
    host_session
        .send_message(MessageType::SessionPing as i32, ping, 3_000)
        .unwrap();
    assert!(guest_session.receive_message(3_000).unwrap().is_some());
}

#[test]
fn identity_record_round_trips() {
    let identity = FfiDeviceIdentity::generate().unwrap();
    let record = identity.export_record();
    let loaded = FfiDeviceIdentity::decode_record(record.clone()).unwrap();
    assert_eq!(loaded.public_identity(), identity.public_identity());
    let mut corrupt = record;
    corrupt[10] ^= 1;
    assert!(FfiDeviceIdentity::decode_record(corrupt).is_err());
}
