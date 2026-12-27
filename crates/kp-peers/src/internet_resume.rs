//! Outbound relay work reuses the process owner's pinned Noise/session path:
//! waiting in the rooms this device hosts, and dialing the rooms peers
//! announced for it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use kryptopass_devices::{ConnectionState, DeviceDirectory};
use kryptopass_identity::{DeviceId, PublicIdentity};
use kryptopass_lan::{LanError, RelayRoom, RelayRoute, ResumeAttempt};
use kryptopass_net::NetworkUse;
use tokio::sync::watch;

use super::{AcceptPolicy, OwnerCommand, OwnerRuntime, clear_negotiating, record_failure};

/// How long a peer stays unreachable before this device dials its room, so the
/// peer's own LAN or Internet attempt goes first.
const DIAL_GRACE: Duration = Duration::from_secs(15);
/// Extra wait for the device with the higher id, so two devices that dial
/// each other at once rarely collide; the lower id usually goes first.
const DIAL_HIGHER_ID_DELAY: Duration = Duration::from_secs(4);
/// One stay in a room: this long, plus a random part so that devices do not
/// all come back at once. The relay ends any stay at six hours.
const ROOM_WAIT: Duration = Duration::from_secs(3 * 60 * 60);
const ROOM_WAIT_SPREAD: Duration = Duration::from_secs(2 * 60 * 60);
/// A wait that lasted this long proves the relay works, however it ended.
const QUIET_WAIT: Duration = Duration::from_secs(60);
/// A restarting relay drops everyone at once; they return over this time.
const RETURN_SPREAD: Duration = Duration::from_secs(10);

pub(super) struct RelayWorker {
    route: RelayRoute,
    cancel: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl OwnerRuntime {
    pub(super) fn sync_relay_workers(&mut self, policy: &Arc<Mutex<AcceptPolicy>>) {
        self.sync_hosted_rooms(policy);
        self.sync_dial_workers(policy);
    }

    fn sync_hosted_rooms(&mut self, policy: &Arc<Mutex<AcceptPolicy>>) {
        let network_guard = self.network_guard.clone();
        let internet_allowed = !self.network_settings_error
            && network_guard
                .as_ref()
                .is_some_and(|guard| guard.preflight(NetworkUse::Internet).is_ok());
        let routes = if internet_allowed {
            self.host
                .as_ref()
                .and_then(|host| host.internet_routes().ok())
                .unwrap_or_default()
        } else {
            std::collections::BTreeMap::new()
        };
        let allowed: HashMap<_, _> = routes
            .into_iter()
            .filter(|(peer, _)| policy.lock().is_ok_and(|p| !p.suppressed.contains(peer)))
            .take(super::MAX_OWNED_SESSIONS)
            .collect();
        self.relay_workers.retain(|peer, worker| {
            let keep = allowed.get(peer).is_some_and(|route| {
                route.relay_origin() == worker.route.relay_origin()
                    && route.room() == worker.route.room()
            }) && !worker.task.is_finished();
            if !keep {
                worker.cancel.send_replace(true);
                worker.task.abort();
            }
            keep
        });
        let (Some(host), Some(devices)) = (self.host.as_ref(), self.devices.as_ref()) else {
            return;
        };
        let Some(network_guard) = network_guard.filter(|_| internet_allowed) else {
            return;
        };
        for (peer, route) in allowed {
            if self.relay_workers.contains_key(&peer) {
                continue;
            }
            let (cancel, cancelled) = watch::channel(false);
            let task = tokio::spawn(host_loop(RoomContext {
                host: Arc::clone(host),
                devices: devices.clone(),
                policy: Arc::clone(policy),
                commands: self.command_sender.clone(),
                route: route.clone(),
                guard: network_guard.clone(),
                peer,
                cancelled,
            }));
            self.relay_workers.insert(
                peer,
                RelayWorker {
                    route,
                    cancel,
                    task,
                },
            );
        }
    }

    /// Keeps one dialing worker per peer that announced a room, while
    /// Internet use is allowed and the peer is not suppressed.
    fn sync_dial_workers(&mut self, policy: &Arc<Mutex<AcceptPolicy>>) {
        let network_guard = self.network_guard.clone();
        let internet_allowed = !self.network_settings_error
            && network_guard
                .as_ref()
                .is_some_and(|guard| guard.preflight(NetworkUse::Internet).is_ok());
        let routes = if internet_allowed {
            self.host
                .as_ref()
                .and_then(|host| host.peer_internet_routes().ok())
                .unwrap_or_default()
        } else {
            std::collections::BTreeMap::new()
        };
        let allowed: HashMap<_, _> = routes
            .into_iter()
            .filter(|(peer, _)| policy.lock().is_ok_and(|p| !p.suppressed.contains(peer)))
            .take(super::MAX_OWNED_SESSIONS)
            .collect();
        self.dial_workers.retain(|peer, worker| {
            let keep = allowed.get(peer).is_some_and(|route| {
                route.relay_origin() == worker.route.relay_origin()
                    && route.room() == worker.route.room()
            }) && !worker.task.is_finished();
            if !keep {
                tracing::info!(phase = "peer_dial", peer = %short(peer), "dial worker stopped");
                worker.cancel.send_replace(true);
                worker.task.abort();
            }
            keep
        });
        let (Some(host), Some(devices)) = (self.host.as_ref(), self.devices.as_ref()) else {
            return;
        };
        let Some(network_guard) = network_guard.filter(|_| internet_allowed) else {
            return;
        };
        for (peer, route) in allowed {
            if self.dial_workers.contains_key(&peer) {
                continue;
            }
            tracing::info!(
                phase = "peer_dial",
                peer = %short(&peer),
                relay = route.relay_origin(),
                "dial worker started"
            );
            let (cancel, cancelled) = watch::channel(false);
            let task = tokio::spawn(dial_loop(RoomContext {
                host: Arc::clone(host),
                devices: devices.clone(),
                policy: Arc::clone(policy),
                commands: self.command_sender.clone(),
                route: route.clone(),
                guard: network_guard.clone(),
                peer,
                cancelled,
            }));
            self.dial_workers.insert(
                peer,
                RelayWorker {
                    route,
                    cancel,
                    task,
                },
            );
        }
    }

    pub(super) async fn drain_relay_workers(&mut self) {
        for worker in self
            .relay_workers
            .values()
            .chain(self.dial_workers.values())
        {
            worker.cancel.send_replace(true);
        }
        let workers: Vec<_> = self
            .relay_workers
            .drain()
            .chain(self.dial_workers.drain())
            .collect();
        for (_, worker) in workers {
            let mut task = worker.task;
            if tokio::time::timeout(Duration::from_secs(1), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

struct RoomContext {
    host: Arc<super::super::PeerHost>,
    devices: DeviceDirectory,
    policy: Arc<Mutex<AcceptPolicy>>,
    commands: tokio::sync::mpsc::Sender<OwnerCommand>,
    route: RelayRoute,
    guard: kryptopass_net::NetworkPolicyGuard,
    peer: DeviceId,
    cancelled: watch::Receiver<bool>,
}

/// Why one round in a room ended without a carrier.
enum Miss {
    /// Nobody came. Not a failure: the room is simply opened again.
    Quiet,
    /// The peer connected some other way, or another attempt holds it.
    Busy,
    /// The network policy changed; not the peer's fault.
    Policy,
    /// The relay could not be reached or did not keep the place.
    NoRoom(LanError),
    /// The other side came, but this device did not take the attempt.
    Refused,
    /// The other side came and the negotiation failed.
    Failed(LanError),
}

impl Miss {
    fn failed(error: LanError) -> Self {
        match error {
            LanError::NetworkPolicy => Self::Policy,
            LanError::UnauthorizedDevice => Self::Refused,
            error => Self::Failed(error),
        }
    }
}

fn short(peer: &DeviceId) -> String {
    super::super::hex(&peer.as_bytes()[..4])
}

fn peer_idle(devices: &DeviceDirectory, policy: &Arc<Mutex<AcceptPolicy>>, peer: DeviceId) -> bool {
    devices.snapshot().get(&peer).is_some_and(|d| {
        matches!(
            d.connection,
            ConnectionState::Disconnected | ConnectionState::Failed
        )
    }) && policy.lock().is_ok_and(|p| {
        !p.suppressed.contains(&peer) && !p.active.contains(&peer) && !p.negotiating.contains(&peer)
    })
}

/// Claims the peer for this attempt, with the same checks as accepting one.
fn claim(
    host: &super::super::PeerHost,
    devices: &DeviceDirectory,
    policy: &Arc<Mutex<AcceptPolicy>>,
    peer: DeviceId,
    expected: PublicIdentity,
) -> bool {
    if host.lookup(peer).ok() != Some(expected)
        || !devices.snapshot().get(&peer).is_some_and(|d| {
            d.identity == expected
                && matches!(
                    d.connection,
                    ConnectionState::Disconnected | ConnectionState::Failed
                )
        })
    {
        return false;
    }
    policy.lock().is_ok_and(|mut p| {
        p.prune_failures(peer);
        if p.suppressed.contains(&peer)
            || p.active.contains(&peer)
            || p.negotiating.contains(&peer)
            || p.cooling_until.contains_key(&peer)
            || p.active.len() + p.negotiating.len() >= super::MAX_OWNED_SESSIONS
        {
            return false;
        }
        p.negotiating.insert(peer);
        true
    })
}

/// Waits in the room this device holds for `peer`, for as long as the peer is
/// not connected some other way.
async fn host_loop(context: RoomContext) {
    let mut cancelled = context.cancelled.clone();
    let peer = context.peer;
    let tag = short(&peer);
    let mut failures = 0_u32;
    loop {
        if *cancelled.borrow() {
            break;
        }
        if !peer_idle(&context.devices, &context.policy, peer) {
            tokio::select! {
                _ = cancelled.changed() => break,
                () = tokio::time::sleep(Duration::from_secs(1)) => continue,
            }
        }
        let Ok(expected) = context.host.lookup(peer) else {
            tracing::info!(phase = "peer_room", peer = %tag, "peer no longer trusted");
            break;
        };
        let result = tokio::select! {
            _ = cancelled.changed() => break,
            result = host_once(&context, expected) => result,
        };
        let miss = match result {
            Ok(attempt) => {
                tracing::info!(phase = "peer_room", peer = %tag, stage = "carrier", "carrier ready; starting Noise");
                if context
                    .commands
                    .send(OwnerCommand::RelayIncoming(Box::new(attempt)))
                    .await
                    .is_err()
                {
                    break;
                }
                None
            }
            Err(miss) => Some(miss),
        };
        let pause = settle(&context, "peer_room", miss, &mut failures);
        tokio::select! {
            _ = cancelled.changed() => break,
            () = tokio::time::sleep(pause) => {},
        }
    }
    clear_negotiating(&context.policy, peer);
}

async fn host_once(context: &RoomContext, expected: PublicIdentity) -> Result<ResumeAttempt, Miss> {
    let mut session_id = [0_u8; 16];
    getrandom::fill(&mut session_id).map_err(|_| Miss::NoRoom(LanError::InvalidSession))?;
    let room = await_peer(
        context,
        RelayRoom::open_host(&context.route, context.guard.clone()),
    )
    .await?;
    let (ice_config, ice_policy) = context
        .host
        .internet_ice_configuration(&context.guard)
        .await
        .map_err(Miss::failed)?;
    let peer = context.peer;
    let (host, devices, policy) = (
        Arc::clone(&context.host),
        context.devices.clone(),
        Arc::clone(&context.policy),
    );
    room.into_host(ice_config, ice_policy)
        .map_err(Miss::failed)?
        .accept(session_id, move |selector| {
            selector == *peer.as_bytes() && claim(&host, &devices, &policy, peer, expected)
        })
        .await
        .map_err(Miss::failed)
}

/// Holds a place until the other side is there, and gives it up as soon as
/// the peer is reached some other way. Waiting does not claim the peer.
async fn await_peer(
    context: &RoomContext,
    open: impl Future<Output = Result<RelayRoom, LanError>>,
) -> Result<RelayRoom, Miss> {
    let no_room = |error| match error {
        LanError::NetworkPolicy => Miss::Policy,
        error => Miss::NoRoom(error),
    };
    let mut room = open.await.map_err(no_room)?;
    let started = tokio::time::Instant::now();
    let result = tokio::select! {
        result = room.wait(ROOM_WAIT + random_up_to(ROOM_WAIT_SPREAD)) => result,
        () = until_busy(context) => {
            room.leave().await;
            return Err(Miss::Busy);
        }
    };
    let waited = started.elapsed();
    match result {
        Ok(()) => {
            tracing::info!(
                peer = %short(&context.peer),
                stage = "ready",
                waited_secs = waited.as_secs(),
                "the peer is in the room"
            );
            Ok(room)
        }
        Err(LanError::Timeout) => {
            room.leave().await;
            Err(Miss::Quiet)
        }
        Err(LanError::Signaling) if waited >= QUIET_WAIT => Err(Miss::Quiet),
        Err(error) => Err(no_room(error)),
    }
}

async fn until_busy(context: &RoomContext) {
    while peer_idle(&context.devices, &context.policy, context.peer) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Logs how a round ended, updates the peer's state, and says how long to
/// wait before the next one.
fn settle(
    context: &RoomContext,
    phase: &'static str,
    miss: Option<Miss>,
    failures: &mut u32,
) -> Duration {
    let peer = context.peer;
    let tag = short(&peer);
    let failed = match miss {
        None => false,
        Some(Miss::Quiet) => {
            tracing::info!(phase, peer = %tag, reason = "quiet", "nobody came; opening the room again");
            *failures = 0;
            return Duration::from_secs(1) + random_up_to(RETURN_SPREAD);
        }
        Some(Miss::Busy) => {
            tracing::info!(phase, peer = %tag, reason = "busy", "room given up");
            false
        }
        Some(Miss::Policy) => {
            tracing::info!(phase, peer = %tag, reason = "network_policy", "room closed");
            clear_negotiating(&context.policy, peer);
            false
        }
        Some(Miss::NoRoom(error)) => {
            tracing::info!(phase, peer = %tag, reason = %error, "relay room unavailable");
            true
        }
        Some(Miss::Refused) => {
            tracing::info!(phase, peer = %tag, reason = "refused", "attempt not taken");
            true
        }
        Some(Miss::Failed(error)) => {
            tracing::warn!(phase, peer = %tag, reason = %error, "negotiation failed");
            clear_negotiating(&context.policy, peer);
            record_failure(&context.policy, peer);
            true
        }
    };
    *failures = if failed {
        failures.saturating_add(1)
    } else {
        0
    };
    // A few quick attempts, then a long rest. Waiting for a relay never blocks
    // LAN acceptance or causes trust to be rewritten.
    let pause = match *failures {
        0 => 1,
        count @ 1..=4 => 1 << count,
        _ => {
            *failures = 0;
            300
        }
    };
    let pause = Duration::from_secs(pause);
    pause + random_up_to((pause / 5).max(Duration::from_secs(1)))
}

async fn dial_loop(context: RoomContext) {
    let mut cancelled = context.cancelled.clone();
    let peer = context.peer;
    let tag = short(&peer);
    let local = context.host.public_identity().device_id;
    let id_delay = if local.as_bytes() > peer.as_bytes() {
        DIAL_HIGHER_ID_DELAY
    } else {
        Duration::ZERO
    };
    let mut failures = 0_u32;
    let mut idle_since: Option<tokio::time::Instant> = None;
    loop {
        if *cancelled.borrow() {
            break;
        }
        if !peer_idle(&context.devices, &context.policy, peer) {
            idle_since = None;
            tokio::select! {
                _ = cancelled.changed() => break,
                () = tokio::time::sleep(Duration::from_secs(1)) => continue,
            }
        }
        let since = *idle_since.get_or_insert_with(tokio::time::Instant::now);
        let ready_at = since + DIAL_GRACE + id_delay + random_up_to(Duration::from_secs(1));
        if tokio::time::Instant::now() < ready_at {
            tokio::select! {
                _ = cancelled.changed() => break,
                () = tokio::time::sleep(Duration::from_secs(1)) => continue,
            }
        }
        let Ok(expected) = context.host.lookup(peer) else {
            tracing::info!(phase = "peer_dial", peer = %tag, "peer no longer trusted");
            break;
        };
        tracing::info!(phase = "peer_dial", peer = %tag, stage = "join", "dialing the peer's room");
        let result = tokio::select! {
            _ = cancelled.changed() => break,
            result = dial_once(&context, expected, local) => result,
        };
        let miss = match result {
            Ok(dial) => {
                tracing::info!(phase = "peer_dial", peer = %tag, stage = "carrier", "carrier ready; starting Noise");
                let attempt = ResumeAttempt {
                    initiator_device_id: *peer.as_bytes(),
                    session_id: dial.session_id,
                    transport: dial.transport,
                };
                if context
                    .commands
                    .send(OwnerCommand::RelayDialed(Box::new(attempt)))
                    .await
                    .is_err()
                {
                    break;
                }
                None
            }
            Err(miss) => Some(miss),
        };
        let pause = settle(&context, "peer_dial", miss, &mut failures);
        tokio::select! {
            _ = cancelled.changed() => break,
            () = tokio::time::sleep(pause) => {},
        }
    }
    clear_negotiating(&context.policy, peer);
}

/// One join: wait in the peer's room until it is there, claim the peer, then
/// negotiate. Waiting does not claim, so the peer can still reach this device.
async fn dial_once(
    context: &RoomContext,
    expected: PublicIdentity,
    local: DeviceId,
) -> Result<kryptopass_lan::RelayDial, Miss> {
    let room = await_peer(
        context,
        RelayRoom::open_join(&context.route, context.guard.clone()),
    )
    .await?;
    let (ice_config, ice_policy) = context
        .host
        .internet_ice_configuration(&context.guard)
        .await
        .map_err(Miss::failed)?;
    let guest = room
        .into_guest(ice_config, ice_policy)
        .map_err(Miss::failed)?;
    if !claim(
        &context.host,
        &context.devices,
        &context.policy,
        context.peer,
        expected,
    ) {
        return Err(Miss::Busy);
    }
    guest.dial(*local.as_bytes()).await.map_err(Miss::failed)
}

/// A random time up to `limit`, so devices that act together drift apart.
fn random_up_to(limit: Duration) -> Duration {
    let mut bytes = [0_u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return limit / 2;
    }
    limit.mul_f64(f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX))
}
