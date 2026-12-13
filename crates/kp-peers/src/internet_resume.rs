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
use kryptopass_lan::{RelayGuest, RelayHost, RelayRoute, ResumeAttempt};
use kryptopass_net::NetworkUse;
use tokio::sync::watch;

use super::{AcceptPolicy, OwnerCommand, OwnerRuntime, clear_negotiating, record_failure};

/// How long a peer stays unreachable before this device dials its room, so the
/// peer's own LAN or Internet attempt goes first.
const DIAL_GRACE: Duration = Duration::from_secs(15);
/// Extra wait for the device with the higher id, so two devices that dial
/// each other at once rarely collide; the lower id usually goes first.
const DIAL_HIGHER_ID_DELAY: Duration = Duration::from_secs(4);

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
            let host = Arc::clone(host);
            let devices = devices.clone();
            let policy = Arc::clone(policy);
            let commands = self.command_sender.clone();
            let (cancel, mut cancelled) = watch::channel(false);
            let task_route = route.clone();
            let task_network_guard = network_guard.clone();
            let task = tokio::spawn(async move {
                let mut failures = 0_u32;
                loop {
                    if *cancelled.borrow() {
                        break;
                    }
                    let idle = devices.snapshot().get(&peer).is_some_and(|d| {
                        matches!(
                            d.connection,
                            ConnectionState::Disconnected | ConnectionState::Failed
                        )
                    }) && policy.lock().is_ok_and(|p| {
                        !p.suppressed.contains(&peer)
                            && !p.active.contains(&peer)
                            && !p.negotiating.contains(&peer)
                    });
                    if !idle {
                        tokio::select! {
                            _ = cancelled.changed() => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                        }
                    }
                    let expected = match host.lookup(peer) {
                        Ok(p) => p,
                        Err(_) => break,
                    };
                    let mut session_id = [0_u8; 16];
                    if getrandom::fill(&mut session_id).is_err()
                        || session_id.iter().all(|v| *v == 0)
                    {
                        break;
                    }
                    let authorize_host = Arc::clone(&host);
                    let authorize_devices = devices.clone();
                    let authorize_policy = Arc::clone(&policy);
                    let operation_guard = task_network_guard.clone();
                    let operation = async {
                        operation_guard
                            .preflight(NetworkUse::Internet)
                            .map_err(|_| kryptopass_lan::LanError::NetworkPolicy)?;
                        let (ice_config, ice_policy) =
                            host.internet_ice_configuration(&operation_guard).await?;
                        let relay = RelayHost::connect_with_privacy(
                            task_route.clone(),
                            ice_config,
                            ice_policy,
                            operation_guard.clone(),
                        )
                        .await?;
                        relay
                            .accept(session_id, move |selector| {
                                if selector != *peer.as_bytes()
                                    || authorize_host.lookup(peer).ok() != Some(expected)
                                {
                                    return false;
                                }
                                if !authorize_devices.snapshot().get(&peer).is_some_and(|d| {
                                    d.identity == expected
                                        && matches!(
                                            d.connection,
                                            ConnectionState::Disconnected | ConnectionState::Failed
                                        )
                                }) {
                                    return false;
                                }
                                authorize_policy.lock().is_ok_and(|mut p| {
                                    p.prune_failures(peer);
                                    if p.suppressed.contains(&peer)
                                        || p.active.contains(&peer)
                                        || p.negotiating.contains(&peer)
                                        || p.cooling_until.contains_key(&peer)
                                        || p.active.len() + p.negotiating.len()
                                            >= super::MAX_OWNED_SESSIONS
                                    {
                                        return false;
                                    }
                                    p.negotiating.insert(peer);
                                    true
                                })
                            })
                            .await
                    };
                    let result = tokio::select! {
                        _ = cancelled.changed() => { clear_negotiating(&policy, peer); break; }
                        result = operation => result,
                    };
                    match result {
                        Ok(attempt) => {
                            if commands
                                .send(OwnerCommand::RelayIncoming(Box::new(attempt)))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            failures = 0;
                        }
                        Err(kryptopass_lan::LanError::NetworkPolicy) => {
                            clear_negotiating(&policy, peer);
                            failures = 0;
                        }
                        Err(_) => {
                            clear_negotiating(&policy, peer);
                            record_failure(&policy, peer);
                            failures = failures.saturating_add(1);
                        }
                    }
                    // A bounded group of attempts is followed by a cool-down. Waiting for
                    // a relay never blocks LAN acceptance or causes trust to be rewritten.
                    let pause = match failures {
                        0 => 1,
                        1 => 2,
                        2 => 4,
                        3 => 8,
                        4 => 16,
                        _ => {
                            failures = 0;
                            300
                        }
                    };
                    tokio::select! {
                        _ = cancelled.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(pause)) => {},
                    }
                }
                clear_negotiating(&policy, peer);
            });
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
            let task = tokio::spawn(dial_loop(DialContext {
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

struct DialContext {
    host: Arc<super::super::PeerHost>,
    devices: DeviceDirectory,
    policy: Arc<Mutex<AcceptPolicy>>,
    commands: tokio::sync::mpsc::Sender<OwnerCommand>,
    route: RelayRoute,
    guard: kryptopass_net::NetworkPolicyGuard,
    peer: DeviceId,
    cancelled: watch::Receiver<bool>,
}

/// Why one dial round ended without a carrier.
enum DialMiss {
    /// The peer connected some other way, or another attempt holds it.
    Busy,
    /// The network policy changed; not the peer's fault.
    Policy,
    /// The room stayed empty or the relay was unreachable.
    NoHost(kryptopass_lan::LanError),
    /// Negotiation failed after this device claimed the peer.
    Failed(kryptopass_lan::LanError),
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

async fn dial_loop(context: DialContext) {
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
        let ready_at = since + DIAL_GRACE + id_delay + jitter();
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
        let round = dial_once(&context, expected, local);
        let result = tokio::select! {
            _ = cancelled.changed() => { clear_negotiating(&context.policy, peer); break; }
            result = round => result,
        };
        match result {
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
                failures = 0;
            }
            Err(DialMiss::Busy) => {
                tracing::info!(phase = "peer_dial", peer = %tag, reason = "busy", "dial skipped");
                failures = 0;
            }
            Err(DialMiss::Policy) => {
                tracing::info!(phase = "peer_dial", peer = %tag, reason = "network_policy", "dial stopped");
                clear_negotiating(&context.policy, peer);
                failures = 0;
            }
            Err(DialMiss::NoHost(error)) => {
                tracing::info!(phase = "peer_dial", peer = %tag, reason = %error, "peer room not answering");
                failures = failures.saturating_add(1);
            }
            Err(DialMiss::Failed(error)) => {
                tracing::warn!(phase = "peer_dial", peer = %tag, reason = %error, "dial negotiation failed");
                clear_negotiating(&context.policy, peer);
                record_failure(&context.policy, peer);
                failures = failures.saturating_add(1);
            }
        }
        let pause = match failures {
            0 => 1,
            1 => 2,
            2 => 4,
            3 => 8,
            4 => 16,
            _ => {
                failures = 0;
                300
            }
        };
        tokio::select! {
            _ = cancelled.changed() => break,
            () = tokio::time::sleep(Duration::from_secs(pause) + jitter()) => {},
        }
    }
    clear_negotiating(&context.policy, peer);
}

/// One join: wait in the peer's room until it is there, claim the peer, then
/// negotiate. Waiting does not claim, so the peer can still reach this device.
async fn dial_once(
    context: &DialContext,
    expected: PublicIdentity,
    local: DeviceId,
) -> Result<kryptopass_lan::RelayDial, DialMiss> {
    let guard = context.guard.clone();
    guard
        .preflight(NetworkUse::Internet)
        .map_err(|_| DialMiss::Policy)?;
    let (ice_config, ice_policy) = context
        .host
        .internet_ice_configuration(&guard)
        .await
        .map_err(DialMiss::NoHost)?;
    let mut guest =
        RelayGuest::connect_with_privacy(context.route.clone(), ice_config, ice_policy, guard)
            .await
            .map_err(|error| match error {
                kryptopass_lan::LanError::NetworkPolicy => DialMiss::Policy,
                error => DialMiss::NoHost(error),
            })?;
    guest.wait_for_host().await.map_err(|error| match error {
        kryptopass_lan::LanError::NetworkPolicy => DialMiss::Policy,
        error => DialMiss::NoHost(error),
    })?;
    if !claim(
        &context.host,
        &context.devices,
        &context.policy,
        context.peer,
        expected,
    ) {
        return Err(DialMiss::Busy);
    }
    guest
        .dial(*local.as_bytes())
        .await
        .map_err(|error| match error {
            kryptopass_lan::LanError::NetworkPolicy => DialMiss::Policy,
            error => DialMiss::Failed(error),
        })
}

/// Up to one second, so retries from both sides drift apart.
fn jitter() -> Duration {
    let mut byte = [0_u8; 2];
    let millis = if getrandom::fill(&mut byte).is_ok() {
        u64::from(u16::from_le_bytes(byte)) % 1000
    } else {
        500
    };
    Duration::from_millis(millis)
}
