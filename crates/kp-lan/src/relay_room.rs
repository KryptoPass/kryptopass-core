//! A place held in a relay room while nobody is on the other side.
//!
//! Waiting takes hours and TURN credentials last one, so a room is held
//! without any ICE configuration and gets it when the other side arrives.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use kryptopass_net::NetworkPolicyGuard;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout};
use tokio_tungstenite::tungstenite::{
    Bytes,
    protocol::{CloseFrame, Message, frame::coding::CloseCode},
};

use crate::{
    LanError,
    internet::{
        InternetIceConfig, InternetIceTransportPolicy, RelayGuest, RelayHost, RelayRoute,
        RelaySocket, is_ready_message, open_relay_socket, prepare_ice,
    },
};

/// Proxies drop a connection that stays silent for about 100 seconds; this
/// also notices a dead one within two rounds.
const PING_INTERVAL: Duration = Duration::from_secs(45);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(250);

/// An open place in a relay room, as its host or as a joining device.
pub struct RelayRoom {
    websocket: RelaySocket,
    privacy_guard: NetworkPolicyGuard,
}

impl RelayRoom {
    /// Takes the host's place, only after the local policy permits Internet use.
    pub async fn open_host(
        route: &RelayRoute,
        privacy_guard: NetworkPolicyGuard,
    ) -> Result<Self, LanError> {
        Self::open(route, route.host_url(), "host", privacy_guard).await
    }

    /// Takes the joining place, with the same rules as [`Self::open_host`].
    pub async fn open_join(
        route: &RelayRoute,
        privacy_guard: NetworkPolicyGuard,
    ) -> Result<Self, LanError> {
        Self::open(route, route.join_url(), "join", privacy_guard).await
    }

    async fn open(
        route: &RelayRoute,
        url: String,
        role: &'static str,
        privacy_guard: NetworkPolicyGuard,
    ) -> Result<Self, LanError> {
        let websocket = open_relay_socket(&url, &privacy_guard).await?;
        tracing::info!(relay = route.relay_origin(), role, "relay room open");
        Ok(Self {
            websocket,
            privacy_guard,
        })
    }

    /// Waits up to `limit` until the other side is there. Nothing is
    /// negotiated yet, so the caller may still give the place up.
    pub async fn wait(&mut self, limit: Duration) -> Result<(), LanError> {
        wait_ready(&mut self.websocket, &self.privacy_guard, limit).await
    }

    /// Gives the place up, telling the relay so it does not find out later.
    pub async fn leave(mut self) {
        let close = self.websocket.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        }));
        let _ = timeout(CLOSE_TIMEOUT, close).await;
    }

    /// Goes on as the host once [`Self::wait`] succeeded.
    pub fn into_host(
        self,
        config: InternetIceConfig,
        ice_policy: InternetIceTransportPolicy,
    ) -> Result<RelayHost, LanError> {
        let ice = prepare_ice(config, ice_policy, &self.privacy_guard)?;
        Ok(RelayHost::present(self.websocket, ice, self.privacy_guard))
    }

    /// Goes on as the joining device once [`Self::wait`] succeeded.
    pub fn into_guest(
        self,
        config: InternetIceConfig,
        ice_policy: InternetIceTransportPolicy,
    ) -> Result<RelayGuest, LanError> {
        let ice = prepare_ice(config, ice_policy, &self.privacy_guard)?;
        Ok(RelayGuest::present(self.websocket, ice, self.privacy_guard))
    }
}

/// Waits for the relay's `ready`, keeping the connection alive meanwhile.
pub(crate) async fn wait_ready(
    websocket: &mut RelaySocket,
    privacy_guard: &NetworkPolicyGuard,
    limit: Duration,
) -> Result<(), LanError> {
    wait_ready_pinging(websocket, privacy_guard, limit, PING_INTERVAL).await
}

async fn wait_ready_pinging(
    websocket: &mut RelaySocket,
    privacy_guard: &NetworkPolicyGuard,
    limit: Duration,
    ping_interval: Duration,
) -> Result<(), LanError> {
    privacy_guard
        .ensure_current()
        .map_err(|_| LanError::NetworkPolicy)?;
    let started = Instant::now();
    let mut pings = interval_at(started + ping_interval, ping_interval);
    pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut answered = true;
    let policy_change = privacy_guard.wait_for_change(Duration::from_millis(250));
    tokio::pin!(policy_change);
    loop {
        tokio::select! {
            message = websocket.next() => {
                answered = true;
                match message {
                    Some(Ok(Message::Text(text))) => {
                        return is_ready_message(&text)
                            .then_some(())
                            .ok_or(LanError::InvalidSignaling);
                    }
                    Some(Ok(Message::Ping(payload))) => websocket
                        .send(Message::Pong(payload))
                        .await
                        .map_err(|_| LanError::Signaling)?,
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        tracing::info!(
                            code = frame.as_ref().map(|frame| u16::from(frame.code)),
                            waited_secs = started.elapsed().as_secs(),
                            "relay closed the waiting room"
                        );
                        return Err(LanError::Signaling);
                    }
                    Some(Ok(Message::Binary(_) | Message::Frame(_))) => {
                        return Err(LanError::InvalidSignaling);
                    }
                    Some(Err(_)) | None => {
                        tracing::info!(
                            waited_secs = started.elapsed().as_secs(),
                            "relay connection lost while waiting"
                        );
                        return Err(LanError::Signaling);
                    }
                }
            }
            _ = pings.tick() => {
                if !answered {
                    tracing::info!(
                        waited_secs = started.elapsed().as_secs(),
                        "relay stopped answering pings"
                    );
                    return Err(LanError::Signaling);
                }
                answered = false;
                websocket
                    .send(Message::Ping(Bytes::new()))
                    .await
                    .map_err(|_| LanError::Signaling)?;
            }
            () = sleep_until(started + limit) => return Err(LanError::Timeout),
            _ = &mut policy_change => return Err(LanError::NetworkPolicy),
        }
    }
}

#[cfg(test)]
#[path = "relay_room_tests.rs"]
mod tests;
