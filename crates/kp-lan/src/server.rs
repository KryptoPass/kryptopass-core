//! The KryptoPass signaling server. One host serves both the signaling relay
//! (`wss://host/kp/relay/v1/…`) and the TURN credential broker
//! (`https://host/kp/turn/v1/credentials`), so the user configures one name.

use std::time::Duration;

use kryptopass_net::{NetworkPolicyError, NetworkPolicyGuard, NetworkUse};
use reqwest::{Client, StatusCode, redirect::Policy};
use url::Url;

use crate::{LanError, turn};

/// The official server, used until the user sets another one.
pub const DEFAULT_SIGNALING_SERVER: &str = "signal.kryptopass.org";

const HEALTH_PATH: &str = "/healthz";
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HOST_LENGTH: usize = 253 + 6;

/// A validated server host, optionally with a port, such as `signal.kryptopass.org`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalingServer {
    host: String,
}

impl Default for SignalingServer {
    fn default() -> Self {
        Self {
            host: DEFAULT_SIGNALING_SERVER.to_owned(),
        }
    }
}

impl SignalingServer {
    /// Accept a bare host (`signal.example.org`, `signal.example.org:8443`) or the
    /// same host written as an `https://` or `wss://` origin. Anything with a
    /// path, query, fragment or credentials is refused.
    ///
    /// # Errors
    /// Returns [`LanError::InvalidRelayRoute`] for anything else.
    pub fn parse(input: &str) -> Result<Self, LanError> {
        let trimmed = input.trim();
        let bare = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("wss://"))
            .unwrap_or(trimmed);
        let bare = bare.strip_suffix('/').unwrap_or(bare);
        if bare.is_empty()
            || bare.len() > MAX_HOST_LENGTH
            || !bare.is_ascii()
            || bare.contains(['/', '?', '#', '@'])
            || bare.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(LanError::InvalidRelayRoute);
        }
        let parsed =
            Url::parse(&format!("https://{bare}")).map_err(|_| LanError::InvalidRelayRoute)?;
        let host = parsed.host_str().ok_or(LanError::InvalidRelayRoute)?;
        if parsed.port() == Some(0) {
            return Err(LanError::InvalidRelayRoute);
        }
        let host = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        Ok(Self { host })
    }

    /// The host as the user sees it, with its port if it has one.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Origin of the signaling relay, as stored in Internet routes and QR codes.
    #[must_use]
    pub fn relay_origin(&self) -> String {
        format!("wss://{}", self.host)
    }

    /// Origin of the TURN credential broker.
    #[must_use]
    pub fn broker_origin(&self) -> String {
        format!("https://{}", self.host)
    }
}

/// What a check of the signaling server found. TURN is independent: without
/// it, direct and STUN connections still work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerCheck {
    /// The relay answered its health check.
    pub relay: bool,
    /// Outcome of a signed TURN credential request.
    pub turn: TurnCheck,
}

/// Outcome of asking the broker for TURN credentials with this device's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnCheck {
    /// Credentials were issued.
    Available,
    /// The broker answered but refused this device (not in its access list).
    NotAuthorized,
    /// The broker could not be reached or answered something unusable.
    Unavailable,
}

/// Check the relay and the TURN broker of `server`. The TURN request is signed
/// with the local identity; issued credentials stay in the bounded in-memory
/// cache and are never returned or logged.
///
/// `guard` is asked before each request, so nothing leaves, not even a DNS
/// query, while the person's network settings forbid the Internet.
pub async fn check_signaling_server<F>(
    server: &SignalingServer,
    local_device_id: [u8; 32],
    signer: F,
    guard: &NetworkPolicyGuard,
) -> Result<ServerCheck, NetworkPolicyError>
where
    F: Fn(&[u8]) -> [u8; 64] + Send + Sync,
{
    guard.preflight(NetworkUse::Internet)?;
    let relay = relay_is_healthy(server).await;
    guard.preflight(NetworkUse::Internet)?;
    let turn = match turn::probe_credentials(&server.broker_origin(), local_device_id, signer).await
    {
        Ok(()) => TurnCheck::Available,
        Err(turn::BrokerFailure::Refused(StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED)) => {
            TurnCheck::NotAuthorized
        }
        Err(_) => TurnCheck::Unavailable,
    };
    tracing::info!(relay, turn = ?turn, "Signaling server checked");
    Ok(ServerCheck { relay, turn })
}

async fn relay_is_healthy(server: &SignalingServer) -> bool {
    let Ok(client) = Client::builder()
        .connect_timeout(CHECK_TIMEOUT)
        .timeout(CHECK_TIMEOUT)
        .redirect(Policy::none())
        .no_proxy()
        .build()
    else {
        return false;
    };
    match client
        .get(format!("{}{HEALTH_PATH}", server.broker_origin()))
        .send()
        .await
    {
        Ok(response) => {
            let ok = response.status() == StatusCode::OK;
            if !ok {
                tracing::warn!(
                    status = response.status().as_u16(),
                    "Signaling relay health check refused"
                );
            }
            ok
        }
        Err(error) => {
            tracing::warn!(
                timeout = error.is_timeout(),
                connect = error.is_connect(),
                "Signaling relay unreachable"
            );
            false
        }
    }
}
