//! Internet connections that leave only where the network policy allows.
//!
//! A VPN may carry IPv4 and leave IPv6 outside. When only a VPN may be used,
//! every connection is bound to the address the tunnel gave, which also keeps
//! it to that address family.

use std::net::IpAddr;
use std::time::Duration;

use kryptopass_net::NetworkPolicyGuard;
use reqwest::{Client, redirect::Policy};
use tokio::net::{TcpSocket, TcpStream};
use tokio_tungstenite::{
    client_async_tls_with_config, connect_async_with_config, tungstenite::protocol::WebSocketConfig,
};
use url::Host;

use crate::LanError;
use crate::internet::RelaySocket;

/// An HTTP client for one request to the signaling server.
pub(crate) fn http_client(
    timeout: Duration,
    guard: &NetworkPolicyGuard,
) -> Result<Client, LanError> {
    let source = guard
        .internet_bind_address()
        .map_err(|_| LanError::NetworkPolicy)?;
    Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .redirect(Policy::none())
        .no_proxy()
        .local_address(source)
        .build()
        .map_err(|_| LanError::Signaling)
}

pub(crate) async fn websocket(
    url: &str,
    config: WebSocketConfig,
    guard: &NetworkPolicyGuard,
) -> Result<RelaySocket, LanError> {
    let source = guard
        .internet_bind_address()
        .map_err(|_| LanError::NetworkPolicy)?;
    let connected = match source {
        None => connect_async_with_config(url, Some(config), false).await,
        Some(source) => {
            let stream = connect_from(url, source).await?;
            client_async_tls_with_config(url, stream, Some(config), None).await
        }
    };
    connected
        .map(|(websocket, _)| websocket)
        .map_err(|_| LanError::Signaling)
}

/// Connects from `source`, to addresses of its family only.
async fn connect_from(url: &str, source: IpAddr) -> Result<TcpStream, LanError> {
    let url = url::Url::parse(url).map_err(|_| LanError::Signaling)?;
    let port = url.port_or_known_default().ok_or(LanError::Signaling)?;
    let addresses = match url.host().ok_or(LanError::Signaling)? {
        Host::Ipv4(address) => vec![(address, port).into()],
        Host::Ipv6(address) => vec![(address, port).into()],
        Host::Domain(name) => tokio::net::lookup_host((name, port))
            .await
            .map_err(|_| LanError::Signaling)?
            .collect(),
    };
    for address in addresses {
        if address.is_ipv4() != source.is_ipv4() {
            continue;
        }
        let socket = if source.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|_| LanError::Signaling)?;
        socket
            .bind((source, 0).into())
            .map_err(|_| LanError::NetworkPolicy)?;
        if let Ok(stream) = socket.connect(address).await {
            return Ok(stream);
        }
    }
    Err(LanError::Signaling)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn a_bound_connection_never_changes_family() -> Result<(), Box<dyn std::error::Error>> {
        let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v4 = TcpListener::bind((source, 0)).await?;
        let url = format!("ws://{}/", v4.local_addr()?);
        assert_eq!(connect_from(&url, source).await?.local_addr()?.ip(), source);

        let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await else {
            return Ok(());
        };
        let url = format!("ws://{}/", v6.local_addr()?);
        assert!(connect_from(&url, source).await.is_err());
        let url = format!("ws://localhost:{}/", v6.local_addr()?.port());
        assert!(connect_from(&url, source).await.is_err());
        let http = Client::builder().local_address(source).no_proxy().build()?;
        let url = format!("http://localhost:{}/", v6.local_addr()?.port());
        assert!(http.get(url).send().await.is_err());
        let reached = tokio::time::timeout(Duration::from_millis(200), v6.accept()).await;
        assert!(reached.is_err(), "IPv6 was used from an IPv4 source");
        Ok(())
    }
}
