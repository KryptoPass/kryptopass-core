#![allow(clippy::expect_used, clippy::panic)] // a failed setup is a failed test

use super::*;
use kryptopass_net::NetworkPrivacyPolicy;
use tokio::net::TcpListener;
use tokio_tungstenite::{WebSocketStream, accept_async};

const SHORT: Duration = Duration::from_secs(5);
const PING: Duration = Duration::from_millis(100);

async fn room_and_relay() -> (RelayRoom, WebSocketStream<tokio::net::TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin = format!("ws://{}", listener.local_addr().expect("address"));
    let route = RelayRoute::new(&origin, [7; 32]).expect("loopback route");
    let guard = NetworkPolicyGuard::new(NetworkPrivacyPolicy::default());
    let accept = async {
        let (stream, _) = listener.accept().await.expect("accept");
        accept_async(stream).await.expect("handshake")
    };
    let (room, relay) = tokio::join!(RelayRoom::open_host(&route, guard), accept);
    (room.expect("room opens"), relay)
}

#[tokio::test]
async fn a_waiting_room_pings_and_outlives_many_silent_rounds() {
    let (mut room, mut relay) = room_and_relay().await;
    let relay = async {
        let mut pings = 0;
        while pings < 5 {
            // Reading also answers the ping.
            match timeout(SHORT, relay.next()).await.expect("ping in time") {
                Some(Ok(Message::Ping(_))) => pings += 1,
                other => panic!("expected a ping, got {other:?}"),
            }
        }
        relay
            .send(Message::Text(r#"{"v":1,"type":"ready"}"#.into()))
            .await
            .expect("send ready");
        relay
    };
    let wait = wait_ready_pinging(&mut room.websocket, &room.privacy_guard, SHORT, PING);
    let (result, _relay) = tokio::join!(wait, relay);
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn a_relay_that_stops_answering_is_noticed() {
    // Never read, so no ping is ever answered; the connection stays open.
    let (mut room, _relay) = room_and_relay().await;
    let result = timeout(
        SHORT,
        wait_ready_pinging(&mut room.websocket, &room.privacy_guard, SHORT * 2, PING),
    )
    .await
    .expect("noticed long before the limit");
    assert_eq!(result, Err(LanError::Signaling));
}

#[tokio::test]
async fn the_limit_ends_a_wait_that_nobody_joined() {
    let (mut room, _relay) = room_and_relay().await;
    assert_eq!(
        room.wait(Duration::from_millis(50)).await,
        Err(LanError::Timeout)
    );
}
