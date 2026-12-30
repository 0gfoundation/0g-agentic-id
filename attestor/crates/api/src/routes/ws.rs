//! GET /ws/subscribe?seal_id=0x... — stream deployment events to the frontend.

use crate::state::AppState;
use alloy::primitives::B256;
use attestor_shared::SealId;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

const MOST_FROM_A_VISITOR: usize = 4 << 10;

#[derive(Debug, Deserialize)]
pub struct Params {
    seal_id: String,
}

pub async fn handle(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(params): Query<Params>,
) -> axum::response::Response {
    let seal_id: SealId = match params.seal_id.parse::<B256>() {
        Ok(x) => x,
        Err(_) => return bad_seal_id().into_response(),
    };
    ws.max_message_size(MOST_FROM_A_VISITOR)
        .max_frame_size(MOST_FROM_A_VISITOR)
        .on_upgrade(move |socket| handle_socket(socket, state, seal_id))
}

async fn handle_socket(mut socket: WebSocket, state: AppState, seal_id: SealId) {
    let mut sub = match state.events.subscribe(seal_id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "ws: subscribe failed");
            let _ = socket
                .send(Message::Text(format!(
                    r#"{{"error":"subscribe failed: {}"}}"#,
                    e
                )))
                .await;
            return;
        }
    };

    loop {
        tokio::select! {
            event = sub.recv() => {
                let Some(event) = event else { break };
                let Ok(text) = serde_json::to_string(&event.for_everybody()) else { continue };
                if socket.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
            said = socket.recv() => match said {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                Some(Ok(_)) => {}
            }
        }
    }
}

fn bad_seal_id() -> (axum::http::StatusCode, &'static str) {
    (
        axum::http::StatusCode::BAD_REQUEST,
        "seal_id must be 0x-prefixed 32-byte hex",
    )
}

#[cfg(test)]
mod everybody_tests {
    use super::*;
    use attestor_shared::WsEvent;

    #[test]
    fn the_events_a_visitor_receives_carry_no_address_of_the_attestor() {
        let event = WsEvent::MintFailed {
            seal_id: Default::default(),
            reason: "mint submit: error sending request for url (https://rpc.example/)".into(),
        };
        let text = serde_json::to_string(&event.for_everybody()).unwrap();
        assert!(
            text.contains("mint submit: error sending request for url (…)"),
            "{text}"
        );
        assert!(!text.contains("rpc.example"), "{text}");
    }
}

#[cfg(test)]
mod leaving_tests {
    use super::*;
    use attestor_shared::traits::EventSubscription;
    use attestor_shared::{EventBus, WsEvent};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct OneListener(Mutex<Option<EventSubscription>>);

    #[async_trait::async_trait]
    impl EventBus for OneListener {
        async fn publish(&self, _: WsEvent) -> anyhow::Result<()> {
            Ok(())
        }

        async fn subscribe(&self, _: SealId) -> anyhow::Result<EventSubscription> {
            Ok(self.0.lock().unwrap().take().expect("one listener"))
        }
    }

    async fn read_until(client: &mut tokio::net::TcpStream, what: &str) -> String {
        let mut said = Vec::new();
        let mut some = [0u8; 512];
        while !String::from_utf8_lossy(&said).contains(what) {
            let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut some))
                .await
                .expect("an answer")
                .unwrap();
            assert_ne!(n, 0, "closed after {:?}", String::from_utf8_lossy(&said));
            said.extend_from_slice(&some[..n]);
        }
        String::from_utf8_lossy(&said).into_owned()
    }

    async fn a_visitor(
    ) -> (tokio::sync::mpsc::Sender<WsEvent>, tokio::net::TcpStream) {
        let (events, rx) = tokio::sync::mpsc::channel(4);
        let state = AppState {
            events: Arc::new(OneListener(Mutex::new(Some(rx)))),
            ..crate::state::state_for_tests()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, crate::routes::router(state))
                .await
                .unwrap()
        });
        let mut client = tokio::net::TcpStream::connect(at).await.unwrap();
        let ask = format!(
            "GET /ws/subscribe?seal_id=0x{} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            "aa".repeat(32)
        );
        client.write_all(ask.as_bytes()).await.unwrap();
        assert!(read_until(&mut client, "\r\n\r\n")
            .await
            .starts_with("HTTP/1.1 101"));
        (events, client)
    }

    fn masked(text: usize) -> Vec<u8> {
        let mut frame = vec![0x81];
        match text {
            0..=125 => frame.push(0x80 | text as u8),
            _ => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(text as u16).to_be_bytes());
            }
        }
        frame.extend_from_slice(&[0; 4]);
        frame.resize(frame.len() + text, b'a');
        frame
    }

    #[tokio::test]
    async fn a_visitor_who_leaves_is_let_go_without_waiting_for_an_event() {
        let (events, mut client) = a_visitor().await;
        events
            .send(WsEvent::ContainerRunning {
                seal_id: SealId::from([0xaa; 32]),
            })
            .await
            .unwrap();
        read_until(&mut client, "container_running").await;
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), events.closed())
            .await
            .expect("nobody listens any more");
    }

    #[tokio::test]
    async fn a_visitor_may_say_little_and_is_let_go_who_says_much() {
        let (events, mut client) = a_visitor().await;
        client.write_all(&masked(MOST_FROM_A_VISITOR)).await.unwrap();
        events
            .send(WsEvent::ContainerRunning {
                seal_id: SealId::from([0xaa; 32]),
            })
            .await
            .unwrap();
        read_until(&mut client, "container_running").await;
        client
            .write_all(&masked(MOST_FROM_A_VISITOR + 1))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), events.closed())
            .await
            .expect("nobody listens any more");
    }
}
