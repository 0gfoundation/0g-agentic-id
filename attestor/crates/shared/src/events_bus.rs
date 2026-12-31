//! Postgres LISTEN/NOTIFY-backed event bus.
//!
//! - Producers: worker / indexer / api-server all publish via `publish()`
//!   which issues a `NOTIFY attestor_events, '<json>'` on the pool.
//! - Consumer: api-server (for WebSocket fan-out). `PostgresEventBus::new`
//!   spawns a dedicated LISTEN task that receives notifications, broadcasts
//!   locally via a tokio broadcast channel; `subscribe(seal_id)` spawns a
//!   filter task that forwards matching events to an mpsc receiver.

use crate::events::WsEvent;
use crate::traits::{EventBus, EventSubscription};
use crate::types::SealId;
use async_trait::async_trait;
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};

const CHANNEL: &str = "attestor_events";
const BROADCAST_CAP: usize = 512;
const SUBSCRIBER_CAP: usize = 64;

pub struct PostgresEventBus {
    pool: PgPool,
    tx: broadcast::Sender<WsEvent>,
}

impl PostgresEventBus {
    /// Connect and start the LISTEN task. Only one of these per process is
    /// needed; subscribers inside the process share its broadcast.
    pub async fn connect(pool: PgPool) -> anyhow::Result<Arc<Self>> {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAP);
        let bus = Arc::new(Self {
            pool: pool.clone(),
            tx: tx.clone(),
        });

        // spawn listen loop
        let listen_pool = pool;
        tokio::spawn(async move {
            loop {
                match listen_loop(&listen_pool, &tx).await {
                    Ok(()) => break, // graceful
                    Err(e) => {
                        tracing::warn!(error = %e, "event bus listen loop error; retrying in 2s");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        });

        Ok(bus)
    }
}

async fn listen_loop(pool: &PgPool, tx: &broadcast::Sender<WsEvent>) -> anyhow::Result<()> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(CHANNEL).await?;
    tracing::info!(channel = CHANNEL, "event bus listening");
    loop {
        let notification = listener.recv().await?;
        let payload = notification.payload();
        match serde_json::from_str::<WsEvent>(payload) {
            Ok(event) => {
                // If no subscribers, err is harmless.
                let _ = tx.send(event);
            }
            Err(e) => {
                tracing::warn!(error = %e, payload = %payload, "malformed event payload");
            }
        }
    }
}

#[async_trait]
impl EventBus for PostgresEventBus {
    async fn publish(&self, event: WsEvent) -> anyhow::Result<()> {
        let payload = serde_json::to_string(&event)?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(&payload)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn subscribe(&self, seal_id: SealId) -> anyhow::Result<EventSubscription> {
        let (to, listener) = mpsc::channel(SUBSCRIBER_CAP);
        tokio::spawn(forward(self.tx.subscribe(), to, seal_id));
        Ok(listener)
    }
}

async fn forward(
    mut from: broadcast::Receiver<WsEvent>,
    to: mpsc::Sender<WsEvent>,
    seal_id: SealId,
) {
    loop {
        let event = tokio::select! {
            _ = to.closed() => return,
            event = from.recv() => event,
        };
        match event {
            Ok(event) if event.seal_id() == seal_id => {
                if to.send(event).await.is_err() {
                    return;
                }
            }
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn running(seal: u8) -> WsEvent {
        WsEvent::ContainerRunning {
            seal_id: SealId::from([seal; 32]),
        }
    }

    #[tokio::test]
    async fn a_listener_that_left_is_forgotten_without_an_event() {
        let (tx, _) = broadcast::channel(4);
        let (to, listener) = mpsc::channel(4);
        let task = tokio::spawn(forward(tx.subscribe(), to, SealId::from([1; 32])));
        drop(listener);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task ends")
            .unwrap();
    }

    #[tokio::test]
    async fn events_that_were_missed_do_not_end_the_listening() {
        let (tx, _) = broadcast::channel(2);
        let from = tx.subscribe();
        for _ in 0..5 {
            tx.send(running(2)).unwrap();
        }
        tx.send(running(1)).unwrap();
        let (to, mut listener) = mpsc::channel(4);
        tokio::spawn(forward(from, to, SealId::from([1; 32])));
        let event = tokio::time::timeout(Duration::from_secs(5), listener.recv())
            .await
            .expect("an event comes")
            .unwrap();
        assert_eq!(event.seal_id(), SealId::from([1; 32]));
    }
}
