use super::*;
use crate::broker::{in_memory_placements, AccountWay, BrokerError, SnapshotOffer};
use crate::broker_mocks::{MockBroker, BROKER_APP, BROKER_SIGNER};
use crate::mocks::{signed_request, ConfigurableSandbox};
use crate::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use crate::types::SandboxEnvelope;

const IMAGE: &str = "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932";

fn sells(app_id: &str, key: &PrivateKeySigner, url: &str, snapshots: &[(&str, i64)]) -> Offer {
    Offer {
        app_id: app_id.into(),
        url: url.into(),
        listed: true,
        signer: Some(key.address()),
        snapshots: snapshots
            .iter()
            .map(|(name, hourly)| SnapshotOffer {
                name: (*name).into(),
                image_hash: IMAGE.into(),
                hourly_micros: Some(*hourly),
                stopped_hourly_micros: Some(*hourly / 50),
            })
            .collect(),
    }
}

fn router(providers: Arc<Providers>) -> SandboxWays {
    SandboxWays::new(
        Arc::new(ConfigurableSandbox::new()),
        Some((
            BROKER_APP.into(),
            AccountWay {
                broker: MockBroker::new(),
                providers,
            },
        )),
        in_memory_placements(),
        InMemorySpentEnvelopes::new(),
    )
    .with_crypto(Arc::new(crate::crypto::RealCrypto::new_for_test([0; 32])))
    .with_image_hashes(std::collections::BTreeMap::from([(
        "agentdna-base".to_string(),
        IMAGE.to_string(),
    )]))
}

fn create_with(payload: serde_json::Value, nonce: &str) -> SandboxEnvelope {
    signed_request(
        &[7; 32],
        serde_json::json!({
            "action": "create",
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": nonce,
            "payload": payload,
            "provider": format!("{BROKER_SIGNER:#x}"),
            "resource_id": "",
        }),
    )
}

fn words(error: &anyhow::Error) -> String {
    error
        .downcast_ref::<BrokerError>()
        .map_or_else(|| format!("{error:#}"), |refused| refused.sentence())
}

#[tokio::test]
async fn the_price_shown_is_one_a_create_can_go_to() {
    let (cheap_key, usable_key) = (provider_key(0x61), provider_key(0x62));
    let cheap = provider_server("cheap", cheap_key.clone(), Serve::None).await;
    let usable = provider_server("usable", usable_key.clone(), Serve::Statement(300)).await;
    let list = vec![
        sells(
            "cheap",
            &cheap_key,
            &cheap.url,
            &[("agentdna-base", 10_000)],
        ),
        sells(
            "usable",
            &usable_key,
            &usable.url,
            &[("agentdna-base", 16_000)],
        ),
    ];
    let (api, worker) = (fixture(list.clone()).await, fixture(list).await);
    let (api_ways, worker_ways) = (
        router(api.providers.clone()),
        router(worker.providers.clone()),
    );
    for round in 1..=3 {
        for f in [&api, &worker] {
            f.providers.check_listed().await;
        }
        let shown = api_ways.what_an_hour_costs("agentdna-base").await.unwrap();
        assert_eq!(
            (shown.hourly_micros, shown.providers),
            (Some(16_000), 1),
            "round {round}: only a provider that a create can go to"
        );
        let most = (shown.hourly_micros.unwrap() * 3 + 1) / 2;
        let envelope = create_with(
            serde_json::json!({"snapshot": "agentdna-base", "max_hourly_micros": most}),
            &format!("round-{round}"),
        );
        let looked = worker_ways.look_before_reset(&envelope).await;
        assert!(looked.is_ok(), "{:?}", looked.map_err(|e| words(&e)));
        for f in [&api, &worker] {
            f.clock.fetch_add(60, Ordering::SeqCst);
        }
    }
    cheap.stop();
    usable.stop();
}

#[tokio::test]
async fn the_cheapest_snapshot_of_a_provider_counts() {
    let key = provider_key(0x63);
    let server = provider_server("two", key.clone(), Serve::Statement(300)).await;
    let f = fixture(vec![sells(
        "two",
        &key,
        &server.url,
        &[
            ("agentdna-base-8g", 40_000),
            ("agentdna-base-small", 10_000),
        ],
    )])
    .await;
    f.providers.check_listed().await;
    let shown = router(f.providers.clone())
        .what_an_hour_costs("agentdna-base")
        .await
        .unwrap();
    server.stop();
    assert_eq!(
        (
            shown.hourly_micros,
            shown.stopped_hourly_micros,
            shown.providers
        ),
        (Some(10_000), Some(200), 1)
    );
}

#[tokio::test]
async fn an_offer_without_a_price_is_not_the_cheapest() {
    let key = provider_key(0x65);
    let server = provider_server("mixed", key.clone(), Serve::Statement(300)).await;
    let mut offer = sells(
        "mixed",
        &key,
        &server.url,
        &[("agentdna-base", 1), ("agentdna-base-8g", 40_000)],
    );
    offer.snapshots[0].hourly_micros = None;
    offer.snapshots[0].stopped_hourly_micros = None;
    let f = fixture(vec![offer]).await;
    f.providers.check_listed().await;
    let shown = router(f.providers.clone())
        .what_an_hour_costs("agentdna-base")
        .await
        .unwrap();
    server.stop();
    assert_eq!(
        (shown.hourly_micros, shown.stopped_hourly_micros),
        (Some(40_000), Some(800))
    );
}

#[tokio::test]
async fn a_create_that_names_its_image_can_be_reset() {
    let key = provider_key(0x64);
    let server = provider_server("one", key.clone(), Serve::Statement(300)).await;
    let f = fixture(vec![sells(
        "one",
        &key,
        &server.url,
        &[("agentdna-base", 10_000)],
    )])
    .await;
    f.providers.check_listed().await;
    let ways = router(f.providers.clone());
    let payload = serde_json::json!({"image_hash": IMAGE, "max_hourly_micros": 20_000});
    use crate::traits::SandboxClient as _;
    let made = ways
        .create(
            crate::types::SealId::repeat_byte(9),
            &create_with(payload.clone(), "deploy"),
            Some("ticket"),
        )
        .await;
    let looked = ways.look_before_reset(&create_with(payload, "reset")).await;
    server.stop();
    assert!(made.is_ok());
    assert!(looked.is_ok(), "{:?}", looked.map_err(|e| words(&e)));
}
