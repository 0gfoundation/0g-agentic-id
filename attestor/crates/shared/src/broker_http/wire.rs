use crate::broker::{BrokerApi, BrokerError, BrokerIdentity, Offer, Ordered, PayerAccount};
use crate::broker_http::standin::{Handler, Reaction, Recorded, Standin};
use crate::broker_http::{BrokerLimits, HttpBroker};
use crate::identity::{BrokerAuthSettings, BrokerAuthenticator, BrokerGate};
use crate::sandbox::AdminSigner;
use crate::types::{SandboxEnvelope, SealId};
use alloy::primitives::{Address, Bytes};
use base64::Engine as _;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub(crate) const BROKER_APP: &str = "broker-app";
pub(crate) const BROKER_SIGNER: Address = Address::new([
    0xc0, 0xd5, 0x1b, 0x82, 0x8a, 0xa4, 0x21, 0x13, 0x27, 0xd0, 0xe0, 0x78, 0xe6, 0xab, 0x85, 0x52,
    0x7a, 0xba, 0x26, 0x29,
]);
pub(crate) const RECORDED_USER: Address = Address::new([
    0x98, 0x0f, 0xc1, 0xb3, 0x5f, 0x89, 0x6d, 0xd0, 0xa1, 0xdc, 0x00, 0x6e, 0xdb, 0x15, 0x8c, 0x70,
    0x98, 0xd7, 0xce, 0xef,
]);
pub(crate) const RECORDED_PROVIDER_SIGNER: Address = Address::new([
    0x0f, 0x66, 0x76, 0x2f, 0x30, 0xc8, 0x7a, 0xf4, 0x7f, 0x0a, 0x08, 0xc8, 0xcc, 0x8c, 0xb2, 0xd6,
    0xaa, 0x45, 0x2a, 0x66,
]);
pub(crate) const RECORDED_SEAL: SealId = SealId::repeat_byte(0x7a);
pub(crate) const RECORDED_PROVIDER_URL: &str = "https://45.90.14.20:8443";
pub(crate) const RECORDED_ORDER_AT: i64 = 1798057165;
pub(crate) const RECORDED_GRANT_AT: i64 = 1798057165;
pub(crate) const RECORDED_GRANT_UNTIL: i64 = 1798060765;
pub(crate) const RECORDED_CONTAINER_KEY: [u8; 33] = [
    0x03, 0xef, 0x2a, 0x37, 0x33, 0xd2, 0x82, 0x65, 0xa5, 0xe8, 0xfb, 0x68, 0x6a, 0xca, 0x8f, 0x95,
    0x83, 0x76, 0x38, 0x36, 0xf9, 0xc6, 0xd0, 0xa9, 0x43, 0x24, 0x04, 0x84, 0x92, 0x38, 0xd9, 0x96,
    0x7d,
];

fn wire() -> &'static serde_json::Value {
    static WIRE: OnceLock<serde_json::Value> = OnceLock::new();
    WIRE.get_or_init(|| {
        serde_json::from_str(include_str!("../../testdata/broker-wire.json")).expect("broker wire")
    })
}

pub(crate) fn recorded_call(name: &str) -> serde_json::Value {
    wire()["calls"]
        .as_array()
        .expect("calls")
        .iter()
        .find(|call| call["name"] == name)
        .unwrap_or_else(|| panic!("no recorded answer named {name:?}"))
        .clone()
}

pub(crate) fn recorded(name: &str) -> (u16, Vec<u8>) {
    let call = recorded_call(name);
    (
        call["status"].as_u64().expect("status") as u16,
        call["body"].as_str().expect("body").as_bytes().to_vec(),
    )
}

pub(crate) fn recorded_poor() -> Address {
    wire()["poor"].as_str().unwrap().parse().unwrap()
}

pub(crate) fn recorded_json(name: &str) -> serde_json::Value {
    let (_, body) = recorded(name);
    serde_json::from_slice(&body).expect("a json answer")
}

pub(crate) const BROKER_INFO: &str = "broker info";
pub(crate) const PROVIDER_INFO: &str = "provider info";

pub(crate) fn answer_from(name: &str) -> Reaction {
    let (status, body) = recorded(name);
    Reaction::Answer { status, body }
}

pub(crate) fn admin() -> AdminSigner {
    AdminSigner::from_priv([0x42; 32]).unwrap()
}

pub(crate) fn fast_limits() -> BrokerLimits {
    BrokerLimits {
        connect: Duration::from_millis(300),
        create: Duration::from_secs(3),
        lifecycle: Duration::from_secs(3),
        other: Duration::from_secs(3),
        body_limit: 8 * 1024,
        relay_limit: 64 * 1024,
    }
}

pub(crate) async fn recorded_broker(answer: &'static str) -> (HttpBroker, Standin) {
    recorded_broker_on(Arc::new(move |recorded: &Recorded| {
        if recorded.path == "/api/info" {
            answer_from(BROKER_INFO)
        } else {
            answer_from(answer)
        }
    }))
    .await
}

pub(crate) async fn recorded_broker_on(handler: Handler) -> (HttpBroker, Standin) {
    let server = Standin::start(handler).await;
    let auth = BrokerAuthenticator::new(
        BROKER_APP.into(),
        server.url.clone(),
        None,
        BrokerGate::production(crate::identity::unix_now_fn()),
        crate::identity::unix_now_fn(),
        BrokerAuthSettings {
            info_timeout: Duration::from_millis(400),
            ..BrokerAuthSettings::default()
        },
    );
    let broker = HttpBroker::new(Arc::new(auth), admin(), fast_limits(), true);
    (broker, server)
}

pub(crate) fn refusal_of(error: &anyhow::Error) -> &BrokerError {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<BrokerError>())
        .unwrap_or_else(|| panic!("no BrokerError in {error:#}"))
}

pub(crate) fn broker_identity_answer() -> BrokerIdentity {
    let info = recorded_json(BROKER_INFO);
    BrokerIdentity {
        app_id: info["app_id"].as_str().unwrap().to_string(),
        signer: info["signer"].as_str().unwrap().parse().unwrap(),
        base_url: String::new(),
        expires_at: 0,
    }
}

pub(crate) fn owner_envelope(action: &str) -> SandboxEnvelope {
    let signer = alloy::signers::local::PrivateKeySigner::from_bytes(
        &alloy::primitives::B256::repeat_byte(0x77),
    )
    .unwrap();
    let canonical = serde_json::json!({
        "action": action,
        "expires_at": chrono::Utc::now().timestamp() + 240,
        "nonce": "0123456789abcdef0123456789abcdef",
        "payload": {"actions": ["create"], "valid_until": 4102444800i64},
        "provider": format!("{BROKER_SIGNER:#x}"),
        "resource_id": "",
    });
    let msg_bytes = serde_json::to_vec(&canonical).unwrap();
    let sk = k256::ecdsa::SigningKey::from_bytes((&[0x77u8; 32]).into()).unwrap();
    let digest = crate::sandbox::eip191_digest(&msg_bytes);
    let (sig, rec_id) = sk.sign_prehash_recoverable(&digest).unwrap();
    let mut sig65 = [0u8; 65];
    sig65[..64].copy_from_slice(&sig.to_bytes());
    sig65[64] = rec_id.to_byte() + 27;
    SandboxEnvelope {
        wallet_address: signer.address(),
        signed_message_b64: base64::engine::general_purpose::STANDARD.encode(&msg_bytes),
        wallet_signature: Bytes::from(sig65.to_vec()),
    }
}

pub(crate) mod tests {
    use super::*;

    #[tokio::test]
    async fn identity_reads_the_recorded_broker_info_without_a_resolver() {
        let (broker, server) = recorded_broker("broker info").await;
        let identity = broker.identity().await.unwrap();
        assert_eq!(identity.app_id, BROKER_APP);
        assert_eq!(identity.signer, BROKER_SIGNER);
        assert_eq!(identity.base_url, server.url);
        server.stop();
    }

    #[tokio::test]
    async fn offers_reads_the_recorded_price_list() {
        let (broker, server) = recorded_broker("price list").await;
        let offers = broker.offers().await.unwrap();
        assert_eq!(
            offers,
            vec![Offer {
                app_id: "prov-app".into(),
                url: RECORDED_PROVIDER_URL.into(),
                listed: true,
                signer: Some(RECORDED_PROVIDER_SIGNER),
                snapshots: vec![crate::broker::SnapshotOffer {
                    name: "agentdna-base".into(),
                    image_hash: "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932".into(),
                    hourly_micros: Some(37800),
                    stopped_hourly_micros: None,
                }],
            }]
        );
        server.stop();
    }

    #[tokio::test]
    async fn grants_read_the_recorded_absence_and_answer() {
        let (broker, server) = recorded_broker("no grant to look up").await;
        assert_eq!(broker.grant(RECORDED_USER).await.unwrap(), None);
        server.stop();

        let (broker, server) = recorded_broker("the grant").await;
        let grant = broker.grant(RECORDED_USER).await.unwrap().unwrap();
        assert_eq!(
            grant.actions,
            vec![
                "create".to_string(),
                "start".to_string(),
                "stop".to_string(),
                "delete".to_string()
            ]
        );
        assert_eq!(grant.valid_until, RECORDED_GRANT_UNTIL);
        server.stop();
    }

    #[tokio::test]
    async fn create_reads_the_recorded_answer() {
        let (broker, server) = recorded_broker("create").await;
        let placed = broker
            .create(RECORDED_SEAL, RECORDED_USER, &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(placed.sandbox.id, "sbx-1-2");
        assert_eq!(placed.provider_app_id, "prov-app");
        assert_eq!(
            placed.preview_urls,
            std::collections::BTreeMap::from([(
                8080,
                "http://8080-sbx-1-2.preview.example".to_string()
            )])
        );
        assert_eq!(
            placed.sandbox.container_pubkey.as_deref(),
            Some(&RECORDED_CONTAINER_KEY[..])
        );
        server.stop();
    }

    #[tokio::test]
    async fn create_refusals_keep_the_recorded_status_and_words() {
        for (name, status, code, detail, payer) in [
            ("create without a grant", 403u16, "no_grant", "create", 0),
            ("create without money", 403, "verdict", "no_funds", 1),
            ("nobody offers the image", 409, "no_provider", "", 0),
        ] {
            let (broker, server) = recorded_broker(name).await;
            let who = match payer {
                0 => RECORDED_USER,
                _ => recorded_poor(),
            };
            let error = broker
                .create(RECORDED_SEAL, who, &serde_json::json!({}))
                .await
                .unwrap_err();
            let refused = refusal_of(&error);
            assert_eq!(
                (
                    refused.op,
                    refused.status,
                    refused.code.as_str(),
                    refused.detail.as_str()
                ),
                ("create", status, code, detail),
                "{name}"
            );
            server.stop();
        }
    }

    #[tokio::test]
    async fn payer_account_reads_the_recorded_answers() {
        let (broker, server) = recorded_broker("account that serves").await;
        assert_eq!(
            broker.payer_account(RECORDED_USER).await.unwrap(),
            PayerAccount {
                serve: true,
                reason: String::new(),
                left_micros: Some(1000000000),
            }
        );
        server.stop();

        let (broker, server) = recorded_broker("account that has no money").await;
        assert_eq!(
            broker.payer_account(recorded_poor()).await.unwrap(),
            PayerAccount {
                serve: false,
                reason: "no_funds".into(),
                left_micros: Some(0),
            }
        );
        server.stop();

        let (broker, server) = recorded_broker("account without a grant").await;
        let error = broker.payer_account(RECORDED_USER).await.unwrap_err();
        let refused = refusal_of(&error);
        assert_eq!(
            (refused.op, refused.status, refused.code.as_str()),
            ("payer_account", 403, "no_grant")
        );
        server.stop();
    }

    #[tokio::test]
    async fn get_reads_the_recorded_states_and_gone() {
        let (broker, server) = recorded_broker("sandbox that runs").await;
        assert_eq!(
            broker.get("sbx-1-2").await.unwrap().unwrap().state,
            "started"
        );
        server.stop();

        let (broker, server) = recorded_broker("sandbox that is stopped").await;
        assert_eq!(
            broker.get("sbx-1-2").await.unwrap().unwrap().state,
            "stopped"
        );
        server.stop();

        for name in ["a sandbox of somebody else", "sandbox that is gone"] {
            let (broker, server) = recorded_broker(name).await;
            assert!(broker.get("sbx-1-2").await.unwrap().is_none(), "{name}");
            server.stop();
        }
    }

    #[tokio::test]
    async fn ordered_for_reads_the_recorded_order_with_its_seal_id() {
        let (broker, server) = recorded_broker("sandboxes ordered for the user").await;
        assert_eq!(
            broker.ordered_for(RECORDED_USER).await.unwrap(),
            vec![Ordered {
                sandbox_id: "sbx-1-2".into(),
                seal_id: Some(RECORDED_SEAL),
                ordered_at: Some(RECORDED_ORDER_AT),
            }]
        );
        server.stop();
    }

    #[tokio::test]
    async fn lifecycle_and_delete_read_the_recorded_answers() {
        let (broker, server) = recorded_broker("stop").await;
        broker.stop("sbx-1-2").await.unwrap();
        server.stop();

        let (broker, server) = recorded_broker("start").await;
        broker.start("sbx-1-2").await.unwrap();
        server.stop();

        let (broker, server) = recorded_broker("start without a grant").await;
        let error = broker.start("sbx-1-2").await.unwrap_err();
        let refused = refusal_of(&error);
        assert_eq!(
            (
                refused.op,
                refused.status,
                refused.code.as_str(),
                refused.detail.as_str()
            ),
            ("start", 403, "no_grant", "start")
        );
        server.stop();

        for name in ["delete", "delete once more"] {
            let (broker, server) = recorded_broker(name).await;
            broker.delete("sbx-1-2").await.unwrap();
            server.stop();
        }
    }

    #[tokio::test]
    async fn a_payer_account_answer_without_a_boolean_serve_is_refused() {
        for edited in [
            {
                let mut body = recorded_json("account that serves");
                body.as_object_mut().unwrap().remove("serve");
                body
            },
            {
                let mut body = recorded_json("account that serves");
                body["serve"] = serde_json::json!("yes");
                body
            },
        ] {
            let body = serde_json::to_vec(&edited).unwrap();
            let (broker, server) =
                recorded_broker_on(std::sync::Arc::new(move |recorded: &Recorded| {
                    if recorded.path == "/api/info" {
                        return answer_from(BROKER_INFO);
                    }
                    Reaction::Answer {
                        status: 200,
                        body: body.clone(),
                    }
                }))
                .await;
            let error = broker
                .payer_account(RECORDED_USER)
                .await
                .err()
                .expect("no boolean serve is no answer the owner can be refused with");
            assert!(
                error.downcast_ref::<crate::broker::BrokerError>().is_none(),
                "{error:#}"
            );
            server.stop();
        }
    }

    #[tokio::test]
    async fn an_order_without_an_id_is_left_out() {
        let mut orders = recorded_json("sandboxes ordered for the user")
            .as_array()
            .unwrap()
            .clone();
        let nameless = serde_json::json!({"labels": {"0g-seal-id": "no-id-here"}});
        orders.push(nameless);
        let body = serde_json::to_vec(&serde_json::Value::Array(orders)).unwrap();
        let (broker, server) =
            recorded_broker_on(std::sync::Arc::new(move |recorded: &Recorded| {
                if recorded.path == "/api/info" {
                    return answer_from(BROKER_INFO);
                }
                Reaction::Answer {
                    status: 200,
                    body: body.clone(),
                }
            }))
            .await;
        let read = broker.ordered_for(RECORDED_USER).await.unwrap();
        assert_eq!(
            read,
            vec![Ordered {
                sandbox_id: "sbx-1-2".into(),
                seal_id: Some(RECORDED_SEAL),
                ordered_at: Some(RECORDED_ORDER_AT),
            }]
        );
        server.stop();
    }

    #[tokio::test]
    async fn relay_grant_passes_the_recorded_statuses_and_bodies_through() {
        let (broker, server) = recorded_broker("the owner allows the app").await;
        let (status, body) = broker
            .relay_grant(&owner_envelope("POST:/api/grants"), Some("{}"), false)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            body,
            String::from_utf8_lossy(&recorded("the owner allows the app").1)
        );
        server.stop();

        let (broker, server) = recorded_broker("the owner takes the grant back").await;
        let (status, body) = broker
            .relay_grant(
                &owner_envelope("DELETE:/api/grants/0x1111111111111111111111111111111111111111"),
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            body,
            String::from_utf8_lossy(&recorded("the owner takes the grant back").1)
        );
        server.stop();

        let (broker, server) = recorded_broker("a grant to somebody who may not have one").await;
        let (status, body) = broker
            .relay_grant(&owner_envelope("POST:/api/grants"), Some("{}"), false)
            .await
            .unwrap();
        assert_eq!(status, 403);
        assert_eq!(
            body,
            String::from_utf8_lossy(&recorded("a grant to somebody who may not have one").1)
        );
        server.stop();
    }
}
