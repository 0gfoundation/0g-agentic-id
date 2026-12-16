use super::*;
use serde_json::Value;
use alloy::primitives::Address;
use std::str::FromStr;

    const VECTORS_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../docs/delegation-vectors.json"
    );
    const TABLE_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../docs/operator-permissions.json"
    );

    fn vectors() -> Value {
        serde_json::from_str(&std::fs::read_to_string(VECTORS_PATH).expect("shared vectors"))
            .expect("shared vectors are JSON")
    }

    fn address(value: &str) -> Address {
        Address::from_str(value).expect("address")
    }

    #[test]
    fn constants_match_the_vectors_and_the_shared_table() {
        let v = vectors();
        let table: Value =
            serde_json::from_str(&std::fs::read_to_string(TABLE_PATH).expect("shared table"))
                .expect("shared table is JSON");
        assert_eq!(v["domain"]["name"], DELEGATION_DOMAIN_NAME);
        assert_eq!(v["domain"]["version"], DELEGATION_DOMAIN_VERSION);
        assert_eq!(v["session_max_duration_seconds"], SESSION_MAX_SECONDS);
        let preset: Vec<String> = SESSION_PRESET.iter().map(|p| p.as_str().into()).collect();
        assert_eq!(v["session_preset"], serde_json::json!(preset));
        assert_eq!(table["delegations"]["domain"], DELEGATION_DOMAIN_NAME);
        assert_eq!(table["delegations"]["version"], DELEGATION_DOMAIN_VERSION);
        assert_eq!(table["delegations"]["session_preset"], serde_json::json!(preset));
        assert_eq!(
            table["delegations"]["session_max_duration_seconds"],
            SESSION_MAX_SECONDS
        );
        assert_eq!(
            table["delegations"]["kinds"],
            serde_json::json!(["session", "operator"])
        );
        let pinned: Vec<String> = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["expect"].as_str() != Some("allow"))
            .map(|c| c["expect"].as_str().unwrap().to_string())
            .collect();
        let known: Vec<String> = DelegationRefusal::ALL
            .iter()
            .map(|r| r.as_str().to_string())
            .collect();
        for name in &pinned {
            assert!(known.contains(name), "unknown refusal {name}");
        }
        for r in DelegationRefusal::ALL {
            assert_eq!(serde_json::json!(r.as_str()), serde_json::json!(r.to_string()));
        }
    }

    #[test]
    fn every_vector_case_answers_with_the_pinned_verdict() {
        let v = vectors();
        let chain_id = v["domain"]["chain_id"].as_u64().unwrap();
        let contract = address(v["domain"]["verifying_contract"].as_str().unwrap());
        for case in v["cases"].as_array().unwrap() {
            let raw = serde_json::to_vec(&case["record"]).unwrap();
            let record = DelegationWire::parse_strict(&raw)
                .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            let digest = record
                .signing_hash(chain_id, contract)
                .expect("digest");
            assert_eq!(
                format!("{digest:#x}"),
                case["digest"].as_str().unwrap().to_lowercase(),
                "{}: digest",
                case["name"]
            );
            let signature = hex::decode(case["signature"].as_str().unwrap().trim_start_matches("0x"))
                .expect("signature hex");
            let signer = address(case["signer"].as_str().unwrap());
            let agent_seal_id = SealId::from_str(case["agent_seal_id"].as_str().unwrap()).unwrap();
            let agent_seal = address(case["agent_seal"].as_str().unwrap());
            let live_owner = address(case["live_owner"].as_str().unwrap());
            let now = case["now"].as_i64().unwrap();
            let permission = case["permission"].as_str().unwrap();
            let revoked: Vec<String> = case["revoked"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_lowercase())
                .collect();
            let verdict = check_delegation(
                &record,
                &signature,
                chain_id,
                contract,
                signer,
                agent_seal_id,
                agent_seal,
                live_owner,
                permission,
                now,
                |id| revoked.contains(&format!("{id:#x}")),
            );
            let expect = case["expect"].as_str().unwrap();
            match verdict {
                Ok(()) => assert_eq!(expect, "allow", "{}", case["name"]),
                Err(r) => assert_eq!(r.as_str(), expect, "{}", case["name"]),
            }
        }
    }

    #[test]
    fn parse_refuses_malformed_records() {
        let v = vectors();
        let good = serde_json::to_vec(&v["cases"][0]["record"]).unwrap();
        DelegationWire::parse_strict(&good).expect("the pinned record parses");
        let mutate = |f: fn(&mut serde_json::Value)| {
            let mut m: serde_json::Value = serde_json::from_slice(&good).unwrap();
            f(&mut m);
            serde_json::to_vec(&m).unwrap()
        };
        for bad in [
            mutate(|m| {
                m.as_object_mut().unwrap().remove("id");
            }),
            mutate(|m| {
                m["extra"] = serde_json::json!(1);
            }),
            mutate(|m| {
                m["expires_at"] = serde_json::json!(-1);
            }),
            mutate(|m| {
                m["issued_at"] = serde_json::json!(0);
            }),
            mutate(|m| {
                m["agents"] = serde_json::json!(["0x1234"]);
            }),
            mutate(|m| {
                m["holder"] = serde_json::json!("0x0303");
            }),
        ] {
            assert!(DelegationWire::parse_strict(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_stored_operator_grant_v2_reads_as_an_operator_record() {
        let v = vectors();
        let g = &v["operator_v2_grant"];
        let b64 = g["signed_message_b64"].as_str().unwrap();
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("base64");
        let directive =
            super::super::operator::parse_operator_directive(&bytes).expect("directive");
        let record = from_operator_directive(&directive, &bytes).expect("conversion");
        let expected = &g["expected_record"];
        assert_eq!(record.owner, address(expected["owner"].as_str().unwrap()));
        assert_eq!(record.holder, address(expected["holder"].as_str().unwrap()));
        assert_eq!(record.kind, expected["kind"].as_str().unwrap());
        assert_eq!(record.agents, vec![expected["agents"][0].as_str().unwrap()]);
        assert_eq!(
            record.permissions,
            expected["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(record.expires_at, expected["expires_at"].as_i64().unwrap());
        assert_eq!(record.issued_at, expected["issued_at"].as_i64().unwrap());
        assert_eq!(
            format!("{:#x}", record.id),
            expected["id"].as_str().unwrap().to_lowercase()
        );
        assert_eq!(record.id, keccak256(bytes));
        let chain_id = g["chain_id"].as_u64().unwrap();
        let contract = address(g["contract"].as_str().unwrap());
        record
            .signing_hash(chain_id, contract)
            .expect("the converted record is signable");
        let v1 = serde_json::json!({
            "domain": super::super::operator::OPERATOR_DOMAIN_V1,
            "chain_id": 1, "contract": format!("{:#x}", Address::ZERO),
            "seal_id": format!("{:#x}", SealId::repeat_byte(1)),
            "owner": format!("{:#x}", Address::repeat_byte(2)),
            "base_version": 0, "operator": format!("{:#x}", Address::repeat_byte(3)),
            "allow_recreate": true, "expires_at": 0, "issued_at": 1,
        });
        let v1_bytes = serde_json::to_vec(&v1).unwrap();
        let directive = super::super::operator::parse_operator_directive(&v1_bytes).unwrap();
        assert!(from_operator_directive(&directive, &v1_bytes).is_err());
    }
