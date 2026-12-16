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
        assert_eq!(v["issued_at_max_future_seconds"], ISSUED_AT_MAX_FUTURE_SECONDS);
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
            table["delegations"]["issued_at_max_future_seconds"],
            ISSUED_AT_MAX_FUTURE_SECONDS
        );
        assert_eq!(v["record_timestamp_max"], DELEGATION_TIMESTAMP_MAX);
        assert_eq!(
            table["delegations"]["record_timestamp_max"],
            DELEGATION_TIMESTAMP_MAX
        );
        assert_eq!(
            table["delegations"]["kinds"],
            serde_json::json!(["session", "operator"])
        );
        let refusals: Vec<String> = DelegationRefusal::ALL
            .iter()
            .map(|r| r.as_str().to_string())
            .collect();
        assert_eq!(table["delegations"]["refusals"], serde_json::json!(refusals));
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
                m["agents"] = serde_json::json!(["0x1234"]);
            }),
            mutate(|m| {
                m["holder"] = serde_json::json!("0x0303");
            }),
            mutate(|m| {
                m["issued_at"] = serde_json::json!(0);
            }),
        ] {
            assert!(DelegationWire::parse_strict(&bad).is_err(), "{bad:?}");
        }
        for case in v["malformed_records"].as_array().unwrap() {
            let raw = serde_json::to_vec(&case["record"]).unwrap();
            assert!(
                DelegationWire::parse_strict(&raw).is_err(),
                "{}: accepted {raw:?}",
                case["name"]
            );
        }
    }

    #[test]
    fn timestamps_beyond_the_safe_integer_bound_are_refused_everywhere() {
        let v = vectors();
        assert_eq!(
            v["record_timestamp_max"].as_i64().unwrap(),
            DELEGATION_TIMESTAMP_MAX
        );
        let mut record = DelegationWire::parse_strict(&serde_json::to_vec(&v["cases"][0]["record"]).unwrap())
            .expect("record");
        record.issued_at = i64::MAX;
        record.expires_at = i64::MAX;
        let verdict = check_delegation_rules(
            &record,
            record.holder,
            SealId::repeat_byte(1),
            Address::ZERO,
            record.owner,
            "status",
            1_000,
            |_| false,
        );
        assert_eq!(verdict, Err(DelegationRefusal::SessionExpiresBeyondSevenDays));
        record.issued_at = DELEGATION_TIMESTAMP_MAX + 1;
        record.expires_at = DELEGATION_TIMESTAMP_MAX + 1;
        assert!(record.signing_hash(1, Address::ZERO).is_ok());
        assert!(DelegationWire::parse_strict(&serde_json::to_vec(&record).unwrap()).is_err());
        assert_eq!(
            verify_delegation_signature(&record, &[0u8; 65], 1, Address::ZERO),
            Err(DelegationRefusal::MalformedRecord)
        );
    }

    #[test]
    fn the_check_is_split_into_signature_and_rules() {
        let v = vectors();
        let chain_id = v["domain"]["chain_id"].as_u64().unwrap();
        let contract = address(v["domain"]["verifying_contract"].as_str().unwrap());
        let find = |name: &str| {
            v["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"].as_str() == Some(name))
                .unwrap()
                .clone()
        };
        let allow = find("allow_session_all_agents");
        let wrong = find("wrong_signer_not_owner_signed");
        let allow_record = DelegationWire::parse_strict(&serde_json::to_vec(&allow["record"]).unwrap())
            .expect("record");
        let wrong_record = DelegationWire::parse_strict(&serde_json::to_vec(&wrong["record"]).unwrap())
            .expect("record");
        let sig = |case: &serde_json::Value| {
            hex::decode(case["signature"].as_str().unwrap().trim_start_matches("0x")).unwrap()
        };
        assert_eq!(
            verify_delegation_signature(&allow_record, &sig(&allow), chain_id, contract),
            Ok(())
        );
        assert_eq!(
            verify_delegation_signature(&wrong_record, &sig(&wrong), chain_id, contract),
            Err(DelegationRefusal::NotOwnerSigned)
        );
        assert_eq!(
            check_delegation_rules(
                &allow_record,
                address(allow["signer"].as_str().unwrap()),
                SealId::from_str(allow["agent_seal_id"].as_str().unwrap()).unwrap(),
                address(allow["agent_seal"].as_str().unwrap()),
                address(allow["live_owner"].as_str().unwrap()),
                allow["permission"].as_str().unwrap(),
                allow["now"].as_i64().unwrap(),
                |_| false,
            ),
            Ok(())
        );
    }

    #[test]
    fn a_converted_grant_is_verified_by_the_grant_code_and_goes_through_the_rules() {
        let v = vectors();
        let g = &v["operator_v2_grant"];
        let b64 = g["signed_message_b64"].as_str().unwrap();
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("base64");
        let signature = hex::decode(g["signature"].as_str().unwrap().trim_start_matches("0x"))
            .expect("signature hex");
        let chain_id = g["chain_id"].as_u64().unwrap();
        let contract = address(g["contract"].as_str().unwrap());
        let seal_id = SealId::from_str(g["seal_id"].as_str().unwrap()).unwrap();
        let expected = &g["expected_record"];
        let owner = address(expected["owner"].as_str().unwrap());
        let crypto = crate::crypto::RealCrypto::new_for_test([7u8; 32]);
        let directive = super::super::operator::verify_operator_directive(
            b64,
            &signature,
            owner,
            chain_id,
            contract,
            seal_id,
            &crypto,
        )
        .expect("the 0.6.3 grant code accepts the pinned grant");
        let record = from_operator_directive(&directive, &bytes).expect("conversion");
        for name in ["check", "check_missing"] {
            let case = &g[name];
            let verdict = check_delegation_rules(
                &record,
                address(case["signer"].as_str().unwrap()),
                seal_id,
                address(case["agent_seal"].as_str().unwrap()),
                address(case["live_owner"].as_str().unwrap()),
                case["permission"].as_str().unwrap(),
                case["now"].as_i64().unwrap(),
                |id| {
                    case["revoked"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r.as_str().map(|s| s.to_lowercase()) == Some(format!("{id:#x}")))
                },
            );
            let expect = case["expect"].as_str().unwrap();
            match verdict {
                Ok(()) => assert_eq!(expect, "allow", "{name}"),
                Err(r) => assert_eq!(r.as_str(), expect, "{name}"),
            }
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
