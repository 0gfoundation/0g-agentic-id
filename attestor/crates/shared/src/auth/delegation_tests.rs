use super::*;
use alloy::primitives::Address;
use serde_json::Value;
use std::str::FromStr;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../docs/delegation-vectors.json"
);
const TABLE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../docs/delegation-permissions.json"
);
const EN_DOC_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../docs/delegations.md"
);
const ZH_DOC_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../docs/delegations.zh.md"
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
    assert_eq!(
        v["issued_at_max_future_seconds"],
        ISSUED_AT_MAX_FUTURE_SECONDS
    );
    let preset: Vec<String> = SESSION_PRESET.iter().map(|p| p.as_str().into()).collect();
    assert_eq!(v["session_preset"], serde_json::json!(preset));
    assert_eq!(table["delegations"]["domain"], DELEGATION_DOMAIN_NAME);
    assert_eq!(table["delegations"]["version"], DELEGATION_DOMAIN_VERSION);
    assert_eq!(
        table["delegations"]["session_preset"],
        serde_json::json!(preset)
    );
    let operator_allowed: Vec<String> = OPERATOR_ALLOWED
        .iter()
        .map(|p| p.as_str().into())
        .collect();
    assert_eq!(
        table["delegations"]["operator_allowed"],
        serde_json::json!(operator_allowed)
    );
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
    assert_eq!(
        table["delegations"]["refusals"],
        serde_json::json!(refusals)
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
        assert_eq!(
            serde_json::json!(r.as_str()),
            serde_json::json!(r.to_string())
        );
    }
    let find_case = |name: &str| {
        v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"].as_str() == Some(name))
            .unwrap()
            .clone()
    };
    assert_eq!(
        find_case("allow_session_listed_agent")["agent_seal_id"],
        v["agents"]["in_scope"],
        "the listed-agent allow case pins the in-scope agent id"
    );
    assert_eq!(
        find_case("agent_out_of_scope")["record"]["agents"]
            .as_array()
            .unwrap()
            .first()
            .unwrap(),
        &v["agents"]["out_of_scope"],
        "the out-of-scope refusal pins the out-of-scope agent id"
    );
}

#[test]
fn every_vector_case_answers_with_the_pinned_verdict() {
    let v = vectors();
    let chain_id = v["domain"]["chain_id"].as_u64().unwrap();
    let contract = address(v["domain"]["verifying_contract"].as_str().unwrap());
    for case in v["cases"].as_array().unwrap() {
        let raw = serde_json::to_vec(&case["record"]).unwrap();
        let record =
            DelegationWire::parse_strict(&raw).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        let digest = record.signing_hash(chain_id, contract).expect("digest");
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
        let owner_since = case["owner_since"].as_i64().unwrap_or(0);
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
            owner_since,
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
        let name = case["name"].as_str().unwrap();
        let raw = match (
            case["raw"].as_str(),
            case["raw_hex"].as_str(),
            case["pad_spaces"].as_u64(),
        ) {
            (Some(raw), _, _) => raw.as_bytes().to_vec(),
            (None, Some(hex), _) => hex::decode(hex).expect("raw_hex is hex"),
            (None, None, Some(pad)) => {
                let record = serde_json::to_vec(&case["record"]).unwrap();
                let mut raw = b"{".to_vec();
                raw.extend(std::iter::repeat_n(b' ', pad as usize));
                raw.extend_from_slice(&record[1..]);
                raw
            }
            _ => {
                if let Some(header) = case["header"].as_str() {
                    use base64::Engine as _;
                    match base64::engine::general_purpose::STANDARD.decode(header.as_bytes()) {
                        Err(_) => continue,
                        Ok(raw) => {
                            let err = DelegationWire::parse_strict(&raw)
                                .err()
                                .unwrap_or_else(|| panic!("{name}: accepted {raw:?}"));
                            let ok = match name {
                                "record_header_empty" => {
                                    err.0.contains("a record is a JSON object")
                                }
                                other => panic!("{other}: the test does not name this vector's reason"),
                            };
                            assert!(ok, "{name}: the refusal must name its own reason, got {err}");
                            continue;
                        }
                    }
                }
                serde_json::to_vec(&case["record"]).unwrap()
            }
        };
        let err = DelegationWire::parse_strict(&raw)
            .err()
            .unwrap_or_else(|| panic!("{name}: accepted {raw:?}"));
        let names_the_reason = match name {
            "agent_id_without_0x" => err.0.contains("bytes of hex"),
            "owner_without_0x" => err.0.contains("bytes of hex"),
            "unknown_field" => err.0.contains("unknown field"),
            "negative_expires_at" => err.0.contains("invalid timestamps"),
            "timestamps_beyond_the_safe_integer_bound" => {
                err.0.contains("invalid timestamps") || err.0.contains("expected i64")
            }
            "sixty_five_agents" => err.0.contains("at most 64"),
            "agent_listed_twice" => err.0.contains("listed more than once"),
            "agents_key_missing" => err.0.contains("missing field `agents`"),
            "agents_key_repeated" => err.0.contains("appears more than once"),
            "expires_at_decimal" => err.0.contains("expected i64"),
            "expires_at_exponent" => err.0.contains("expected i64"),
            "expires_at_negative_zero" => err.0.contains("expected i64"),
            "issued_at_negative_zero" => err.0.contains("expected i64"),
            "record_as_array" => err.0.contains("a record is a JSON object"),
            "permission_null" => err.0.contains("invalid type: null"),
            "kind_lone_surrogate" => err.0.contains("hex escape"),
            "kind_invalid_utf8" => err.0.contains("invalid unicode"),
            "record_over_8kib" => err.0.contains("8 KiB"),
            "record_base64_trailing_bits" => err.0.contains("base64"),
            other => panic!("{other}: the test does not name this vector's reason"),
        };
        assert!(
            names_the_reason,
            "{name}: the refusal must name its own reason, got {err}"
        );
    }
}

#[test]
fn only_a_json_object_is_a_record() {
    let v = vectors();
    let case = v["malformed_records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "record_as_array")
        .expect("the record_as_array vector");
    let raw = case["raw"].as_str().unwrap().as_bytes();
    let err = DelegationWire::parse_strict(raw).err().unwrap_or_else(|| {
        panic!("the array record reaches the struct through visit_seq: {raw:?}")
    });
    assert!(
        err.0.contains("a record is a JSON object"),
        "record_as_array: the refusal must name its own reason, got {err}"
    );
}

#[test]
fn every_signed_object_vector_refuses_a_non_object_canonical() {
    let v = vectors();
    for case in v["signed_objects"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let raw = case["raw"].as_str().unwrap().as_bytes();
        let err = crate::sandbox::parse_signed_object::<serde_json::Value>(raw)
            .err()
            .unwrap_or_else(|| panic!("{name}: a signed canonical reached serde as a non-object"));
        assert!(
            err.to_string().contains("JSON object"),
            "{name}: the refusal must name its own reason, got {err}"
        );
        assert_eq!(
            case["sign_socket"].as_str(),
            Some("reserved"),
            "{name}: the sign socket never signs non-object bytes, and the vector records its 403 under its own key"
        );
    }
}

#[test]
fn every_signature_vector_refuses_with_the_pinned_verdict() {
    let v = vectors();
    let chain_id = v["domain"]["chain_id"].as_u64().unwrap();
    let contract = address(v["domain"]["verifying_contract"].as_str().unwrap());
    let raw = serde_json::to_vec(&v["cases"][0]["record"]).unwrap();
    let record = DelegationWire::parse_strict(&raw).expect("the pinned record parses");
    for case in v["signature_refusals"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let text = case["signature"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();
        match parse_delegation_signature(text) {
            Err(e) => {
                assert_eq!(
                    expect, "malformed_record",
                    "{name}: the parser refused, the vector pins {expect}: {e}"
                );
                assert!(
                    e.0.contains("the recovery byte"),
                    "{name}: the refusal must name its own reason, got {e}"
                );
            }
            Ok(signature) => {
                assert_eq!(
                    expect, "not_owner_signed",
                    "{name}: the parser accepted, the vector pins {expect}"
                );
                let err = verify_delegation_signature(&record, &signature, chain_id, contract)
                    .err()
                    .unwrap_or_else(|| panic!("{name}: the twin signature verified"));
                assert_eq!(err, DelegationRefusal::NotOwnerSigned, "{name}: {err}");
            }
        }
    }
}

#[test]
fn timestamps_beyond_the_safe_integer_bound_are_refused_everywhere() {
    let v = vectors();
    assert_eq!(
        v["record_timestamp_max"].as_i64().unwrap(),
        DELEGATION_TIMESTAMP_MAX
    );
    let mut record =
        DelegationWire::parse_strict(&serde_json::to_vec(&v["cases"][0]["record"]).unwrap())
            .expect("record");
    record.issued_at = i64::MAX;
    record.expires_at = i64::MAX;
    let verdict = check_delegation_rules(
        &record,
        record.holder,
        SealId::repeat_byte(1),
        Address::ZERO,
        record.owner,
        0,
        "status",
        1_000,
        |_| false,
    );
    assert_eq!(
        verdict,
        Err(DelegationRefusal::SessionExpiresBeyondSevenDays)
    );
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
            0,
            allow["permission"].as_str().unwrap(),
            allow["now"].as_i64().unwrap(),
            |_| false,
        ),
        Ok(())
    );
}

#[test]
fn permission_names_and_the_route_table_equal_the_shared_table() {
    let table: Value = serde_json::from_str(&std::fs::read_to_string(TABLE_PATH).expect("shared table"))
        .expect("shared table is JSON");
    let rust: Vec<String> = Permission::ALL.iter().map(|p| p.as_str().into()).collect();
    let names = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(rust, names(&table["permissions"]), "names and order");
    for p in Permission::ALL {
        assert_eq!(Permission::from_name(p.as_str()), Some(p));
    }
    let pinned: std::collections::BTreeMap<String, String> = table["attestor_routes"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    let rust_routes: std::collections::BTreeMap<String, String> = route::TABLE
        .iter()
        .map(|(k, v)| (k.to_string(), v.as_str().to_string()))
        .collect();
    for (name, permission) in &rust_routes {
        assert_eq!(
            pinned.get(name),
            Some(permission),
            "the attestor serves {name} with the table's permission"
        );
    }
    for (_, name) in table["sealed_tags"].as_object().unwrap().iter() {
        assert!(Permission::from_name(name.as_str().unwrap()).is_some(), "{name}");
    }
    let signatures = table["sealed_signatures"].as_object().unwrap();
    assert_eq!(signatures["CredentialSet"].as_str().unwrap(), "owner");
    assert_eq!(signatures["Approval"].as_str().unwrap(), "credentials");
    for owner_only in names(&table["owner_only"]) {
        assert!(
            !rust_routes.contains_key(owner_only.as_str()),
            "{owner_only} must stay owner-only"
        );
    }
    for not_a_permission in ["transfer", "clone", "operator", "notify", "all", "*", "Start"] {
        assert_eq!(Permission::from_name(not_a_permission), None);
    }
}

#[test]
fn the_parser_refuses_a_flooded_agent_list_without_reading_it() {
    let v = vectors();
    let mut record = v["cases"][0]["record"].clone();
    record["kind"] = serde_json::json!("operator");
    record["permissions"] = serde_json::json!(["status"]);
    record["expires_at"] = serde_json::json!(0);
    let agent = |i: usize| {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&(i as u32).to_be_bytes());
        format!("{:#x}", B256::from(bytes))
    };
    for poisoned_at in [None, Some(10usize)] {
        let mut flooded: Vec<String> = (0..30_000).map(agent).collect();
        if let Some(at) = poisoned_at {
            flooded[at] = "not-hex".into();
        }
        record["agents"] = serde_json::json!(flooded);
        let raw = serde_json::to_vec(&record).unwrap();
        let started = std::time::Instant::now();
        let err = DelegationWire::parse_strict(&raw)
            .err()
            .expect("a 30,000-agent record is refused");
        assert!(
            err.0.contains("8 KiB") || err.0.contains("at most 64"),
            "the record is refused before any entry is read: {err}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "refusing 30,000 agents took {elapsed:?}"
        );
    }
    let mut sixty_four: Vec<String> = (0..64).map(agent).collect();
    sixty_four[63] = sixty_four[0].clone();
    record["agents"] = serde_json::json!(sixty_four);
    let err = DelegationWire::parse_strict(&serde_json::to_vec(&record).unwrap())
        .err()
        .expect("a repeated agent is refused");
    assert!(
        err.to_string().contains("more than once"),
        "{err}"
    );
}

#[test]
fn recreate_and_retry_are_not_permission_names() {
    use crate::auth::delegation::Permission;
    assert!(Permission::from_name("recreate").is_none());
    assert!(Permission::from_name("retry").is_none());
    let record = crate::auth::delegation::DelegationWire {
        owner: alloy::primitives::Address::repeat_byte(1),
        holder: alloy::primitives::Address::repeat_byte(2),
        kind: crate::auth::delegation::KIND_OPERATOR.into(),
        agents: vec![format!("{:#x}", alloy::primitives::B256::repeat_byte(3))],
        permissions: vec!["recreate".into()],
        expires_at: 0,
        issued_at: 1,
        id: alloy::primitives::B256::repeat_byte(0x71),
    };
    let refusal = crate::auth::delegation::check_delegation_record_rules(
        &record,
        alloy::primitives::Address::repeat_byte(2),
        "start",
        10,
    )
    .err()
    .expect("a record naming recreate carries no permission at all");
    assert_eq!(
        refusal.as_str(),
        "unknown_permission",
        "provisioning is never delegated: {refusal}"
    );
}

#[test]
fn every_vector_name_appears_in_both_docs() {
    let v = vectors();
    let en = std::fs::read_to_string(EN_DOC_PATH).expect("english doc");
    let zh = std::fs::read_to_string(ZH_DOC_PATH).expect("chinese doc");
    let mut names: Vec<&str> = Vec::new();
    for key in ["cases", "malformed_records", "signature_refusals", "signed_objects"] {
        for entry in v[key].as_array().expect("vector list") {
            names.push(entry["name"].as_str().expect("named vector"));
        }
    }
    for name in &names {
        assert!(
            whole_name_in_doc(&en, name),
            "delegations.md is missing `{name}`"
        );
        assert!(
            whole_name_in_doc(&zh, name),
            "delegations.zh.md is missing `{name}`"
        );
    }
    for route in v["wire"]["routes"].as_array().expect("wire routes") {
        let name = route["name"].as_str().expect("named wire route");
        assert!(
            routes_table_contains(&en, name),
            "delegations.md routes table is missing {name}"
        );
        assert!(
            routes_table_contains(&zh, name),
            "delegations.zh.md routes table is missing {name}"
        );
    }
}

fn routes_table_contains(doc: &str, name: &str) -> bool {
    let mut table: Vec<&str> = Vec::new();
    for line in doc.lines().chain(std::iter::once("")) {
        if line.trim_start().starts_with('|') {
            table.push(line);
        } else {
            let is_routes_table = table
                .first()
                .is_some_and(|h| h.contains("signed with") || h.contains("请求由谁签名"));
            if is_routes_table
                && table.iter().any(|l| {
                    l.split('|')
                        .any(|cell| cell.trim().trim_matches('`') == name)
                })
            {
                return true;
            }
            table.clear();
        }
    }
    false
}

fn whole_name_in_doc(doc: &str, name: &str) -> bool {
    doc.contains(&format!("`{name}`"))
        || doc.lines().any(|l| {
            l.trim_start().starts_with('|')
                && l.split('|').any(|cell| cell.trim() == name)
        })
}
