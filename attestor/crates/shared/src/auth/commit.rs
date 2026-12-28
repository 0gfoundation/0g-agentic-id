use crate::traits::CryptoModule;
use crate::types::SealId;
use alloy::primitives::{keccak256, Address, Bytes};
use sha2::{Digest, Sha256};

pub fn canonical_message(seal_id: SealId, token: &str, payload: &str) -> String {
    format!(
        "AgentCommit.v1:0x{}:{}:{}",
        hex::encode(seal_id),
        hex::encode(Sha256::digest(token.as_bytes())),
        hex::encode(Sha256::digest(payload.as_bytes()))
    )
}

pub fn verify_commit_signature(
    seal_id: SealId,
    token: &str,
    payload: &str,
    signature: &Bytes,
    expected_signer: Address,
    crypto: &dyn CryptoModule,
) -> anyhow::Result<()> {
    let digest = keccak256(canonical_message(seal_id, token, payload).as_bytes()).0;
    let recovered = crypto
        .recover_signer(&digest, signature.as_ref())
        .map_err(|e| anyhow::anyhow!("recover_signer failed: {e}"))?;
    anyhow::ensure!(
        recovered == expected_signer,
        "signer mismatch (recovered {recovered}, expected {expected_signer})"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commits::{is_on_v2, version_of, AgentCommit, Handed, Question};
    use crate::crypto::RealCrypto;
    use crate::types::IntelligentData;
    use alloy::primitives::B256;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;

    #[test]
    fn the_signed_text_is_the_one_sealed_writes() {
        assert_eq!(
            canonical_message(B256::repeat_byte(0xab), "tok", "{}"),
            format!(
                "AgentCommit.v1:0x{}:{}:{}",
                "ab".repeat(32),
                "1a7674eb4ee78df7e1ac439a93c3fa8e3c945784d4dec9fd8e3011738b2f1d62",
                "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
            )
        );
    }

    #[test]
    fn only_the_agents_seal_over_these_very_bytes_passes() {
        let crypto = RealCrypto::new_for_test([0u8; 32]);
        let (signer, other) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let seal = B256::repeat_byte(0xab);
        let sign = |key: &PrivateKeySigner, text: &str| {
            let digest = keccak256(text.as_bytes());
            Bytes::from(key.sign_hash_sync(&digest).unwrap().as_bytes().to_vec())
        };
        let good = sign(&signer, &canonical_message(seal, "tok", "{}"));
        let check = |token: &str, payload: &str, signature: &Bytes| {
            verify_commit_signature(seal, token, payload, signature, signer.address(), &crypto)
        };
        check("tok", "{}", &good).unwrap();
        assert!(check("tok", "{} ", &good).is_err());
        assert!(check("tok2", "{}", &good).is_err());
        assert!(check("tok", "{}", &sign(&other, &canonical_message(seal, "tok", "{}"))).is_err());
        assert!(check("tok", "{}", &Bytes::from(vec![1u8; 4])).is_err());
        assert!(verify_commit_signature(
            B256::repeat_byte(1),
            "tok",
            "{}",
            &good,
            signer.address(),
            &crypto
        )
        .is_err());
    }

    #[test]
    fn the_vector_shared_with_sealed() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/agent-commit-v1.json")).unwrap();
        let text = |name: &str| v[name].as_str().unwrap().to_string();
        let commit = AgentCommit::parse(&text("payload")).unwrap();
        assert_eq!(commit.seal_id, text("seal_id").parse::<B256>().unwrap());
        assert_eq!(commit.agent_id.to_string(), text("agent_id"));
        assert_eq!(commit.last, v["last"].as_bool().unwrap());
        assert_eq!(commit.base.to_string(), text("base_version"));
        assert_eq!(commit.block, v["block"].as_u64().unwrap());
        assert_eq!(commit.version().to_string(), text("version"));
        let entries: Vec<_> = commit
            .entries
            .iter()
            .zip(&commit.sealed_keys)
            .map(|(e, key)| serde_json::json!({"description": e.description, "hash": e.data_hash, "sealed_key": key}))
            .collect();
        assert_eq!(serde_json::json!(entries), v["entries"]);
        for (name, told) in [("files", &commit.files), ("loose", &commit.loose)] {
            let mut files: Vec<_> = v[name].as_array().unwrap().clone();
            files.sort_by_key(|f| f["hash"].as_str().unwrap().to_string());
            let told: Vec<_> = told
                .iter()
                .map(|f| serde_json::json!({"account": f.account, "hash": f.hash, "size": f.size}))
                .collect();
            assert_eq!(told, files);
        }
        assert_eq!(serde_json::json!(commit.again), v["again"]);
        assert!(!commit.again.is_empty());
        let before: Vec<_> = v["base_entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| IntelligentData {
                description: e["description"].as_str().unwrap().into(),
                data_hash: e["hash"].as_str().unwrap().parse().unwrap(),
            })
            .collect();
        assert_eq!(version_of(&before), commit.base);
        assert!(!is_on_v2(&before[0].description) && is_on_v2(&before[1].description));

        let signer: PrivateKeySigner = text("agent_seal_private_key").parse().unwrap();
        assert_eq!(signer.address(), text("agent_seal").parse::<Address>().unwrap());
        let question = Handed::parse(v["question"]["payload"].as_str().unwrap()).unwrap();
        assert_eq!(
            question,
            Handed::Question(Question {
                seal_id: commit.seal_id,
                agent_id: commit.agent_id,
                last: true,
                over: Some(serde_json::json!({"stored": {
                    "APPEND_SYSTEM.md": ["", commit.entries[0].data_hash],
                    "memory/": [commit.entries[1].data_hash],
                    "skills/": [],
                }})),
                left: None
            })
        );
        for signed in [&v, &v["question"]] {
            let text = |name: &str| signed[name].as_str().unwrap();
            let token = v["status_binding"].as_str().unwrap();
            assert_eq!(
                canonical_message(commit.seal_id, token, text("payload")),
                text("message")
            );
            verify_commit_signature(
                commit.seal_id,
                token,
                text("payload"),
                &text("signature").parse().unwrap(),
                signer.address(),
                &RealCrypto::new_for_test([0u8; 32]),
            )
            .unwrap();
        }
        assert!(crate::auth::status::is_status_token(&text("status_binding")));
    }
}
