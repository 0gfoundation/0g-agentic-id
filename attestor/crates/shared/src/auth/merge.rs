//! agentSeal signature for `POST /merge/keys` — a clone's sealed asking for
//! its source's current data keys before an upstream merge
//! (docs/clone-merge.md).
//!
//! Same scheme as `/status`: the container signs a canonical string with
//! its `agentSeal_priv` over the raw keccak256 (no EIP-191 prefix — a
//! machine-to-machine signature, no wallet UI involved).
//!
//! Canonical format:
//!   "MergeKeys.v1:0x<seal>:<unix seconds>"
//!
//! The `"MergeKeys.v1:"` prefix is the domain tag: the signature cannot be
//! replayed as a status report or a boot claim. A replay inside the time
//! window only returns keys sealed to the same clone's agentSeal again.

use crate::traits::CryptoModule;
use crate::types::MergeKeysRequest;
use alloy::primitives::{keccak256, Address};

/// How far the request's timestamp may sit from the attestor's clock.
pub const MERGE_KEYS_MAX_SKEW_SECS: i64 = 300;

pub fn canonical_message(req: &MergeKeysRequest) -> String {
    format!(
        "MergeKeys.v1:0x{}:{}",
        hex::encode(req.seal_id),
        req.timestamp
    )
}

/// Checks the timestamp window and that the clone's agentSeal signed the
/// canonical message.
pub fn verify_merge_keys_request(
    req: &MergeKeysRequest,
    expected_signer: Address,
    now_unix: i64,
    crypto: &dyn CryptoModule,
) -> anyhow::Result<()> {
    if now_unix.abs_diff(req.timestamp) > MERGE_KEYS_MAX_SKEW_SECS.unsigned_abs() {
        anyhow::bail!(
            "timestamp {} is more than {MERGE_KEYS_MAX_SKEW_SECS}s from the attestor clock",
            req.timestamp
        );
    }
    let digest = keccak256(canonical_message(req).as_bytes()).0;
    let recovered = crypto
        .recover_signer(&digest, req.agent_seal_signature.as_ref())
        .map_err(|e| anyhow::anyhow!("recover_signer failed: {e}"))?;
    if recovered != expected_signer {
        anyhow::bail!("signer mismatch (recovered {recovered}, expected {expected_signer})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::RealCrypto;
    use alloy::primitives::{Bytes, B256};
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;

    fn signed(signer: &PrivateKeySigner, seal_id: B256, timestamp: i64) -> MergeKeysRequest {
        let mut req = MergeKeysRequest {
            seal_id,
            timestamp,
            agent_seal_signature: Bytes::new(),
            block: None,
            status_binding: None,
        };
        let digest = keccak256(canonical_message(&req).as_bytes());
        let sig = signer.sign_hash_sync(&digest).unwrap();
        req.agent_seal_signature = Bytes::from(sig.as_bytes().to_vec());
        req
    }

    #[test]
    fn canonical_message_format() {
        let req = MergeKeysRequest {
            seal_id: B256::repeat_byte(0xab),
            timestamp: 1_765_000_000,
            agent_seal_signature: Bytes::new(),
            block: None,
            status_binding: None,
        };
        assert_eq!(
            canonical_message(&req),
            format!("MergeKeys.v1:0x{}:1765000000", "ab".repeat(32))
        );
    }

    #[test]
    fn accepts_the_seal_signature_inside_the_window() {
        let crypto = RealCrypto::new_for_test([0x42u8; 32]);
        let signer = PrivateKeySigner::random();
        let req = signed(&signer, B256::repeat_byte(1), 1_000);
        verify_merge_keys_request(
            &req,
            signer.address(),
            1_000 + MERGE_KEYS_MAX_SKEW_SECS,
            &crypto,
        )
        .expect("in window");
    }

    #[test]
    fn rejects_another_signer_a_stale_timestamp_and_a_changed_seal() {
        let crypto = RealCrypto::new_for_test([0x42u8; 32]);
        let signer = PrivateKeySigner::random();
        let req = signed(&signer, B256::repeat_byte(1), 1_000);

        let other = PrivateKeySigner::random();
        assert!(verify_merge_keys_request(&req, other.address(), 1_000, &crypto).is_err());
        assert!(verify_merge_keys_request(
            &req,
            signer.address(),
            1_000 + MERGE_KEYS_MAX_SKEW_SECS + 1,
            &crypto
        )
        .is_err());

        let mut extreme = req.clone();
        extreme.timestamp = i64::MIN;
        assert!(verify_merge_keys_request(&extreme, signer.address(), 1_000, &crypto).is_err());

        let mut moved = req.clone();
        moved.seal_id = B256::repeat_byte(2);
        assert!(verify_merge_keys_request(&moved, signer.address(), 1_000, &crypto).is_err());
    }
}
