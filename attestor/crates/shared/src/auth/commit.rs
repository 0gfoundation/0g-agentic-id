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
    use crate::crypto::RealCrypto;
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
}
