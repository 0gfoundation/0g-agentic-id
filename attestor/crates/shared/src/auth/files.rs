use crate::traits::CryptoModule;
use crate::types::SealId;
use alloy::primitives::{keccak256, Address, Bytes};
use sha2::{Digest, Sha256};

pub fn canonical_message(seal_id: SealId, token: &str) -> String {
    format!(
        "AgentFiles.v1:0x{}:{}",
        hex::encode(seal_id),
        hex::encode(Sha256::digest(token.as_bytes()))
    )
}

pub fn verify_files_signature(
    seal_id: SealId,
    token: &str,
    signature: &Bytes,
    expected_signer: Address,
    crypto: &dyn CryptoModule,
) -> anyhow::Result<()> {
    let digest = keccak256(canonical_message(seal_id, token).as_bytes()).0;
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
            canonical_message(B256::repeat_byte(0xab), "tok"),
            format!(
                "AgentFiles.v1:0x{}:1a7674eb4ee78df7e1ac439a93c3fa8e3c945784d4dec9fd8e3011738b2f1d62",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn only_the_agents_seal_over_this_boot_passes() {
        let crypto = RealCrypto::new_for_test([0u8; 32]);
        let (agent, other) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let seal = B256::repeat_byte(0xab);
        let signed = |signer: &PrivateKeySigner, text: String| {
            let digest = keccak256(text.as_bytes());
            Bytes::from(signer.sign_hash_sync(&digest).unwrap().as_bytes().to_vec())
        };
        let passes = |signature: Bytes| {
            verify_files_signature(seal, "tok", &signature, agent.address(), &crypto).is_ok()
        };
        assert!(passes(signed(&agent, canonical_message(seal, "tok"))));
        assert!(!passes(signed(&other, canonical_message(seal, "tok"))));
        assert!(!passes(signed(&agent, canonical_message(seal, "another"))));
        assert!(!passes(signed(
            &agent,
            canonical_message(B256::repeat_byte(0xac), "tok")
        )));
        assert!(!passes(signed(
            &agent,
            crate::auth::commit::canonical_message(seal, "tok", "")
        )));
        assert!(!passes(Bytes::new()));
    }
}
