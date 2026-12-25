//! Data keys sealed on chain to an agent (the iData `sealedKey`).
//!
//! Two forms, told apart by their first bytes: hybrid (`hybrid_kem`), sealed to the agent's
//! agentSeal key and its ML-KEM key together, and ECIES to agentSeal alone, which a quantum
//! computer opens.
//!
//! LEGACY(ecies-data-key): the ECIES form. An agent that has it moves to a new data key at a
//! confirmed start (sealed/internal/uploader/rekey.go). Once no agent on any chain has an
//! ECIES `sealedKey`, delete every piece marked so (`git grep -n 'LEGACY(ecies-data-key)'`).

use alloy::primitives::Bytes;

use crate::hybrid_kem::{self, KemKeyPair, Recipient};
use crate::traits::CryptoModule;
use crate::types::{AgentSealKeyPair, SealId};

/// `data_key` sealed to the agent of `seal_id` in the hybrid form.
pub async fn seal(
    crypto: &dyn CryptoModule,
    seal_id: SealId,
    agent_seal: &AgentSealKeyPair,
    data_key: &[u8],
) -> anyhow::Result<Bytes> {
    seal_to(agent_seal, &kem_key(crypto, seal_id).await?, data_key)
}

/// Each of `sealed`, data keys sealed to the agent `from`, sealed to the agent `to` instead.
///
/// Each keeps its form. An ECIES key can be opened from what the chain already shows, so its
/// data key stays exposed whatever it is sealed with next; sealed as hybrid it would only look
/// moved, and the agent would never replace it.
pub async fn reseal(
    crypto: &dyn CryptoModule,
    from: (SealId, &AgentSealKeyPair),
    to: (SealId, &AgentSealKeyPair),
    sealed: &[Bytes],
) -> anyhow::Result<Vec<Bytes>> {
    let kems = if sealed.iter().any(|key| hybrid_kem::is_hybrid(key)) {
        Some((kem_key(crypto, from.0).await?, kem_key(crypto, to.0).await?))
    } else {
        None
    };
    sealed
        .iter()
        .map(|key| match &kems {
            Some((from_kem, to_kem)) if hybrid_kem::is_hybrid(key) => {
                let data_key = hybrid_kem::open(
                    &from.1.priv_key,
                    from_kem,
                    hybrid_kem::CONTEXT_DATA_KEY,
                    key,
                )?;
                seal_to(to.1, to_kem, &data_key)
            }
            // LEGACY(ecies-data-key)
            _ => {
                let data_key = crypto.ecies_decrypt(key, &from.1.priv_key)?;
                Ok(crypto.ecies_encrypt(&data_key, &to.1.pub_key)?.into())
            }
        })
        .collect()
}

async fn kem_key(crypto: &dyn CryptoModule, seal_id: SealId) -> anyhow::Result<KemKeyPair> {
    Ok(hybrid_kem::agent_kem_key(
        &crypto.derive_pq_root(seal_id).await?,
    ))
}

fn seal_to(
    agent_seal: &AgentSealKeyPair,
    kem: &KemKeyPair,
    data_key: &[u8],
) -> anyhow::Result<Bytes> {
    Ok(hybrid_kem::seal(
        Recipient {
            ec_public_key: &agent_seal.pub_key,
            kem_public_key: kem.public_key(),
        },
        hybrid_kem::CONTEXT_DATA_KEY,
        data_key,
    )?
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::RealCrypto;

    #[tokio::test]
    async fn reseal_keeps_each_keys_form() {
        let crypto = RealCrypto::new_for_test([1u8; 32]);
        let (a, b) = (SealId::repeat_byte(1), SealId::repeat_byte(2));
        let from = crypto.derive_agent_seal(a).await.unwrap();
        let to = crypto.derive_agent_seal(b).await.unwrap();
        let hybrid = seal(&crypto, a, &from, &[7u8; 32]).await.unwrap();
        let ecies: Bytes = crypto
            .ecies_encrypt(&[8u8; 32], &from.pub_key)
            .unwrap()
            .into();

        let out = reseal(&crypto, (a, &from), (b, &to), &[hybrid.clone(), ecies])
            .await
            .unwrap();

        let kem = kem_key(&crypto, b).await.unwrap();
        let open =
            |key: &[u8]| hybrid_kem::open(&to.priv_key, &kem, hybrid_kem::CONTEXT_DATA_KEY, key);
        assert_eq!(open(&out[0]).unwrap(), [7u8; 32]);
        assert!(open(&hybrid).is_err(), "sealed to the other agent");
        assert!(!hybrid_kem::is_hybrid(&out[1]));
        assert_eq!(
            crypto.ecies_decrypt(&out[1], &to.priv_key).unwrap(),
            [8u8; 32]
        );
    }

    #[tokio::test]
    async fn a_damaged_key_is_an_error() {
        let crypto = RealCrypto::new_for_test([1u8; 32]);
        let id = SealId::repeat_byte(1);
        let kp = crypto.derive_agent_seal(id).await.unwrap();
        let mut hybrid = seal(&crypto, id, &kp, &[7u8; 32]).await.unwrap().to_vec();
        *hybrid.last_mut().unwrap() ^= 1;
        for bad in [Bytes::from(hybrid), Bytes::from(vec![4u8; 40])] {
            assert!(reseal(&crypto, (id, &kp), (id, &kp), &[bad]).await.is_err());
        }
    }
}
