//! Hybrid public-key encryption: secp256k1 ECDH and ML-KEM-768 together, then AES-256-GCM.
//!
//! What the attestor hands a container, and the data keys sealed on chain to an agent, are
//! encrypted to secp256k1 keys (ECIES). The public halves are public, and a quantum computer
//! can turn a public key into its private key: everything sent that way can be recorded today
//! and opened then.
//!
//! Here the encryption key is derived from two shared secrets at once: an elliptic-curve one,
//! as before, and one from ML-KEM-768 (FIPS 203), a lattice-based KEM that no known quantum
//! algorithm breaks. Reading a message takes both. Keeping the elliptic-curve half means a
//! flaw found in ML-KEM, a young standard, costs nothing against today's attackers.
//!
//! ```text
//! blob     = MAGIC "0gHK" ‖ VERSION 0x01 ‖ eph_pk (65) ‖ kem_ct (1088) ‖ AES-256-GCM(plaintext) ‖ tag (16)
//!
//! ss_ec    = x-coordinate of eph_sk · recipient_ec_pk                         (32)
//! ss_kem   = ML-KEM-768 shared key, kem_ct encapsulated to recipient_kem_pk   (32)
//! key ‖ iv = HKDF-SHA256(salt: none,
//!                        ikm:  ss_kem ‖ ss_ec,
//!                        info: "0g-hybrid-kem-v1" ‖ u16be(len(context)) ‖ context
//!                              ‖ eph_pk ‖ kem_ct ‖ recipient_ec_pk ‖ SHA-256(recipient_kem_pk))
//!                                                                               (32 ‖ 12)
//! AAD      = MAGIC ‖ VERSION
//! ```
//!
//! Every public key is SEC1 uncompressed. The info binds both ciphertexts and both of the
//! recipient's public keys, so a ciphertext cannot be moved to another recipient or have one
//! half swapped; and the `context` — what the message is (a `CONTEXT_*` below) — so one sent
//! as one kind of message cannot be passed off as another to the same recipient. The key and
//! IV are single-use — a fresh ephemeral key and encapsulation per message — so a derived IV
//! is safe.
//!
//! The format is 0g-tapp's (`tapp-common/src/hybrid_kem.rs`), which 0g-kms also carries;
//! sealed has it in Go (`sealed/internal/hybridkem`). The known-answer vector
//! (`sealed/internal/hybridkem/testdata/vector.json`) pins it on every side.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, FromSeed, Kem, KeyExport,
    MlKem768, TryKeyInit,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// The first bytes of every hybrid ciphertext. ECIES output starts with 0x04 (its ephemeral
/// key, uncompressed), so the two are told apart by their first byte.
pub const MAGIC: [u8; 4] = *b"0gHK";
pub const VERSION: u8 = 1;
/// An ML-KEM-768 encapsulation (public) key.
pub const KEM_PUBLIC_KEY_LEN: usize = 1184;
const EC_PUBLIC_KEY_LEN: usize = 65;
const KEM_CIPHERTEXT_LEN: usize = 1088;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + 1;
/// What a hybrid ciphertext adds to its plaintext.
pub const OVERHEAD: usize = HEADER_LEN + EC_PUBLIC_KEY_LEN + KEM_CIPHERTEXT_LEN + TAG_LEN;
const INFO_LABEL: &[u8] = b"0g-hybrid-kem-v1";

/// The payloads of a `/provision` answer, each its own kind of message.
pub const CONTEXT_PROVISION_AGENT_SEAL: &[u8] = b"0g-agentdna/provision/agent-seal";
pub const CONTEXT_PROVISION_PQ_ROOT: &[u8] = b"0g-agentdna/provision/pq-root";
pub const CONTEXT_PROVISION_SETTINGS: &[u8] = b"0g-agentdna/provision/settings";
pub const CONTEXT_PROVISION_CREDENTIALS: &[u8] = b"0g-agentdna/provision/credentials";
pub const CONTEXT_PROVISION_STATUS: &[u8] = b"0g-agentdna/provision/status-binding";
pub const CONTEXT_PROVISION_STORAGE: &[u8] = b"0g-agentdna/provision/storage";
/// An iData data key sealed to an agent (its agentSeal key and its ML-KEM key): the hybrid
/// form of the on-chain `sealedKey`.
pub const CONTEXT_DATA_KEY: &[u8] = b"0g-agentdna/data-key";

/// The ML-KEM-768 key pair of an agent, from its post-quantum root
/// (`CryptoModule::derive_pq_root`): seed `d ‖ z` = HKDF-SHA256(salt: none, ikm: root,
/// info: "0g-agentdna/ml-kem-768/v1"), 64 bytes. Frozen: data keys are sealed to it on chain.
/// sealed derives the same pair (sealed/internal/hybridkem, `AgentKey`).
pub fn agent_kem_key(pq_root: &[u8; 32]) -> KemKeyPair {
    let mut seed = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, pq_root)
        .expand(b"0g-agentdna/ml-kem-768/v1", &mut *seed)
        .expect("64 bytes is within HKDF-SHA256's output limit");
    KemKeyPair::from_seed(&seed)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("not a hybrid ciphertext")]
    NotHybrid,
    #[error("hybrid ciphertext version {0} is not supported")]
    UnsupportedVersion(u8),
    #[error("hybrid ciphertext is truncated")]
    Truncated,
    #[error("not a secp256k1 key")]
    InvalidEcKey,
    #[error("not an ML-KEM-768 public key")]
    InvalidKemKey,
    #[error("hybrid ciphertext does not decrypt (wrong recipient or context, or altered)")]
    Decrypt,
    #[error("hybrid encryption failed")]
    Encrypt,
}

/// An ML-KEM-768 key pair: the post-quantum half of a hybrid recipient.
pub struct KemKeyPair {
    dk: DecapsulationKey768,
    ek: Vec<u8>,
}

impl KemKeyPair {
    /// A fresh random key pair.
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        Self::from_parts(dk, ek)
    }

    /// The key pair a 64-byte seed determines (FIPS 203 `d ‖ z`), for a key that must be
    /// re-derivable — from an app's root secret, say. The seed is as secret as the key.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let mut s = ml_kem::Seed::from(*seed);
        let (dk, ek) = MlKem768::from_seed(&s);
        s.as_mut_slice().zeroize();
        Self::from_parts(dk, ek)
    }

    fn from_parts(dk: DecapsulationKey768, ek: EncapsulationKey768) -> Self {
        Self {
            dk,
            ek: ek.to_bytes().to_vec(),
        }
    }

    /// The encapsulation key, [`KEM_PUBLIC_KEY_LEN`] bytes: what senders seal to.
    pub fn public_key(&self) -> &[u8] {
        &self.ek
    }
}

/// What a sender needs of a recipient: both public keys.
#[derive(Clone, Copy, Debug)]
pub struct Recipient<'a> {
    /// secp256k1, SEC1 (compressed or uncompressed).
    pub ec_public_key: &'a [u8],
    /// ML-KEM-768 encapsulation key, [`KEM_PUBLIC_KEY_LEN`] bytes.
    pub kem_public_key: &'a [u8],
}

/// Whether `bytes` is an ML-KEM-768 public key this module can seal to — checked before
/// anything expensive is done for a request that carries one.
pub fn check_kem_public_key(bytes: &[u8]) -> Result<(), Error> {
    parse_kem_public_key(bytes).map(|_| ())
}

/// SHA-256 of an ML-KEM public key: what a signature that vouches for one signs.
pub fn kem_public_key_digest(kem_public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(kem_public_key).into()
}

/// Whether `blob` claims to be a hybrid ciphertext (any version). ECIES output never does.
pub fn is_hybrid(blob: &[u8]) -> bool {
    blob.len() >= MAGIC.len() && blob[..MAGIC.len()] == MAGIC
}

/// Encrypt `plaintext` to `to`, as a message of kind `context` (a `CONTEXT_*`).
pub fn seal(to: Recipient<'_>, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let ek = parse_kem_public_key(to.kem_public_key)?;
    let (kem_ct, mut ss_kem) = ek.encapsulate();
    let eph = SecretKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
    let blob = seal_with(
        to,
        context,
        plaintext,
        &eph,
        kem_ct.as_slice(),
        ss_kem.as_slice(),
    );
    ss_kem.as_mut_slice().zeroize();
    blob
}

/// The deterministic part of [`seal`], with the ephemeral key and the encapsulation given.
fn seal_with(
    to: Recipient<'_>,
    context: &[u8],
    plaintext: &[u8],
    eph: &SecretKey,
    kem_ct: &[u8],
    ss_kem: &[u8],
) -> Result<Vec<u8>, Error> {
    let recipient_ec =
        PublicKey::from_sec1_bytes(to.ec_public_key).map_err(|_| Error::InvalidEcKey)?;
    let ss_ec = ecdh(eph, &recipient_ec);
    let eph_pk = eph.public_key().to_encoded_point(false);
    let cipher = cipher(
        context,
        ss_kem,
        ss_ec.as_slice(),
        eph_pk.as_bytes(),
        kem_ct,
        recipient_ec.to_encoded_point(false).as_bytes(),
        to.kem_public_key,
    );

    let mut blob = Vec::with_capacity(OVERHEAD + plaintext.len());
    blob.extend_from_slice(&MAGIC);
    blob.push(VERSION);
    blob.extend_from_slice(eph_pk.as_bytes());
    blob.extend_from_slice(kem_ct);
    let sealed = cipher
        .0
        .encrypt(
            &cipher.1,
            Payload {
                msg: plaintext,
                aad: &blob[..HEADER_LEN],
            },
        )
        .map_err(|_| Error::Encrypt)?;
    blob.extend_from_slice(&sealed);
    Ok(blob)
}

/// Decrypt a hybrid ciphertext sealed to (`ec_secret`'s public key, `kem`'s public key) as a
/// message of kind `context`. One sealed under another context does not decrypt.
pub fn open(
    ec_secret: &[u8],
    kem: &KemKeyPair,
    context: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, Error> {
    if !is_hybrid(blob) {
        return Err(Error::NotHybrid);
    }
    if blob.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if blob[MAGIC.len()] != VERSION {
        return Err(Error::UnsupportedVersion(blob[MAGIC.len()]));
    }
    if blob.len() < OVERHEAD {
        return Err(Error::Truncated);
    }
    let secret = SecretKey::from_slice(ec_secret).map_err(|_| Error::InvalidEcKey)?;
    let (header, rest) = blob.split_at(HEADER_LEN);
    let (eph_pk, rest) = rest.split_at(EC_PUBLIC_KEY_LEN);
    let (kem_ct, sealed) = rest.split_at(KEM_CIPHERTEXT_LEN);

    let eph = PublicKey::from_sec1_bytes(eph_pk).map_err(|_| Error::Decrypt)?;
    let ss_ec = ecdh(&secret, &eph);
    let ss_kem = Zeroizing::new(
        kem.dk
            .decapsulate_slice(kem_ct)
            .map_err(|_| Error::Truncated)?
            .to_vec(),
    );
    let cipher = cipher(
        context,
        &ss_kem,
        ss_ec.as_slice(),
        eph_pk,
        kem_ct,
        secret.public_key().to_encoded_point(false).as_bytes(),
        kem.public_key(),
    );
    cipher
        .0
        .decrypt(
            &cipher.1,
            Payload {
                msg: sealed,
                aad: header,
            },
        )
        .map_err(|_| Error::Decrypt)
}

fn parse_kem_public_key(bytes: &[u8]) -> Result<EncapsulationKey768, Error> {
    EncapsulationKey768::new_from_slice(bytes).map_err(|_| Error::InvalidKemKey)
}

fn ecdh(secret: &SecretKey, public: &PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

/// The AEAD key and IV for one message. See the module documentation for the layout.
fn cipher(
    context: &[u8],
    ss_kem: &[u8],
    ss_ec: &[u8],
    eph_pk: &[u8],
    kem_ct: &[u8],
    recipient_ec_pk: &[u8],
    recipient_kem_pk: &[u8],
) -> (Aes256Gcm, Nonce<aes_gcm::aead::consts::U12>) {
    let okm = key_and_iv(
        context,
        ss_kem,
        ss_ec,
        eph_pk,
        kem_ct,
        recipient_ec_pk,
        recipient_kem_pk,
    );
    let aead = Aes256Gcm::new_from_slice(&okm[..32]).expect("32-byte key");
    (aead, *Nonce::from_slice(&okm[32..]))
}

/// key ‖ iv = HKDF-SHA256(ikm: ss_kem ‖ ss_ec, info: label ‖ u16be(len(context)) ‖ context ‖
/// eph_pk ‖ kem_ct ‖ recipient_ec_pk ‖ SHA-256(recipient_kem_pk)), 44 bytes.
fn key_and_iv(
    context: &[u8],
    ss_kem: &[u8],
    ss_ec: &[u8],
    eph_pk: &[u8],
    kem_ct: &[u8],
    recipient_ec_pk: &[u8],
    recipient_kem_pk: &[u8],
) -> Zeroizing<[u8; 44]> {
    let ikm = Zeroizing::new([ss_kem, ss_ec].concat());
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = Zeroizing::new([0u8; 44]);
    let context_len = u16::try_from(context.len())
        .expect("contexts are short constants")
        .to_be_bytes();
    hk.expand_multi_info(
        &[
            INFO_LABEL,
            &context_len,
            context,
            eph_pk,
            kem_ct,
            recipient_ec_pk,
            &kem_public_key_digest(recipient_kem_pk),
        ],
        &mut *okm,
    )
    .expect("44 bytes is within HKDF-SHA256's output limit");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: &[u8] = CONTEXT_PROVISION_AGENT_SEAL;

    struct Party {
        ec: SecretKey,
        ec_pk: Vec<u8>,
        kem: KemKeyPair,
    }

    fn party(ec: [u8; 32], kem_seed: [u8; 64]) -> Party {
        let ec = SecretKey::from_slice(&ec).unwrap();
        Party {
            ec_pk: ec.public_key().to_encoded_point(false).as_bytes().to_vec(),
            ec,
            kem: KemKeyPair::from_seed(&kem_seed),
        }
    }

    impl Party {
        fn recipient(&self) -> Recipient<'_> {
            Recipient {
                ec_public_key: &self.ec_pk,
                kem_public_key: self.kem.public_key(),
            }
        }
        fn open(&self, blob: &[u8]) -> Result<Vec<u8>, Error> {
            open(&self.ec.to_bytes(), &self.kem, CTX, blob)
        }
    }

    #[test]
    fn round_trip() {
        let bob = party([0x11; 32], [0x22; 64]);
        let blob = seal(bob.recipient(), CTX, b"app key").unwrap();
        assert!(is_hybrid(&blob));
        assert_eq!(blob.len(), OVERHEAD + b"app key".len());
        assert_eq!(bob.open(&blob).unwrap(), b"app key");
        // Fresh randomness per message.
        assert_ne!(seal(bob.recipient(), CTX, b"app key").unwrap(), blob);
    }

    #[test]
    fn a_compressed_ec_key_seals_to_the_same_recipient() {
        let bob = party([0x11; 32], [0x22; 64]);
        let compressed = bob
            .ec
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let blob = seal(
            Recipient {
                ec_public_key: &compressed,
                kem_public_key: bob.kem.public_key(),
            },
            CTX,
            b"x",
        )
        .unwrap();
        assert_eq!(bob.open(&blob).unwrap(), b"x");
    }

    #[test]
    fn only_the_holder_of_both_keys_opens_it() {
        let bob = party([0x11; 32], [0x22; 64]);
        let blob = seal(bob.recipient(), CTX, b"secret").unwrap();
        // Right EC key, wrong KEM key; wrong EC key, right KEM key.
        let half_ec = Party {
            kem: KemKeyPair::from_seed(&[0x99; 64]),
            ..party([0x11; 32], [0x22; 64])
        };
        let half_kem = party([0x55; 32], [0x22; 64]);
        assert_eq!(half_ec.open(&blob), Err(Error::Decrypt));
        assert_eq!(half_kem.open(&blob), Err(Error::Decrypt));
    }

    #[test]
    fn any_altered_byte_is_refused() {
        let bob = party([0x11; 32], [0x22; 64]);
        let blob = seal(bob.recipient(), CTX, b"secret").unwrap();
        // Header, ephemeral key, KEM ciphertext, AEAD body: every region is bound.
        for i in [
            5,
            40,
            HEADER_LEN + EC_PUBLIC_KEY_LEN + 7,
            blob.len() - 20,
            blob.len() - 1,
        ] {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(bob.open(&bad).is_err(), "byte {i} altered and still opened");
        }
        let mut wrong_version = blob.clone();
        wrong_version[4] = 2;
        assert_eq!(bob.open(&wrong_version), Err(Error::UnsupportedVersion(2)));
        assert_eq!(bob.open(&blob[..OVERHEAD - 1]), Err(Error::Truncated));
    }

    #[test]
    fn ecies_output_is_not_taken_for_hybrid() {
        // ECIES (eciesjs format) starts with its uncompressed ephemeral key, 0x04.
        let ecies_like = [&[0x04u8][..], &[0u8; 200]].concat();
        assert!(!is_hybrid(&ecies_like));
        let bob = party([0x11; 32], [0x22; 64]);
        assert_eq!(bob.open(&ecies_like), Err(Error::NotHybrid));
    }

    #[test]
    fn a_message_opens_only_under_the_context_it_was_sealed_for() {
        let bob = party([0x11; 32], [0x22; 64]);
        let blob = seal(bob.recipient(), CONTEXT_PROVISION_SETTINGS, b"share").unwrap();
        assert_eq!(
            open(&bob.ec.to_bytes(), &bob.kem, CONTEXT_PROVISION_SETTINGS, &blob).unwrap(),
            b"share"
        );
        for other in [
            CONTEXT_PROVISION_AGENT_SEAL,
            CONTEXT_PROVISION_CREDENTIALS,
            CONTEXT_DATA_KEY,
            b"".as_slice(),
        ] {
            assert_eq!(
                open(&bob.ec.to_bytes(), &bob.kem, other, &blob),
                Err(Error::Decrypt)
            );
        }
    }

    #[test]
    fn a_kem_public_key_is_checked_on_its_own() {
        assert_eq!(
            check_kem_public_key(KemKeyPair::generate().public_key()),
            Ok(())
        );
        assert_eq!(check_kem_public_key(&[0u8; 12]), Err(Error::InvalidKemKey));
    }

    #[test]
    fn a_bad_recipient_key_is_refused_before_anything_is_sent() {
        let bob = party([0x11; 32], [0x22; 64]);
        assert_eq!(
            seal(
                Recipient {
                    ec_public_key: b"nope",
                    kem_public_key: bob.kem.public_key()
                },
                CTX,
                b"x"
            ),
            Err(Error::InvalidEcKey)
        );
        assert_eq!(
            seal(
                Recipient {
                    ec_public_key: &bob.ec_pk,
                    kem_public_key: &[0u8; 100]
                },
                CTX,
                b"x"
            ),
            Err(Error::InvalidKemKey)
        );
    }

    #[test]
    fn a_seed_determines_the_kem_key() {
        assert_eq!(
            KemKeyPair::from_seed(&[1; 64]).public_key(),
            KemKeyPair::from_seed(&[1; 64]).public_key()
        );
        assert_ne!(
            KemKeyPair::from_seed(&[1; 64]).public_key(),
            KemKeyPair::from_seed(&[2; 64]).public_key()
        );
        assert_eq!(
            KemKeyPair::generate().public_key().len(),
            KEM_PUBLIC_KEY_LEN
        );
    }

    /// Pins the wire format, on 0g-tapp's own vector (its context, `0g-kms/app-key`), and the
    /// derivation of an agent's key. sealed reads the same file.
    #[test]
    fn known_answer() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../sealed/internal/hybridkem/testdata/vector.json"
        ))
        .unwrap();
        let text = |k: &str| vector[k].as_str().unwrap().to_owned();
        const KMS_APP_KEY: &[u8] = b"0g-kms/app-key";
        let bob = party([0x11; 32], [0x22; 64]);
        let eph = SecretKey::from_slice(&[0x33; 32]).unwrap();
        let ek = parse_kem_public_key(bob.kem.public_key()).unwrap();
        let (kem_ct, ss_kem) = ek.encapsulate_deterministic(&ml_kem::B32::from([0x44; 32]));
        let blob = seal_with(
            bob.recipient(),
            KMS_APP_KEY,
            b"0g hybrid kem v1",
            &eph,
            kem_ct.as_slice(),
            ss_kem.as_slice(),
        )
        .unwrap();
        assert_eq!(
            open(&bob.ec.to_bytes(), &bob.kem, KMS_APP_KEY, &blob).unwrap(),
            b"0g hybrid kem v1"
        );
        // The two digests 0g-tapp and 0g-kms pin.
        assert_eq!(
            hex::encode(Sha256::digest(bob.kem.public_key())),
            "35818cf22b7ec19f99e196636a482c55a7b33aa58764d0fdf00d5b456876d23f"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&blob)),
            "c7a4d39cc5e258b4bc4967af4f740c8efbbbdd07f7571beb8a7d95aea242c1cd"
        );
        assert_eq!(hex::encode(&blob), text("blob"));
        assert_eq!(
            hex::encode(Sha256::digest(agent_kem_key(&[0x55; 32]).public_key())),
            text("agent_kem_public_key_sha256")
        );
    }
}
