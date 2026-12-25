// Package hybridkem is hybrid public-key encryption: secp256k1 ECDH and
// ML-KEM-768 (FIPS 203) together, then AES-256-GCM. Reading a message takes
// both private keys, so neither a quantum computer (which breaks secp256k1)
// nor a flaw found in ML-KEM is enough alone.
//
//	blob     = "0gHK" ‖ 0x01 ‖ eph_pk (65) ‖ kem_ct (1088) ‖ AES-256-GCM(plaintext) ‖ tag (16)
//
//	ss_ec    = x-coordinate of eph_sk · recipient_ec_pk                         (32)
//	ss_kem   = ML-KEM-768 shared key, kem_ct encapsulated to recipient_kem_pk   (32)
//	key ‖ iv = HKDF-SHA256(salt: none,
//	                       ikm:  ss_kem ‖ ss_ec,
//	                       info: "0g-hybrid-kem-v1" ‖ u16be(len(context)) ‖ context
//	                             ‖ eph_pk ‖ kem_ct ‖ recipient_ec_pk ‖ SHA-256(recipient_kem_pk))
//	AAD      = "0gHK" ‖ 0x01
//
// secp256k1 keys are SEC1 uncompressed. The attestor's copy is
// attestor/crates/shared/src/hybrid_kem.rs, which follows 0g-tapp's
// tapp-common/src/hybrid_kem.rs; testdata/vector.json pins the format on both
// sides.
package hybridkem

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/crypto"
)

// The kinds of message. One sealed as one kind does not open as another.
const (
	ContextProvisionAgentSeal   = "0g-agentdna/provision/agent-seal"
	ContextProvisionPQRoot      = "0g-agentdna/provision/pq-root"
	ContextProvisionSettings    = "0g-agentdna/provision/settings"
	ContextProvisionCredentials = "0g-agentdna/provision/credentials"
	ContextProvisionStatus      = "0g-agentdna/provision/status-binding"
	ContextProvisionStorage     = "0g-agentdna/provision/storage"
	// ContextDataKey is an iData data key sealed to an agent: the hybrid form
	// of the on-chain sealedKey.
	ContextDataKey = "0g-agentdna/data-key"
)

const (
	magic     = "0gHK"
	version   = 1
	headerLen = len(magic) + 1
	ecKeyLen  = 65
	tagLen    = 16
	infoLabel = "0g-hybrid-kem-v1"
	// Overhead is what a hybrid ciphertext adds to its plaintext.
	Overhead = headerLen + ecKeyLen + mlkem.CiphertextSize768 + tagLen
	// RootSize is the size of an agent's post-quantum root.
	RootSize = 32
)

var errDecrypt = errors.New("hybrid ciphertext does not decrypt (wrong recipient or context, or altered)")

// Key is an ML-KEM-768 key pair, the post-quantum half of a recipient.
type Key struct {
	dk  *mlkem.DecapsulationKey768
	pub []byte
}

// Generate returns a fresh random key pair.
func Generate() (*Key, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return newKey(dk), nil
}

// FromSeed returns the key pair a 64-byte seed (FIPS 203 d ‖ z) determines.
func FromSeed(seed []byte) (*Key, error) {
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	return newKey(dk), nil
}

// AgentKey returns an agent's key pair from the post-quantum root /provision
// hands it: seed = HKDF-SHA256(salt: none, ikm: root, info:
// "0g-agentdna/ml-kem-768/v1"), 64 bytes. Frozen: data keys are sealed to it
// on chain. The attestor's copy is hybrid_kem::agent_kem_key.
func AgentKey(root []byte) (*Key, error) {
	if len(root) != RootSize {
		return nil, fmt.Errorf("post-quantum root must be %d bytes, got %d", RootSize, len(root))
	}
	seed, err := hkdf.Key(sha256.New, root, nil, "0g-agentdna/ml-kem-768/v1", mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return FromSeed(seed)
}

func newKey(dk *mlkem.DecapsulationKey768) *Key {
	return &Key{dk: dk, pub: dk.EncapsulationKey().Bytes()}
}

// Public returns the 1184-byte encapsulation key senders seal to.
func (k *Key) Public() []byte { return bytes.Clone(k.pub) }

// IsHybrid reports whether blob claims to be a hybrid ciphertext (of any
// version). ECIES output never does: it starts with 0x04.
func IsHybrid(blob []byte) bool { return bytes.HasPrefix(blob, []byte(magic)) }

// Seal encrypts plaintext as a message of kind context to a secp256k1 key
// (SEC1, compressed or not) and an ML-KEM-768 encapsulation key together.
func Seal(ecPub, kemPub []byte, context string, plaintext []byte) ([]byte, error) {
	to, err := parseEC(ecPub)
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(kemPub)
	if err != nil {
		return nil, fmt.Errorf("not an ML-KEM-768 public key: %w", err)
	}
	eph, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	ssKEM, kemCT := ek.Encapsulate()
	ephPub := crypto.FromECDSAPub(&eph.PublicKey)
	aead, iv, err := newCipher(context, ssKEM, ecdh(eph, to), ephPub, kemCT, crypto.FromECDSAPub(to), kemPub)
	if err != nil {
		return nil, err
	}
	blob := make([]byte, 0, Overhead+len(plaintext))
	blob = append(append(blob, magic...), version)
	blob = append(append(blob, ephPub...), kemCT...)
	return aead.Seal(blob, iv, plaintext, bytes.Clone(blob[:headerLen])), nil
}

// Open decrypts a message of kind context sealed to ecPriv's public key and k.
func Open(ecPriv []byte, k *Key, context string, blob []byte) ([]byte, error) {
	switch {
	case !IsHybrid(blob):
		return nil, errors.New("not a hybrid ciphertext")
	case k == nil:
		return nil, errors.New("hybrid ciphertext, and no ML-KEM key to open it with")
	case len(blob) >= headerLen && blob[headerLen-1] != version:
		return nil, fmt.Errorf("hybrid ciphertext version %d is not supported", blob[headerLen-1])
	case len(blob) < Overhead:
		return nil, errors.New("hybrid ciphertext is truncated")
	}
	priv, err := crypto.ToECDSA(ecPriv)
	if err != nil {
		return nil, errors.New("not a secp256k1 private key")
	}
	ephPub, rest := blob[headerLen:headerLen+ecKeyLen], blob[headerLen+ecKeyLen:]
	kemCT, sealed := rest[:mlkem.CiphertextSize768], rest[mlkem.CiphertextSize768:]
	eph, err := crypto.UnmarshalPubkey(ephPub)
	if err != nil {
		return nil, errDecrypt
	}
	ssKEM, err := k.dk.Decapsulate(kemCT)
	if err != nil {
		return nil, errDecrypt
	}
	aead, iv, err := newCipher(context, ssKEM, ecdh(priv, eph), ephPub, kemCT, crypto.FromECDSAPub(&priv.PublicKey), k.pub)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, iv, sealed, blob[:headerLen])
	if err != nil {
		return nil, errDecrypt
	}
	return plaintext, nil
}

func parseEC(b []byte) (*ecdsa.PublicKey, error) {
	var pub *ecdsa.PublicKey
	var err error
	if len(b) == 33 {
		pub, err = crypto.DecompressPubkey(b)
	} else {
		pub, err = crypto.UnmarshalPubkey(b)
	}
	if err != nil {
		return nil, fmt.Errorf("not a secp256k1 public key: %w", err)
	}
	return pub, nil
}

// ecdh is the 32-byte x-coordinate of priv · pub. pub is on the curve: both
// parsers check it.
func ecdh(priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) []byte {
	x, _ := crypto.S256().ScalarMult(pub.X, pub.Y, crypto.FromECDSA(priv))
	return x.FillBytes(make([]byte, 32))
}

func newCipher(context string, ssKEM, ssEC, ephPub, kemCT, ecPub, kemPub []byte) (cipher.AEAD, []byte, error) {
	kemDigest := sha256.Sum256(kemPub)
	info := append([]byte(infoLabel), 0, 0)
	binary.BigEndian.PutUint16(info[len(infoLabel):], uint16(len(context)))
	info = append(info, context...)
	for _, part := range [][]byte{ephPub, kemCT, ecPub, kemDigest[:]} {
		info = append(info, part...)
	}
	ikm := append(bytes.Clone(ssKEM), ssEC...)
	defer clear(ikm)
	okm, err := hkdf.Key(sha256.New, ikm, nil, string(info), 44)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, okm[32:], err
}
