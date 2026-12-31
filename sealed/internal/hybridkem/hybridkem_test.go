package hybridkem

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func party(t *testing.T, ec, seed byte) (priv, pub []byte, kem *Key) {
	t.Helper()
	priv = bytes.Repeat([]byte{ec}, 32)
	key, err := crypto.ToECDSA(priv)
	if err != nil {
		t.Fatal(err)
	}
	if kem, err = FromSeed(bytes.Repeat([]byte{seed}, 64)); err != nil {
		t.Fatal(err)
	}
	return priv, crypto.CompressPubkey(&key.PublicKey), kem
}

// The attestor's known_answer test writes and reads the same file.
func TestOpensTheAttestorsVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Blob     string `json:"blob"`
		AgentKey string `json:"agent_kem_public_key_sha256"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	blob, err := hex.DecodeString(vector.Blob)
	if err != nil {
		t.Fatal(err)
	}
	// The digest 0g-tapp and 0g-kms pin.
	if got := sha256.Sum256(blob); hex.EncodeToString(got[:]) != "c7a4d39cc5e258b4bc4967af4f740c8efbbbdd07f7571beb8a7d95aea242c1cd" {
		t.Fatalf("vector blob digest %x", got)
	}
	priv, _, kem := party(t, 0x11, 0x22)
	plaintext, err := Open(priv, kem, "0g-kms/app-key", blob)
	if err != nil || string(plaintext) != "0g hybrid kem v1" {
		t.Fatalf("open: %q, %v", plaintext, err)
	}
	agent, err := AgentKey(bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(agent.Public()); hex.EncodeToString(got[:]) != vector.AgentKey {
		t.Fatalf("agent key digest %x, want %s", got, vector.AgentKey)
	}
}

func TestTakesBothKeysTheContextAndEveryByte(t *testing.T) {
	priv, pub, kem := party(t, 0x11, 0x22)
	otherPriv, _, otherKEM := party(t, 0x33, 0x44)
	blob, err := Seal(pub, kem.Public(), ContextDataKey, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !IsHybrid(blob) || len(blob) != Overhead+6 {
		t.Fatalf("blob of %d bytes", len(blob))
	}
	if got, err := Open(priv, kem, ContextDataKey, blob); err != nil || string(got) != "secret" {
		t.Fatalf("open: %q, %v", got, err)
	}
	refused := func(name string, priv []byte, k *Key, context string, blob []byte) {
		t.Helper()
		if _, err := Open(priv, k, context, blob); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	refused("other secp256k1 key", otherPriv, kem, ContextDataKey, blob)
	refused("other ML-KEM key", priv, otherKEM, ContextDataKey, blob)
	refused("no ML-KEM key", priv, nil, ContextDataKey, blob)
	refused("other context", priv, kem, ContextProvisionAgentSeal, blob)
	refused("truncated", priv, kem, ContextDataKey, blob[:Overhead-1])
	refused("magic only", priv, kem, ContextDataKey, blob[:4])
	for i := range blob {
		bad := bytes.Clone(blob)
		bad[i] ^= 1
		refused("altered byte", priv, kem, ContextDataKey, bad)
	}
}

func TestRefusesBadKeys(t *testing.T) {
	_, pub, kem := party(t, 0x11, 0x22)
	if _, err := Seal([]byte("no"), kem.Public(), ContextDataKey, nil); err == nil {
		t.Error("sealed to a bad secp256k1 key")
	}
	if _, err := Seal(pub, []byte("no"), ContextDataKey, nil); err == nil {
		t.Error("sealed to a bad ML-KEM key")
	}
	if _, err := AgentKey(make([]byte, 31)); err == nil {
		t.Error("took a short root")
	}
}
