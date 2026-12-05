package report

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

// The signature is over the raw keccak256 of the message (no EIP-191
// prefix), V as 27/28, and recovers to the agentSeal address.
func TestSealSignature(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := "MergeKeys.v1:0xabcd:1765000000"
	sig, err := SealSignature(crypto.FromECDSA(key), msg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(sig, "0x"))
	if err != nil || len(raw) != 65 || (raw[64] != 27 && raw[64] != 28) {
		t.Fatalf("signature %s", sig)
	}
	raw[64] -= 27
	pub, err := crypto.SigToPub(crypto.Keccak256([]byte(msg)), raw)
	if err != nil {
		t.Fatal(err)
	}
	if crypto.PubkeyToAddress(*pub) != crypto.PubkeyToAddress(key.PublicKey) {
		t.Fatal("signature does not recover to the agentSeal")
	}
	if _, err := SealSignature([]byte{1, 2}, msg); err == nil {
		t.Fatal("a bad key signed")
	}
}
