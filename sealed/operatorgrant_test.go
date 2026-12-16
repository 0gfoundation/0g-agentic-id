package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/opgrant"
)

func TestBootOperatorGrant(t *testing.T) {
	owner, _ := crypto.GenerateKey()
	op, _ := crypto.GenerateKey()
	seal := strings.Repeat("ab", 32)
	contract := common.HexToAddress("0x2222222222222222222222222222222222222222")
	raw, _ := json.Marshal(map[string]any{
		"domain": opgrant.DomainV2, "chain_id": 16602, "contract": contract.Hex(), "seal_id": "0x" + seal,
		"owner": crypto.PubkeyToAddress(owner.PublicKey).Hex(), "base_version": 0,
		"operator": crypto.PubkeyToAddress(op.PublicKey).Hex(), "permissions": []string{"start", "stop", "session"},
		"expires_at": 0, "issued_at": 1765000000, "checkpoint": nil,
	})
	sig, err := crypto.Sign(crypto.Keccak256([]byte(fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(raw))), raw), owner)
	if err != nil {
		t.Fatal(err)
	}
	w := &opgrant.Wire{Version: 1, SignedMessageB64: base64.StdEncoding.EncodeToString(raw), Signature: "0x" + hex.EncodeToString(sig)}
	ownerHex := crypto.PubkeyToAddress(owner.PublicKey).Hex()

	g := bootOperatorGrant(w, big.NewInt(16602), contract, seal, ownerHex, common.Address{})
	if g == nil || g.Operator != crypto.PubkeyToAddress(op.PublicKey) || !g.Has(opgrant.Session) {
		t.Fatalf("grant %+v", g)
	}
	for name, got := range map[string]*opgrant.Grant{
		"no grant":         bootOperatorGrant(nil, big.NewInt(16602), contract, seal, ownerHex, common.Address{}),
		"no chain":         bootOperatorGrant(w, nil, contract, seal, ownerHex, common.Address{}),
		"another chain":    bootOperatorGrant(w, big.NewInt(16661), contract, seal, ownerHex, common.Address{}),
		"another contract": bootOperatorGrant(w, big.NewInt(16602), common.HexToAddress("0x3333333333333333333333333333333333333333"), seal, ownerHex, common.Address{}),
		"another seal":     bootOperatorGrant(w, big.NewInt(16602), contract, strings.Repeat("cd", 32), ownerHex, common.Address{}),
		"own agentSeal":    bootOperatorGrant(w, big.NewInt(16602), contract, seal, ownerHex, crypto.PubkeyToAddress(op.PublicKey)),
	} {
		if got != nil {
			t.Errorf("%s: took %+v", name, got)
		}
	}
}
