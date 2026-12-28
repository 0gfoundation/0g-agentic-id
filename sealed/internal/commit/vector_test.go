package commit

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/uploader"
)

type vector struct {
	PrivateKey  string          `json:"agent_seal_private_key"`
	AgentSeal   string          `json:"agent_seal"`
	SealID      string          `json:"seal_id"`
	Token       string          `json:"status_binding"`
	AgentID     string          `json:"agent_id"`
	Base        []vectorEntry   `json:"base_entries"`
	Entries     []vectorEntry   `json:"entries"`
	Files       []uploader.File `json:"files"`
	Loose       []uploader.File `json:"loose"`
	Again       []string        `json:"again"`
	Last        bool            `json:"last"`
	BaseVersion string          `json:"base_version"`
	Block       uint64          `json:"block"`
	Version     string          `json:"version"`
	Payload     string          `json:"payload"`
	Message     string          `json:"message"`
	Signature   string          `json:"signature"`
	Question    signedText      `json:"question"`
}

type signedText struct {
	Payload   string `json:"payload"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

type vectorEntry struct {
	Description string `json:"description"`
	Hash        string `json:"hash"`
	SealedKey   string `json:"sealed_key,omitempty"`
}

func TestTheSharedVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/agent-commit-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	bytesOf := func(s string) []byte {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		return b
	}
	entries := func(list []vectorEntry) []chain.IntelligentData {
		out := make([]chain.IntelligentData, 0, len(list))
		for _, e := range list {
			out = append(out, chain.IntelligentData{DataDescription: e.Description, DataHash: common.HexToHash(e.Hash)})
		}
		return out
	}
	id, ok := new(big.Int).SetString(v.AgentID, 10)
	if !ok {
		t.Fatal(v.AgentID)
	}
	c := uploader.Commit{AgentID: id, Base: entries(v.Base), Block: v.Block, Entries: entries(v.Entries), Files: v.Files, Loose: v.Loose, Again: v.Again, Last: v.Last}
	for _, e := range v.Entries {
		c.SealedKeys = append(c.SealedKeys, bytesOf(e.SealedKey))
	}
	key, err := crypto.ToECDSA(bytesOf(v.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	a := &Attestor{SealID: v.SealID, Priv: bytesOf(v.PrivateKey), Token: func() string { return v.Token }}
	sent := func(body []byte, err error) signedText {
		if err != nil {
			t.Fatal(err)
		}
		var sent map[string]string
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Fatal(err)
		}
		if sent["status_binding"] != v.Token || len(sent) != 3 {
			t.Fatalf("sent %v", sent)
		}
		return signedText{sent["payload"], Message(v.SealID, v.Token, []byte(sent["payload"])), sent["agent_seal_signature"]}
	}
	got := v
	got.AgentSeal = strings.ToLower(crypto.PubkeyToAddress(key.PublicKey).Hex())
	got.BaseVersion, got.Version = Digest(c.Base), Digest(c.Entries)
	commit := sent(a.body(c))
	got.Payload, got.Message, got.Signature = commit.Payload, commit.Message, commit.Signature
	got.Question = sent(a.signed(question{V: 1, SealID: a.seal(), AgentID: v.AgentID, Ask: true, Last: true, Over: &uploader.LastWord{Stored: map[string][]string{"APPEND_SYSTEM.md": {"", fmt.Sprintf("0x%x", c.Entries[0].DataHash)}, "memory/": {fmt.Sprintf("0x%x", c.Entries[1].DataHash)}, "skills/": {}}}}))
	want, _ := json.MarshalIndent(v, "", "  ")
	have, _ := json.MarshalIndent(got, "", "  ")
	if string(want) != string(have) {
		t.Fatalf("the vector says\n%s\nsealed makes\n%s", want, have)
	}
}
