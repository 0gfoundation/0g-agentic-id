package delegation

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/eip712"
	"seal-verify/internal/opgrant"
)

func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func keccak(b []byte) []byte {
	return crypto.Keccak256(b)
}

const vectorsPath = "../../../docs/delegation-vectors.json"
const tablePath = "../../../docs/operator-permissions.json"

type caseVector struct {
	Name        string          `json:"name"`
	Record      json.RawMessage `json:"record"`
	Signature   string          `json:"signature"`
	Digest      string          `json:"digest"`
	Signer      string          `json:"signer"`
	AgentSealID string          `json:"agent_seal_id"`
	AgentSeal   string          `json:"agent_seal"`
	LiveOwner   string          `json:"live_owner"`
	Permission  string          `json:"permission"`
	Now         int64           `json:"now"`
	Revoked     []string        `json:"revoked"`
	Expect      string          `json:"expect"`
}

type vectorsFile struct {
	About  string `json:"about"`
	Domain struct {
		Name              string `json:"name"`
		Version           string `json:"version"`
		ChainID           uint64 `json:"chain_id"`
		VerifyingContract string `json:"verifying_contract"`
	} `json:"domain"`
	Keys struct {
		Owner     string `json:"owner"`
		Holder    string `json:"holder"`
		Other     string `json:"other"`
		AgentSeal string `json:"agent_seal"`
	} `json:"keys"`
	SessionPreset            []string     `json:"session_preset"`
	SessionMaxDurationSecond int64        `json:"session_max_duration_seconds"`
	Cases                    []caseVector `json:"cases"`
	OperatorGrant            struct {
		SignedMessageB64 string `json:"signed_message_b64"`
		Signature        string `json:"signature"`
		ChainID          uint64 `json:"chain_id"`
		Contract         string `json:"contract"`
		SealID           string `json:"seal_id"`
		ExpectedRecord   struct {
			Owner       common.Address `json:"owner"`
			Holder      common.Address `json:"holder"`
			Kind        string         `json:"kind"`
			Agents      []string       `json:"agents"`
			Permissions []string       `json:"permissions"`
			ExpiresAt   int64          `json:"expires_at"`
			IssuedAt    int64          `json:"issued_at"`
			ID          string         `json:"id"`
		} `json:"expected_record"`
	} `json:"operator_v2_grant"`
}

func loadVectors(t *testing.T) *vectorsFile {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read delegation vectors: %v", err)
	}
	var v vectorsFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse delegation vectors: %v", err)
	}
	return &v
}

func TestConstantsMatchTheVectorsAndTheSharedTable(t *testing.T) {
	v := loadVectors(t)
	if v.Domain.Name != DomainName || v.Domain.Version != DomainVersion {
		t.Fatalf("vectors domain %s %s, module %s %s", v.Domain.Name, v.Domain.Version, DomainName, DomainVersion)
	}
	if v.SessionMaxDurationSecond != MaxSessionSeconds {
		t.Fatalf("vectors session max %d, module %d", v.SessionMaxDurationSecond, MaxSessionSeconds)
	}
	if strings.Join(v.SessionPreset, ",") != strings.Join(SessionPreset, ",") {
		t.Fatalf("vectors preset %v, module %v", v.SessionPreset, SessionPreset)
	}
	raw, err := os.ReadFile(tablePath)
	if err != nil {
		t.Fatalf("read shared table: %v", err)
	}
	var table struct {
		Delegations struct {
			Domain                    string   `json:"domain"`
			Version                   string   `json:"version"`
			Kinds                     []string `json:"kinds"`
			SessionPreset             []string `json:"session_preset"`
			SessionMaxDurationSeconds int64    `json:"session_max_duration_seconds"`
		} `json:"delegations"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatalf("parse shared table: %v", err)
	}
	if table.Delegations.Domain != DomainName || table.Delegations.Version != DomainVersion {
		t.Fatalf("table delegations domain %s %s", table.Delegations.Domain, table.Delegations.Version)
	}
	if strings.Join(table.Delegations.SessionPreset, ",") != strings.Join(SessionPreset, ",") {
		t.Fatalf("table preset %v, module %v", table.Delegations.SessionPreset, SessionPreset)
	}
	if table.Delegations.SessionMaxDurationSeconds != MaxSessionSeconds {
		t.Fatalf("table session max %d", table.Delegations.SessionMaxDurationSeconds)
	}
	if strings.Join(table.Delegations.Kinds, ",") != "session,operator" {
		t.Fatalf("table kinds %v", table.Delegations.Kinds)
	}
}

func TestEveryVectorCaseAnswersWithThePinnedVerdict(t *testing.T) {
	v := loadVectors(t)
	contract, err := eip712.Address(v.Domain.VerifyingContract)
	if err != nil {
		t.Fatalf("contract: %v", err)
	}
	d := Domain{ChainID: v.Domain.ChainID, Contract: contract}
	for _, c := range v.Cases {
		r, err := Parse(c.Record)
		if err != nil {
			t.Fatalf("%s: parse record: %v", c.Name, err)
		}
		digest, err := r.Digest(d)
		if err != nil {
			t.Fatalf("%s: digest: %v", c.Name, err)
		}
		if digest.Hex() != strings.ToLower(c.Digest) {
			t.Fatalf("%s: digest %s, pinned %s", c.Name, digest.Hex(), c.Digest)
		}
		sig, err := eip712.DecodeSignature(c.Signature)
		if err != nil {
			t.Fatalf("%s: signature: %v", c.Name, err)
		}
		signer, err := eip712.Address(c.Signer)
		if err != nil {
			t.Fatalf("%s: signer: %v", c.Name, err)
		}
		agentSeal, err := eip712.Address(c.AgentSeal)
		if err != nil {
			t.Fatalf("%s: agent seal: %v", c.Name, err)
		}
		liveOwner, err := eip712.Address(c.LiveOwner)
		if err != nil {
			t.Fatalf("%s: live owner: %v", c.Name, err)
		}
		revoked := map[string]bool{}
		for _, id := range c.Revoked {
			revoked[strings.ToLower(id)] = true
		}
		verdict := Check(r, sig, d, signer, c.AgentSealID, agentSeal, liveOwner, c.Permission,
			time.Unix(c.Now, 0).UTC(), func(id string) bool { return revoked[strings.ToLower(id)] })
		if verdict.String() != c.Expect {
			t.Fatalf("%s: verdict %s, expect %s", c.Name, verdict.String(), c.Expect)
		}
	}
}

func TestParseRefusesMalformedRecords(t *testing.T) {
	v := loadVectors(t)
	good := v.Cases[0].Record
	mutate := func(f func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	bad := [][]byte{
		mutate(func(m map[string]any) { delete(m, "id") }),
		mutate(func(m map[string]any) { m["extra"] = 1 }),
		mutate(func(m map[string]any) { m["expires_at"] = -1 }),
		mutate(func(m map[string]any) { m["issued_at"] = 0 }),
		mutate(func(m map[string]any) { m["agents"] = []string{"0x1234"} }),
		mutate(func(m map[string]any) { m["holder"] = "0x0303" }),
		[]byte(`{"owner": "0x0000000000000000000000000000000000000001"}`),
	}
	for _, raw := range bad {
		if _, err := Parse(raw); err == nil {
			t.Fatalf("parse accepted %s", raw)
		}
	}
	if r, err := Parse(bytes.TrimSpace(good)); err != nil || r == nil {
		t.Fatalf("parse good record: %v", err)
	}
}

func TestAStoredOperatorGrantV2ReadsAsAnOperatorRecord(t *testing.T) {
	v := loadVectors(t)
	g := v.OperatorGrant
	contract, err := eip712.Address(g.Contract)
	if err != nil {
		t.Fatalf("contract: %v", err)
	}
	wire := opgrant.Wire{Version: 4, SignedMessageB64: g.SignedMessageB64, Signature: g.Signature}
	scope := opgrant.Scope{ChainID: g.ChainID, Contract: contract, SealID: g.SealID}
	r, err := FromOperatorGrant(wire, scope)
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	e := g.ExpectedRecord
	if r.Owner != e.Owner || r.Holder != e.Holder || r.Kind != e.Kind {
		t.Fatalf("principal mismatch: %+v", r)
	}
	if len(r.Agents) != 1 || r.Agents[0].Hex() != strings.ToLower(e.Agents[0]) {
		t.Fatalf("agents %v", r.Agents)
	}
	if strings.Join(r.Permissions, ",") != strings.Join(e.Permissions, ",") {
		t.Fatalf("permissions %v, expected %v", r.Permissions, e.Permissions)
	}
	if r.ExpiresAt != e.ExpiresAt || r.IssuedAt != e.IssuedAt {
		t.Fatalf("timestamps %d/%d", r.ExpiresAt, r.IssuedAt)
	}
	if r.ID.Hex() != strings.ToLower(e.ID) {
		t.Fatalf("id %s, expected %s", r.ID.Hex(), e.ID)
	}
	digest, err := r.Digest(Domain{ChainID: g.ChainID, Contract: contract})
	if err != nil {
		t.Fatalf("digest of converted record: %v", err)
	}
	if len(digest) != 32 {
		t.Fatal("digest length")
	}
	if _, err := FromOperatorGrant(opgrant.Wire{Version: 4, SignedMessageB64: "", Signature: g.Signature}, scope); err == nil {
		t.Fatal("empty grant accepted")
	}
}

func TestIdIsKeccakOfTheDirectiveBytes(t *testing.T) {
	v := loadVectors(t)
	g := v.OperatorGrant
	raw, err := base64Decode(g.SignedMessageB64)
	if err != nil {
		t.Fatal(err)
	}
	want := g.ExpectedRecord.ID
	if strings.ToLower(want) != "0x"+hex.EncodeToString(keccak(raw)) {
		t.Fatalf("expected id %s is not keccak of the directive bytes", want)
	}
}
