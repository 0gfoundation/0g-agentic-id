package proxy

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/delegation"
	"seal-verify/internal/eip712"
	"seal-verify/internal/state"
)

const delegationCaseVectorsPath = "../../../docs/delegation-vectors.json"

const delegationTablePath = "../../../docs/delegation-permissions.json"

type delegationVectors struct {
	Domain struct {
		ChainID           uint64         `json:"chain_id"`
		VerifyingContract common.Address `json:"verifying_contract"`
	} `json:"domain"`
	Keys struct {
		Owner  common.Address `json:"owner"`
		Holder common.Address `json:"holder"`
	} `json:"keys"`
	Agents struct {
		InScope string `json:"in_scope"`
	} `json:"agents"`
	Now   int64 `json:"now"`
	Cases []struct {
		Name        string          `json:"name"`
		Record      json.RawMessage `json:"record"`
		Signature   string          `json:"signature"`
		Signer      string          `json:"signer"`
		AgentSealID string          `json:"agent_seal_id"`
		LiveOwner   string          `json:"live_owner"`
		Permission  string          `json:"permission"`
		Now         int64           `json:"now"`
		Revoked     []string        `json:"revoked"`
		Expect      string          `json:"expect"`
		OwnerSince  int64           `json:"owner_since"`
	} `json:"cases"`
}

func (v *delegationVectors) caseByName(t *testing.T, name string) (json.RawMessage, string, int64) {
	t.Helper()
	for _, c := range v.Cases {
		if c.Name == name {
			return c.Record, c.Signature, c.Now
		}
	}
	t.Fatalf("vectors have no case %q", name)
	return nil, "", 0
}

func loadDelegationVectors(t *testing.T) *delegationVectors {
	t.Helper()
	raw, err := os.ReadFile(delegationCaseVectorsPath)
	if err != nil {
		t.Fatalf("read delegation vectors: %v", err)
	}
	var v delegationVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse delegation vectors: %v", err)
	}
	return &v
}

func vectorHolderKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("AgentDNA delegation holder test key")))
	if err != nil {
		t.Fatalf("holder key: %v", err)
	}
	return key
}

func vectorDelegationServer(t *testing.T, v *delegationVectors) (*Server, string) {
	t.Helper()
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey agentSeal: %v", err)
	}
	ag := state.New()
	sealID := strings.TrimPrefix(v.Agents.InScope, "0x")
	ag.Set(crypto.FromECDSA(priv), "http://127.0.0.1:1", sealID, v.Keys.Owner.Hex(), "30",
		"0x"+strings.Repeat("11", 32), delegationChainID, v.Domain.VerifyingContract.Hex(), "")
	s := New(ag, "")
	s.SetOwnerSince(0, true)
	freshRevocations(t, s)
	return s, sealID
}

func vectorDelegationRequest(t *testing.T, tag, sealID string, holder *ecdsa.PrivateKey, record json.RawMessage, signature string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/_seal/auth", nil)
	msg := fmt.Sprintf("%s:0x%s:%d:", tag, sealID, time.Now().Unix())
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", holderSigner(holder)(msg))
	r.Header.Set(DelegationRecordHeader, base64.StdEncoding.EncodeToString(record))
	r.Header.Set(DelegationSignatureHeader, signature)
	return r
}

func TestDelegationVectorSessionRecordOnAuthRoute(t *testing.T) {
	v := loadDelegationVectors(t)
	record, signature, _ := v.caseByName(t, "allow_session_all_agents")
	if !strings.HasSuffix(signature, "1b") && !strings.HasSuffix(signature, "1c") {
		t.Fatalf("vector signature is not in wallet form: %s", signature)
	}
	s, sealID := vectorDelegationServer(t, v)
	holder := vectorHolderKey(t)
	r := vectorDelegationRequest(t, "0GSealAuth", sealID, holder, record, signature)

	w := httptest.NewRecorder()
	s.handleAuth(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("the pinned record is expired against the real clock, want 401, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "not_owner_signed") {
		t.Fatalf("the wallet-form vector signature must be accepted, got: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "expired") {
		t.Fatalf("the signature accepted, the refusal must be the record's pinned expiry, got: %s", w.Body.String())
	}
}

func TestDelegationVectorOperatorRecordOnTaggedRoute(t *testing.T) {
	v := loadDelegationVectors(t)
	record, signature, _ := v.caseByName(t, "allow_operator_no_expiry")
	if !strings.HasSuffix(signature, "1b") && !strings.HasSuffix(signature, "1c") {
		t.Fatalf("vector signature is not in wallet form: %s", signature)
	}
	s, sealID := vectorDelegationServer(t, v)
	holder := vectorHolderKey(t)
	r := vectorDelegationRequest(t, "0GSealLog", sealID, holder, record, signature)

	w := httptest.NewRecorder()
	by, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, v.Keys.Owner.Hex(), "")
	if ok {
		t.Fatalf("the operator record carries no logs permission, want refusal, got signer %s", by.signer)
	}
	if strings.Contains(w.Body.String(), "not_owner_signed") {
		t.Fatalf("the wallet-form vector signature must be accepted, got: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "missing_permission") {
		t.Fatalf("the signature accepted, the refusal must be the record's permissions, got: %s", w.Body.String())
	}
}

func TestDelegationVectorSessionRecordAllowedAtVectorClock(t *testing.T) {
	v := loadDelegationVectors(t)
	record, signature, now := v.caseByName(t, "allow_session_all_agents")
	s, sealID := vectorDelegationServer(t, v)
	holder := vectorHolderKey(t)
	r := vectorDelegationRequest(t, "0GSealLog", sealID, holder, record, signature)

	w := httptest.NewRecorder()
	by, ok := s.verifyDelegation(w, r, "0GSealLog", sealID, v.Keys.Owner.Hex(), v.Keys.Holder, now)
	if !ok {
		t.Fatalf("the vector's allow case must pass at the vector's clock, got HTTP %d: %s", w.Code, w.Body.String())
	}
	if by.signer != v.Keys.Holder.Hex() || by.delegation == nil {
		t.Fatalf("verdict signer=%q delegation=%v", by.signer, by.delegation)
	}
}

func TestDelegationSignatureRecoveryIdOutsideWalletFormsRefused(t *testing.T) {
	v := loadDelegationVectors(t)
	record, signature, _ := v.caseByName(t, "allow_session_all_agents")
	s, sealID := vectorDelegationServer(t, v)
	holder := vectorHolderKey(t)
	sigBytes, err := hex.DecodeString(strings.TrimPrefix(signature, "0x"))
	if err != nil || len(sigBytes) != 65 {
		t.Fatalf("vector signature: %v", err)
	}
	for _, id := range []byte{2, 29} {
		mutated := append([]byte(nil), sigBytes...)
		mutated[64] = id
		r := vectorDelegationRequest(t, "0GSealLog", sealID, holder, record, "0x"+hex.EncodeToString(mutated))
		w := httptest.NewRecorder()
		if _, ok := s.verifyDelegation(w, r, "0GSealLog", sealID, v.Keys.Owner.Hex(), v.Keys.Holder, v.Now); ok {
			t.Fatalf("recovery id %d must be refused", id)
		}
		if w.Code != http.StatusBadRequest {
			t.Fatalf("recovery id %d: want 400, got %d: %s", id, w.Code, w.Body.String())
		}
	}
}

func tagAskingFor(t *testing.T, permission string) string {
	t.Helper()
	raw, err := os.ReadFile(delegationTablePath)
	if err != nil {
		t.Fatalf("read shared table: %v", err)
	}
	var table struct {
		SealedTags map[string]string `json:"sealed_tags"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatalf("parse shared table: %v", err)
	}
	tags := make([]string, 0, len(table.SealedTags))
	for tag := range table.SealedTags {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		if table.SealedTags[tag] == permission {
			return tag
		}
	}
	return "0GSealLog"
}

func TestDelegationVectorEveryCaseThroughTheRoute(t *testing.T) {
	v := loadDelegationVectors(t)
	s, _ := vectorDelegationServer(t, v)
	if len(v.Cases) != 30 {
		t.Fatalf("the vectors file holds %d cases, the route is pinned by 30", len(v.Cases))
	}
	for _, c := range v.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "revocations.json")
			doc, err := json.Marshal(map[string]any{"revoked_ids": c.Revoked})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(state, doc, 0o600); err != nil {
				t.Fatal(err)
			}
			s.SetDelegationState(state)
			s.revocationsForDelegation().pulled(time.Now())
			s.SetOwnerSince(c.OwnerSince, true)
			tag := tagAskingFor(t, c.Permission)
			permission, _ := delegation.TagPermission(tag)
			r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
			r.Header.Set(DelegationRecordHeader, base64.StdEncoding.EncodeToString(c.Record))
			r.Header.Set(DelegationSignatureHeader, c.Signature)
			w := httptest.NewRecorder()
			by, ok := s.verifyDelegation(w, r, tag, strings.TrimPrefix(c.AgentSealID, "0x"),
				c.LiveOwner, common.HexToAddress(c.Signer), c.Now)
			record, err := delegation.Parse(c.Record)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := eip712.DecodeSignature(c.Signature)
			if err != nil {
				t.Fatal(err)
			}
			revoked := map[string]bool{}
			for _, id := range c.Revoked {
				revoked[strings.ToLower(id)] = true
			}
			want := delegation.Check(record, sig, s.delegationDomain(), common.HexToAddress(c.Signer),
				c.AgentSealID, s.agentSealAddress(), common.HexToAddress(c.LiveOwner),
				c.OwnerSince, permission, time.Unix(c.Now, 0).UTC(), func(id string) bool { return revoked[strings.ToLower(id)] })
			got := delegation.VerdictAllow.String()
			if !ok {
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("a refused record answers HTTP %d, want 401: %s", w.Code, w.Body.String())
				}
				got = strings.TrimPrefix(strings.TrimSpace(w.Body.String()), "delegation refused: ")
			}
			if got != want.String() {
				t.Fatalf("route verdict %s, the check says %s for permission %s", got, want, permission)
			}
			if ok != (want == delegation.VerdictAllow) {
				t.Fatalf("route ok=%v for verdict %s", ok, want)
			}
			askedByTheRoute := permission == c.Permission || (c.Expect != "allow" && c.Expect != "missing_permission" && c.Expect != "unknown_permission")
			if askedByTheRoute {
				if c.Name == "holder_is_agent_seal" {
					t.Skip("the pinned verdict needs the vector's agent seal key, which the vectors file does not carry; the route answered what the check says for this server's seal")
				}
				if got != c.Expect {
					t.Fatalf("route verdict %s, pinned %s", got, c.Expect)
				}
			}
			if ok && (by.delegation == nil || by.delegation.ID != record.ID) {
				t.Fatalf("an allowed record must be returned to the caller, got %+v", by.delegation)
			}
		})
	}
}

func TestDelegationBearerCarriesTheOwnerSinceOfItsBoot(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	r, err := delegation.Parse(k.recordJSON())
	if err != nil {
		t.Fatal(err)
	}
	s.SetOwnerSince(r.IssuedAt, true)
	token := s.mintDelegationBearer(r, k.owner, r.IssuedAt)
	if token == "" || s.delegationBearerRecord(context.Background(), token) == nil {
		t.Fatal("a record issued when the owner took the agent keeps a live bearer")
	}
	s.SetOwnerSince(r.IssuedAt+1, true)
	stale := s.mintDelegationBearer(r, k.owner, r.IssuedAt)
	if stale == "" {
		t.Fatal("mint")
	}
	if s.delegationBearerRecord(context.Background(), stale) != nil {
		t.Fatal("a bearer minted from a record issued before the owner took the agent must be refused")
	}
	if s.delegationBearerRecord(context.Background(), token) == nil {
		t.Fatal("a bearer minted while the record was valid stays live: owner_since is fixed for the life of a boot")
	}
}
