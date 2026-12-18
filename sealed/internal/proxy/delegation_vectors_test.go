package proxy

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/state"
)

const delegationCaseVectorsPath = "../../../docs/delegation-vectors.json"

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
		Name      string          `json:"name"`
		Record    json.RawMessage `json:"record"`
		Signature string          `json:"signature"`
		Now       int64           `json:"now"`
	} `json:"cases"`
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
	return New(ag, ""), sealID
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
