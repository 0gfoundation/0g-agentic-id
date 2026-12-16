package proxy

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/delegation"
	"seal-verify/internal/state"
)

const delegationChainID = "16602"

var delegationContract = common.HexToAddress("0x00000000000000000000000000000000000000A9")

type delegationKeys struct {
	ownerKey    *ecdsa.PrivateKey
	holderKey   *ecdsa.PrivateKey
	owner       string
	holder      string
	recordID    string
	expiresAt   int64
	issuedAt    int64
	permissions []string
	kind        string
}

func newDelegationKeys(t *testing.T) *delegationKeys {
	t.Helper()
	ok, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey owner: %v", err)
	}
	hk, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey holder: %v", err)
	}
	now := time.Now().Unix()
	return &delegationKeys{
		ownerKey:    ok,
		holderKey:   hk,
		owner:       crypto.PubkeyToAddress(ok.PublicKey).Hex(),
		holder:      crypto.PubkeyToAddress(hk.PublicKey).Hex(),
		recordID:    "0x" + strings.Repeat("c0", 32),
		expiresAt:   now + 3600,
		issuedAt:    now,
		permissions: []string{"status", "logs"},
		kind:        delegation.KindSession,
	}
}

func (k *delegationKeys) recordJSON() []byte {
	raw, _ := json.Marshal(map[string]any{
		"owner":       k.owner,
		"holder":      k.holder,
		"kind":        k.kind,
		"agents":      []string{},
		"permissions": k.permissions,
		"expires_at":  k.expiresAt,
		"issued_at":   k.issuedAt,
		"id":          k.recordID,
	})
	return raw
}

func (k *delegationKeys) ownerSignature(d delegation.Domain) string {
	r, err := delegation.Parse(k.recordJSON())
	if err != nil {
		panic(err)
	}
	digest, err := r.Digest(d)
	if err != nil {
		panic(err)
	}
	sig, err := crypto.Sign(digest[:], k.ownerKey)
	if err != nil {
		panic(err)
	}
	return "0x" + hex.EncodeToString(sig)
}

func holderSigner(key *ecdsa.PrivateKey) func(string) string {
	return func(msg string) string {
		prefix := fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(msg))
		hash := crypto.Keccak256([]byte(prefix), []byte(msg))
		sig, err := crypto.Sign(hash, key)
		if err != nil {
			panic(err)
		}
		return "0x" + hex.EncodeToString(sig)
	}
}

func delegationServer(t *testing.T, owner string) (*Server, string) {
	t.Helper()
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey agentSeal: %v", err)
	}
	ag := state.New()
	sealID := strings.Repeat("ab", 32)
	ag.Set(crypto.FromECDSA(priv), "http://127.0.0.1:1", sealID, owner, "30", "0x"+strings.Repeat("11", 32), delegationChainID, delegationContract.Hex(), "")
	return New(ag, ""), sealID
}

func (k *delegationKeys) delegationRequest(tag, sealID string, sign func(msg string) string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	msg := fmt.Sprintf("%s:0x%s:%d:", tag, sealID, time.Now().Unix())
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", sign(msg))
	r.Header.Set("X-Delegation-Record", base64.StdEncoding.EncodeToString(k.recordJSON()))
	return r
}

func TestDelegationSessionAllowedOnPresetRoute(t *testing.T) {
	k := newDelegationKeys(t)
	s, sealID := delegationServer(t, k.owner)
	r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
	r.Header.Set("X-Delegation-Signature", k.ownerSignature(s.delegationDomain()))

	w := httptest.NewRecorder()
	by, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
	if !ok {
		t.Fatalf("expected ok, got HTTP %d: %s", w.Code, w.Body.String())
	}
	if by.owner != k.owner || by.signer != k.holder {
		t.Fatalf("owner=%q signer=%q, want %q/%q", by.owner, by.signer, k.owner, k.holder)
	}
	if by.delegation == nil || by.delegation.ID.Hex() != k.recordID {
		t.Fatalf("delegation record not attached to the verdict")
	}
}

func TestDelegationRefusedForPermissionOutsideRecord(t *testing.T) {
	k := newDelegationKeys(t)
	s, sealID := delegationServer(t, k.owner)
	r := k.delegationRequest("0GSealSettings", sealID, holderSigner(k.holderKey))
	r.Header.Set("X-Delegation-Signature", k.ownerSignature(s.delegationDomain()))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealSettings", sealID, k.owner, ""); ok {
		t.Fatalf("settings is outside the record's permissions, expected refusal")
	}
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "missing_permission") {
		t.Fatalf("want 401 missing_permission, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDelegationRefusedWhenHolderIsSomeoneElse(t *testing.T) {
	k := newDelegationKeys(t)
	s, sealID := delegationServer(t, k.owner)
	otherKey, _ := crypto.GenerateKey()
	r := k.delegationRequest("0GSealLog", sealID, holderSigner(otherKey))
	r.Header.Set("X-Delegation-Signature", k.ownerSignature(s.delegationDomain()))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, ""); ok {
		t.Fatalf("a key that is not the holder must not pass")
	}
	if !strings.Contains(w.Body.String(), "signer_not_holder") {
		t.Fatalf("want signer_not_holder, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDelegationRefusedWithoutOwnerSignature(t *testing.T) {
	k := newDelegationKeys(t)
	s, sealID := delegationServer(t, k.owner)
	r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
	r.Header.Set("X-Delegation-Signature", "0x"+strings.Repeat("00", 65))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, ""); ok {
		t.Fatalf("an unsigned record must not pass")
	}
}

func TestDelegationOwnerSignedRequestUnchanged(t *testing.T) {
	sign, owner := mustKey(t)
	s, sealID := delegationServer(t, owner)
	msg := fmt.Sprintf("0GSealLog:0x%s:%d:", sealID, time.Now().Unix())
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", sign(msg))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSig(w, r, "0GSealLog", sealID, owner, ""); !ok {
		t.Fatalf("owner-signed request without delegation headers: HTTP %d: %s", w.Code, w.Body.String())
	}
}

func TestDelegationHeadersIgnoredWhenOwnerSigns(t *testing.T) {
	sign, owner := mustKey(t)
	s, sealID := delegationServer(t, owner)
	holder := newDelegationKeys(t)
	msg := fmt.Sprintf("0GSealLog:0x%s:%d:", sealID, time.Now().Unix())
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", sign(msg))
	r.Header.Set("X-Delegation-Record", base64.StdEncoding.EncodeToString(holder.recordJSON()))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, owner, ""); !ok {
		t.Fatalf("the owner's own signature must keep working unchanged: HTTP %d: %s", w.Code, w.Body.String())
	}
}
