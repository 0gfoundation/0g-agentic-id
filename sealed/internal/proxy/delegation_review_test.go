package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/delegation"
)

var errOwnerLookup = errors.New("owner lookup unavailable")

func mintedBearer(t *testing.T, k *delegationKeys, s *Server, sealID string) string {
	t.Helper()
	_, body := delegationAuthRequest(t, k, s, sealID)
	var env map[string]any
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("auth envelope: %v", err)
	}
	token, _ := env["token"].(string)
	if token == "" {
		t.Fatalf("no bearer minted")
	}
	return token
}

func bearerRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func TestDelegationBearerRefusedWhenOwnerChanges(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	token := mintedBearer(t, k, s, sealID)
	if !s.translateBearer(bearerRequest(token)) {
		t.Fatalf("the bearer must work while its owner owns the agent")
	}

	_, other := mustKey(t)
	s.SetBootOwner(k.owner)
	s.SetLiveOwner(func(context.Context) (string, error) { return other, nil })
	if _, changed := s.ObserveOwner(other); !changed {
		t.Fatal("the owner change must close the container")
	}
	if s.translateBearer(bearerRequest(token)) {
		t.Fatalf("a bearer minted under a former owner must be refused after the transfer")
	}
}

func TestDelegationBearerRefusedWhenOwnerLookupFails(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	token := mintedBearer(t, k, s, sealID)
	s.SetLiveOwner(func(context.Context) (string, error) { return "", errOwnerLookup })
	if s.translateBearer(bearerRequest(token)) {
		t.Fatalf("a bearer must be refused when the live owner cannot be resolved")
	}
}

func TestExpiredBearerDroppedOnMint(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	k.expiresAt = time.Now().Unix() + 1
	first := mintedBearer(t, k, s, sealID)
	time.Sleep(2 * time.Second)
	if s.translateBearer(bearerRequest(first)) {
		t.Fatalf("the bearer must have expired with its record")
	}

	k.expiresAt = time.Now().Unix() + 3600
	second := mintedBearer(t, k, s, sealID)
	s.delegationBearerMu.Lock()
	_, stale := s.delegationBearers[first]
	_, live := s.delegationBearers[second]
	s.delegationBearerMu.Unlock()
	if stale {
		t.Fatalf("an expired bearer must be dropped from the table on the next mint")
	}
	if !live {
		t.Fatalf("the freshly minted bearer must be in the table")
	}
}

func TestRevokedBearerDroppedOnMint(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	s.revocations = newRevocationState("")
	s.revocations.pulled(time.Now())
	first := mintedBearer(t, k, s, sealID)

	if err := s.revocations.merge([]string{k.recordID}, 0, 0, time.Now().Unix()); err != nil {
		t.Fatalf("merge: %v", err)
	}
	k.recordID = "0x" + strings.Repeat("dd", 32)
	second := mintedBearer(t, k, s, sealID)
	s.delegationBearerMu.Lock()
	_, stale := s.delegationBearers[first]
	_, live := s.delegationBearers[second]
	s.delegationBearerMu.Unlock()
	if stale {
		t.Fatalf("a revoked bearer must be dropped from the table on the next mint")
	}
	if !live {
		t.Fatalf("the freshly minted bearer must be in the table")
	}
}
