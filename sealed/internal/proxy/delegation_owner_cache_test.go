package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"seal-verify/internal/delegation"

)

func TestALoginsBearerResolvesItsOwnerOncePerThirtySeconds(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	_, body := delegationAuthRequest(t, k, s, sealID)
	var calls atomic.Int32
	s.SetLiveOwner(func(context.Context) (string, error) {
		calls.Add(1)
		return k.owner, nil
	})
	var env map[string]any
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("auth envelope: %v", err)
	}
	token, _ := env["token"].(string)
	if token == "" {
		t.Fatal("no bearer token in the auth envelope")
	}
	for i := 0; i < 2; i++ {
		if !s.translateBearer(bearerRequest(token)) {
			t.Fatalf("request %d: the bearer must translate to its record", i)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("two requests within the cache window made %d owner_of calls, want one", got)
	}
}

func TestAnOwnerChangeStillEndsRequestsInFlight(t *testing.T) {
	s, _ := delegationServer(t, "")
	s.SetBootOwner("0x" + strings.Repeat("11", 20))
	served := make(chan struct{})
	ended := make(chan struct{})
	go s.ownerGate(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		close(served)
		select {
		case <-req.Context().Done():
			close(ended)
		case <-time.After(2 * time.Second):
		}
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/x", nil))
	<-served
	if _, changed := s.ObserveOwner("0x" + strings.Repeat("22", 20)); !changed {
		t.Fatal("the owner change must close the container")
	}
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("an owner change must end the request still in flight")
	}
}
