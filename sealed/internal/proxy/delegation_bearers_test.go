package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/delegation"
)

func TestRecordAuthIsTakenOncePerSignature(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	r := k.delegationRequest("0GSealAuth", sealID, holderSigner(k.holderKey))
	r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))

	w := httptest.NewRecorder()
	s.handleAuth(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("0GSealAuth under a record: HTTP %d: %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.handleAuth(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already used") {
		t.Fatalf("a replayed 0GSealAuth under a record: want 409 already used, got %d: %s", w.Code, w.Body.String())
	}

	owner := holderSigner(k.ownerKey)
	for i := 0; i < 2; i++ {
		msg := "0GSealAuth:0x" + sealID + ":" + itoa(time.Now().Unix()) + ":"
		own := httptest.NewRequest(http.MethodGet, "/_seal/auth", nil)
		own.Header.Set("X-Auth-Message", msg)
		own.Header.Set("X-Auth-Signature", owner(msg))
		w = httptest.NewRecorder()
		s.handleAuth(w, own)
		if w.Code != http.StatusOK {
			t.Fatalf("the owner's own 0GSealAuth, sent twice with one signature: attempt %d: want 200, got %d: %s", i, w.Code, w.Body.String())
		}
	}
}

func recordWithID(t *testing.T, k *delegationKeys, id string) *delegation.Record {
	t.Helper()
	k.recordID = id
	record, err := delegation.Parse(k.recordJSON())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func bearersUnder(s *Server, id string) int {
	s.delegationBearerMu.Lock()
	defer s.delegationBearerMu.Unlock()
	n := 0
	for _, b := range s.delegationBearers {
		if b.recordID.Hex() == id {
			n++
		}
	}
	return n
}

func TestDelegationBearersAreCappedPerRecordKeepingTheNewest(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	record := recordWithID(t, k, k.recordID)
	var tokens []string
	for i := 0; i < 12; i++ {
		token := s.mintDelegationBearer(record, k.owner, time.Now().Unix())
		if token == "" {
			t.Fatal("mint")
		}
		tokens = append(tokens, token)
	}
	if n := bearersUnder(s, k.recordID); n != 8 {
		t.Fatalf("%d bearers kept for one record, want 8", n)
	}
	for i, token := range tokens {
		if live, want := s.translateBearer(bearerRequest(token)), i >= 4; live != want {
			t.Fatalf("mint %d of 12: bearer live=%v, want %v (the newest stay)", i+1, live, want)
		}
	}
}

func TestDelegationBearersAreCappedInAllDroppingTheOldest(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	const records, perRecord = 513, 8
	var oldest, newest []string
	for i := 0; i < records; i++ {
		record := recordWithID(t, k, fmt.Sprintf("0x%064x", i+1))
		for j := 0; j < perRecord; j++ {
			token := s.mintDelegationBearer(record, k.owner, time.Now().Unix())
			if token == "" {
				t.Fatal("mint")
			}
			switch i {
			case 0:
				oldest = append(oldest, token)
			case records - 1:
				newest = append(newest, token)
			}
		}
	}
	s.delegationBearerMu.Lock()
	total := len(s.delegationBearers)
	s.delegationBearerMu.Unlock()
	if total != 4096 {
		t.Fatalf("%d record bearers held after %d mints, want 4096", total, records*perRecord)
	}
	for _, token := range oldest {
		if s.translateBearer(bearerRequest(token)) {
			t.Fatalf("the oldest bearers must be dropped first: %s still translates", token)
		}
	}
	for _, token := range newest {
		if !s.translateBearer(bearerRequest(token)) {
			t.Fatalf("the newest bearers must stay: %s no longer translates", token)
		}
	}
}

func TestOwnerBearerCheckDoesNotWaitForTheRecordBearers(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	token := mintedBearer(t, k, s, sealID)

	s.delegationBearerMu.Lock()
	done := make(chan bool, 1)
	go func() {
		ok, _ := s.translateBearerAs(bearerRequest("owner"))
		done <- ok
	}()
	var ownerOK bool
	select {
	case ownerOK = <-done:
	case <-time.After(2 * time.Second):
	}
	s.delegationBearerMu.Unlock()
	if !ownerOK {
		t.Fatal("the owner's bearer check waited on the record bearers")
	}
	if ok, _ := s.translateBearerAs(bearerRequest(token)); !ok {
		t.Fatal("the record bearer must translate once the map is free")
	}
}
