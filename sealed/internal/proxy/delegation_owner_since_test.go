package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/delegation"
)

func TestRecordsAreRefusedWhileOwnerSinceIsUnknown(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	record := func() (*httptest.ResponseRecorder, bool) {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}
	auth := func() *httptest.ResponseRecorder {
		r := k.authRequest(sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		s.handleAuth(w, r)
		return w
	}

	s.SetOwnerSince(0, false)
	w, ok := record()
	if ok || w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "issued_before_owner") {
		t.Fatalf("a record while owner_since is unknown: want 401 issued_before_owner, got ok=%v HTTP %d: %s", ok, w.Code, w.Body.String())
	}
	if w := auth(); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "issued_before_owner") {
		t.Fatalf("0GSealAuth under a record while owner_since is unknown: want 401 issued_before_owner, got %d: %s", w.Code, w.Body.String())
	}

	owner := holderSigner(k.ownerKey)
	msg := "0GSealLog:0x" + sealID + ":" + itoa(time.Now().Unix()) + ":"
	own := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	own.Header.Set("X-Auth-Message", msg)
	own.Header.Set("X-Auth-Signature", owner(msg))
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, own, "0GSealLog", sealID, k.owner, ""); !ok {
		t.Fatalf("the owner's own request while owner_since is unknown: want served, got HTTP %d: %s", w.Code, w.Body.String())
	}

	s.SetOwnerSince(k.issuedAt, true)
	if w, ok = record(); !ok {
		t.Fatalf("a record after a provision brings owner_since: want served, got HTTP %d: %s", w.Code, w.Body.String())
	}
}
