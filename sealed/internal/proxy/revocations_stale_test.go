package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/delegation"
)

func freshRevocations(t *testing.T, s *Server) {
	t.Helper()
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	s.revocationsForDelegation().pulled(time.Now())
}

func revocationsAt(s *Server, at time.Time) {
	rs := s.revocationsForDelegation()
	rs.mu.Lock()
	rs.lastOK = at
	rs.mu.Unlock()
}

func TestDelegationRefusedWhileRevocationsAreStale(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	record := func() (*httptest.ResponseRecorder, bool) {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}
	stale := func(w *httptest.ResponseRecorder, ok bool, why string) {
		t.Helper()
		if ok || w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"code":"revocations_stale"}` {
			t.Fatalf("%s: want 503 {\"code\":\"revocations_stale\"} for a record-signed request, got ok=%v HTTP %d: %s", why, ok, w.Code, w.Body.String())
		}
	}

	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	w, ok := record()
	stale(w, ok, "no pull since boot")
	revocationsAt(s, time.Now().Add(-11*time.Minute))
	w, ok = record()
	stale(w, ok, "last pull 11 minutes ago")
	revocationsAt(s, time.Now().Add(-9*time.Minute))
	if w, ok = record(); !ok {
		t.Fatalf("a pull 9 minutes old is fresh enough, got HTTP %d: %s", w.Code, w.Body.String())
	}

	ownerSign := holderSigner(k.ownerKey)
	msg := "0GSealLog:0x" + sealID + ":" + itoa(time.Now().Unix()) + ":"
	owner := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	owner.Header.Set("X-Auth-Message", msg)
	owner.Header.Set("X-Auth-Signature", ownerSign(msg))
	revocationsAt(s, time.Now().Add(-time.Hour))
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, owner, "0GSealLog", sealID, k.owner, ""); !ok {
		t.Fatalf("the owner's own signature is never affected by a stale revocation pull, got HTTP %d: %s", w.Code, w.Body.String())
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{}, "session_cutoff": 0, "as_of": time.Now().Unix()})
	}))
	t.Cleanup(ts.Close)
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	s.RefreshDelegationState(context.Background(), ts.URL)
	if w, ok = record(); !ok {
		t.Fatalf("the next successful pull lifts the refusal, got HTTP %d: %s", w.Code, w.Body.String())
	}
}

func TestDelegationBearerRefusedWhileRevocationsAreStale(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	freshRevocations(t, s)
	token := mintedBearer(t, k, s, sealID)

	revocationsAt(s, time.Now().Add(-time.Hour))
	ok, stale := s.translateBearerAs(bearerRequest(token))
	if ok || !stale {
		t.Fatalf("a record bearer with a stale revocation pull: want refused as stale, got ok=%v stale=%v", ok, stale)
	}
	own := s.adapterOwnerToken(context.Background())
	if own == "" {
		own = "owner-token"
	}
	if ok, stale := s.translateBearerAs(bearerRequest(own)); !ok || stale {
		t.Fatalf("the owner's own bearer is never affected by a stale revocation pull, got ok=%v stale=%v", ok, stale)
	}
	freshRevocations(t, s)
	if ok, stale := s.translateBearerAs(bearerRequest(token)); !ok || stale {
		t.Fatalf("a record bearer after a good pull: want accepted, got ok=%v stale=%v", ok, stale)
	}
}

func TestRefreshDelegationStateResumesFromAsOfMinusSixty(t *testing.T) {
	k := newDelegationKeys(t)
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	for name, c := range map[string]struct {
		asOf    any
		wantOff int64
	}{
		"as_of in the answer":    {1765855000, 60},
		"as_of absent":           {"absent", 60},
		"as_of null":             {nil, 60},
		"as_of ahead of the ask": {time.Now().Unix() + 3600, 60},
		"as_of before the epoch": {-5, 0},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := delegationServer(t, k.owner)
			s.revocations = newRevocationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
			var got string
			before := time.Now().Unix()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/delegations/revoked" {
					http.NotFound(w, r)
					return
				}
				got = r.URL.Query().Get("since")
				answer := map[string]any{"revoked": []string{}, "session_cutoff": 0}
				if c.asOf != "absent" {
					answer["as_of"] = c.asOf
				}
				_ = json.NewEncoder(w).Encode(answer)
			}))
			t.Cleanup(ts.Close)
			s.RefreshDelegationState(context.Background(), ts.URL)
			if got != "0" {
				t.Fatalf("a first pull asks since=0, got %q", got)
			}
			after := time.Now().Unix()
			since := s.revocations.lastFetch()
			if c.wantOff == 0 {
				if since != 0 {
					t.Fatalf("since %d, want 0", since)
				}
			} else if name == "as_of in the answer" {
				if since != 1765855000-60 {
					t.Fatalf("since %d, want as_of - 60 = %d", since, 1765855000-60)
				}
			} else if since < before-60 || since > after-60 {
				t.Fatalf("since %d, want the request's start (%d..%d) minus 60", since, before, after)
			}
			s.RefreshDelegationState(context.Background(), ts.URL)
			if got != itoa(since) {
				t.Fatalf("the next pull asks since=%s, want the kept %d", got, since)
			}
		})
	}
}
