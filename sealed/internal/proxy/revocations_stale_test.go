package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func stalePullsAllowedSince(s *Server, at time.Time) {
	s.mu.Lock()
	s.nextStalePull = at
	s.mu.Unlock()
}

func countingAttestor(t *testing.T) (*httptest.Server, func() int32) {
	t.Helper()
	var pulls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/delegations/revoked" {
			http.NotFound(w, r)
			return
		}
		pulls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{}, "session_cutoff": 0, "operator_cutoff": nil, "owner_since": 0, "as_of": time.Now().Unix()})
	}))
	t.Cleanup(ts.Close)
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	return ts, pulls.Load
}

func staleRefusal(t *testing.T, w *httptest.ResponseRecorder, ok bool, why string) {
	t.Helper()
	if ok || w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"code":"revocations_stale"}` {
		t.Fatalf("%s: want 503 {\"code\":\"revocations_stale\"} for a record-signed request, got ok=%v HTTP %d: %s", why, ok, w.Code, w.Body.String())
	}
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
	revocationsAt(s, time.Now().Add(-6*time.Minute))
	w, ok = record()
	stale(w, ok, "last pull 6 minutes ago")
	revocationsAt(s, time.Now().Add(-4*time.Minute))
	if w, ok = record(); !ok {
		t.Fatalf("a pull 4 minutes old is fresh enough, got HTTP %d: %s", w.Code, w.Body.String())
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
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{}, "session_cutoff": 0, "operator_cutoff": nil, "owner_since": 0, "as_of": time.Now().Unix()})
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

func TestStaleRecordRequestPullsAtOnce(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	ts, pulls := countingAttestor(t)
	s.SetDelegationAttestor(ts.URL)
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	record := func() (*httptest.ResponseRecorder, bool) {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}
	accepted := func(why string) {
		t.Helper()
		waitFor(t, why, func() bool {
			_, ok := record()
			return ok
		})
	}

	w, ok := record()
	staleRefusal(t, w, ok, "no pull since boot")
	waitFor(t, "the pull a stale record request starts", func() bool { return pulls() >= 1 })
	accepted("the record request after the successful pull goes through")
	if got := pulls(); got != 1 {
		t.Fatalf("%d pulls, want the one the stale request started", got)
	}

	revocationsAt(s, time.Now().Add(-11*time.Minute))
	w, ok = record()
	staleRefusal(t, w, ok, "stale again within 30 seconds of the first pull")
	if got := pulls(); got != 1 {
		t.Fatalf("%d pulls: a stale request within 30 seconds of the last pull starts none", got)
	}

	stalePullsAllowedSince(s, time.Now().Add(-time.Second))
	w, ok = record()
	staleRefusal(t, w, ok, "stale again 30 seconds after the first pull")
	waitFor(t, "the pull a stale request starts once 30 seconds have passed", func() bool { return pulls() >= 2 })
	accepted("the record request after the second successful pull goes through")
	if got := pulls(); got != 2 {
		t.Fatalf("%d pulls, want two", got)
	}
}

func TestStaleRecordBearerPullsAtOnce(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	token := mintedBearer(t, k, s, sealID)
	ts, pulls := countingAttestor(t)
	s.SetDelegationAttestor(ts.URL)

	revocationsAt(s, time.Now().Add(-11*time.Minute))
	if ok, stale := s.translateBearerAs(bearerRequest(token)); ok || !stale {
		t.Fatalf("a record bearer with a stale revocation pull: want refused as stale, got ok=%v stale=%v", ok, stale)
	}
	waitFor(t, "the pull a stale record bearer starts", func() bool { return pulls() >= 1 })
	waitFor(t, "the record bearer after the successful pull goes through", func() bool {
		ok, _ := s.translateBearerAs(bearerRequest(token))
		return ok
	})
	if got := pulls(); got != 1 {
		t.Fatalf("%d pulls, want the one the stale bearer started", got)
	}
}

func hangingAttestor(t *testing.T) (*httptest.Server, func() int32, func()) {
	t.Helper()
	var pulls atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pulls.Add(1)
		<-release
	}))
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		ts.Close()
	})
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	return ts, pulls.Load, func() { once.Do(func() { close(release) }) }
}

func TestHangingAttestorIsAskedByOnePullAtATime(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	ts, pulls, release := hangingAttestor(t)
	s.SetDelegationAttestor(ts.URL)
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	for i := 0; i < 5; i++ {
		stalePullsAllowedSince(s, time.Now().Add(-time.Minute))
		s.pullDelegationsForStaleRequest()
	}
	waitFor(t, "the first pull to reach the attestor", func() bool { return pulls() >= 1 })
	release()
	waitFor(t, "the pull in flight to end", func() bool { return s.delegationPullMu.TryLock() })
	s.delegationPullMu.Unlock()
	time.Sleep(300 * time.Millisecond)
	if got := pulls(); got != 1 {
		t.Fatalf("five stale triggers against a hanging attestor led to %d pulls, want the one that was in flight", got)
	}
}

func TestRevocationPullGivesUpAfterItsOwnTimeout(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	ts, pulls, _ := hangingAttestor(t)
	held := delegationPullTimeout
	delegationPullTimeout = 200 * time.Millisecond
	t.Cleanup(func() { delegationPullTimeout = held })
	done := make(chan struct{})
	go func() {
		s.RefreshDelegationState(context.Background(), ts.URL)
		close(done)
	}()
	waitFor(t, "the pull to reach the attestor", func() bool { return pulls() >= 1 })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a pull against an attestor that never answers did not give up within its own timeout")
	}
}

func TestStaleRecordRequestCountsOnlyOnceTheRecordIsSigned(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	ts, pulls := countingAttestor(t)
	s.SetDelegationAttestor(ts.URL)
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	request := func(signed bool) (*httptest.ResponseRecorder, bool) {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		if signed {
			r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		} else {
			r.Header.Set(DelegationSignatureHeader, "0x"+strings.Repeat("00", 65))
		}
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}
	w, ok := request(false)
	if ok {
		t.Fatal("a record the owner did not sign passed")
	}
	time.Sleep(300 * time.Millisecond)
	if got := pulls(); got != 0 {
		t.Fatalf("a request under an unsigned record started %d pull(s) against the attestor", got)
	}
	w, ok = request(true)
	staleRefusal(t, w, ok, "a signed record while no pull has succeeded")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a signed record with stale revocations: want 503, got %d: %s", w.Code, w.Body.String())
	}
	waitFor(t, "the pull the signed record starts", func() bool { return pulls() >= 1 })
}

func TestRevocationPullTakesTheOwnerFromTheLiveResolver(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, "")
	s.SetDelegationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))
	var asked string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/delegations/revoked" {
			http.NotFound(w, r)
			return
		}
		asked = r.URL.Query().Get("owner")
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{}, "session_cutoff": 0, "operator_cutoff": nil, "owner_since": k.issuedAt, "as_of": time.Now().Unix()})
	}))
	t.Cleanup(ts.Close)
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	record := func() (*httptest.ResponseRecorder, bool) {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}

	s.SetLiveOwner(func(context.Context) (string, error) { return "", errOwnerLookup })
	s.RefreshDelegationState(context.Background(), ts.URL)
	if asked != "" || !s.delegationsStale() {
		t.Fatalf("while the owner is unknown the pull must neither ask the attestor (asked %q) nor count as a pull (stale=%v)", asked, s.delegationsStale())
	}

	s.SetLiveOwner(func(context.Context) (string, error) { return k.owner, nil })
	s.RefreshDelegationState(context.Background(), ts.URL)
	if asked != k.owner {
		t.Fatalf("the pull asked for owner %q, want the live owner %q", asked, k.owner)
	}
	w, ok := record()
	if !ok {
		t.Fatalf("a record request after the owner lookup recovers and the next pull succeeds: got HTTP %d: %s", w.Code, w.Body.String())
	}
}
