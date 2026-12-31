package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func delegationSessionPreset() []string {
	return []string{"status", "session", "logs", "settings", "credentials", "merge", "start", "stop"}
}

func itoa(n int64) string {
	return fmt.Sprintf("%d", n)
}

func TestRevocationStatePersistedAcrossRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "delegation-revocations.json")
	rs := newRevocationState(file)
	if rs.blocked("0x"+"c0", "session", 1) {
		t.Fatalf("nothing fetched yet blocks nothing")
	}
	if err := rs.merge([]string{"0x" + strings.Repeat("c0", 32)}, 1700000000, 0, 1700000100); err != nil {
		t.Fatalf("merge: %v", err)
	}

	again := newRevocationState(file)
	if !again.blocked("0x"+strings.Repeat("c0", 32), "operator", 0) {
		t.Fatalf("a revoked id must stay revoked after a restart")
	}
	if again.blocked("0x"+strings.Repeat("dd", 32), "session", 1800000000) {
		t.Fatalf("an unknown id is not revoked")
	}
	if !again.blocked("0x"+strings.Repeat("dd", 32), "session", 1600000000) {
		t.Fatalf("a session record issued before the cutoff is refused")
	}
	if again.blocked("0x"+strings.Repeat("dd", 32), "operator", 1600000000) {
		t.Fatalf("the session cutoff never cuts an operator record")
	}
}

func TestDelegationRevokedIdRefusedAfterFetch(t *testing.T) {
	k := newDelegationKeys(t)
	s, sealID := delegationServer(t, k.owner)
	s.revocations = newRevocationState("")
	s.revocations.pulled(time.Now())
	r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
	r.Header.Set("X-Delegation-Signature", k.ownerSignature(s.delegationDomain()))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, ""); !ok {
		t.Fatalf("the record is not revoked yet: HTTP %d: %s", w.Code, w.Body.String())
	}

	if err := s.revocations.merge([]string{k.recordID}, 0, 0, time.Now().Unix()); err != nil {
		t.Fatalf("merge: %v", err)
	}
	w = httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, ""); ok {
		t.Fatalf("a revoked record must be refused")
	}
	if !strings.Contains(w.Body.String(), "revoked") {
		t.Fatalf("want the revoked refusal, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDelegationSessionCutoffRefusesOlderRecords(t *testing.T) {
	k := newDelegationKeys(t)
	k.issuedAt = time.Now().Unix() - 3600
	s, sealID := delegationServer(t, k.owner)
	s.revocations = newRevocationState("")
	s.revocations.pulled(time.Now())
	cutoff := time.Now().Unix() - 1800
	if err := s.revocations.merge(nil, cutoff, 0, time.Now().Unix()); err != nil {
		t.Fatalf("merge: %v", err)
	}
	r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
	r.Header.Set("X-Delegation-Signature", k.ownerSignature(s.delegationDomain()))

	w := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, ""); ok {
		t.Fatalf("a session record issued before the cutoff must be refused")
	}
	if !strings.Contains(w.Body.String(), "revoked") {
		t.Fatalf("want the revoked refusal, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDelegationBearerStopsAfterRevocation(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegationSessionPreset()
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	s.revocations = newRevocationState("")
	s.revocations.pulled(time.Now())
	_, body := delegationAuthRequest(t, k, s, sealID)
	var env map[string]any
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("auth envelope: %v", err)
	}
	token, _ := env["token"].(string)

	r := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if !s.translateBearer(r) {
		t.Fatalf("the bearer must work before the revocation")
	}
	if err := s.revocations.merge([]string{k.recordID}, 0, 0, time.Now().Unix()); err != nil {
		t.Fatalf("merge: %v", err)
	}
	r2 := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
	r2.Header.Set("Authorization", "Bearer "+token)
	if s.translateBearer(r2) {
		t.Fatalf("the bearer must stop working once its record is revoked")
	}
}

const delegationVectorsPath = "../../../docs/delegation-vectors.json"

func wireRevokedResponse(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(delegationVectorsPath)
	if err != nil {
		t.Fatalf("read delegation vectors: %v", err)
	}
	var vectors struct {
		Wire struct {
			Routes []struct {
				Name     string         `json:"name"`
				Response map[string]any `json:"response"`
			} `json:"routes"`
		} `json:"wire"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse delegation vectors: %v", err)
	}
	for _, r := range vectors.Wire.Routes {
		if r.Name == "revoked" {
			if len(r.Response) == 0 {
				t.Fatal("the revoked route example must carry a response")
			}
			return r.Response
		}
	}
	t.Fatal("the wire section has no revoked route")
	return nil
}

func wireRevokedID(t *testing.T) string {
	t.Helper()
	ids, ok := wireRevokedResponse(t)["revoked"].([]any)
	if !ok || len(ids) == 0 {
		t.Fatal("the revoked response example must list at least one revoked id")
	}
	id, _ := ids[0].(string)
	return id
}

func TestWireRevokedAnswerMergesTheRevokedId(t *testing.T) {
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	s.revocations = newRevocationState("")
	s.revocations.pulled(time.Now())
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/delegations/revoked" {
			_ = json.NewEncoder(w).Encode(wireRevokedResponse(t))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(ts.Close)

	s.RefreshDelegationState(context.Background(), ts.URL)
	revokedID := wireRevokedID(t)
	s.revocations.mu.Lock()
	got := s.revocations.ids[normalizeRevokedID(revokedID)]
	s.revocations.mu.Unlock()
	if !got {
		t.Fatalf("the revoked id %s from the wire example must be merged into the state", revokedID)
	}
}

func TestRefreshDelegationStateFetchesRevocations(t *testing.T) {
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	s.revocations = newRevocationState(filepath.Join(t.TempDir(), "delegation-revocations.json"))

	var paths []string
	var gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/delegations/revoked" {
			gotQuery = r.URL.RawQuery
		}
		switch r.URL.Path {
		case "/delegations/revoked":
			_ = json.NewEncoder(w).Encode(wireRevokedResponse(t))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)

	s.RefreshDelegationState(context.Background(), ts.URL)
	var fetchedRevocations bool
	for _, p := range paths {
		if p == "/delegations/revoked" {
			fetchedRevocations = true
		}
	}
	if !fetchedRevocations {
		t.Fatalf("fetched %v", paths)
	}
	if !strings.Contains(gotQuery, "owner=") || !strings.Contains(gotQuery, "since=") {
		t.Fatalf("query %q must name the owner and the last fetch", gotQuery)
	}

	revokedID := wireRevokedID(t)
	s.revocations.mu.Lock()
	got := s.revocations.ids[normalizeRevokedID(revokedID)]
	cutoff := s.revocations.cutoff
	s.revocations.mu.Unlock()
	if !got {
		t.Fatalf("the revoked id %s from the wire example must be merged into the state", revokedID)
	}
	if cutoff <= 0 {
		t.Fatalf("the session cutoff from the wire example must be merged into the state, got %d", cutoff)
	}

	since := s.revocations.lastFetch()
	if since == 0 {
		t.Fatalf("the fetch time must be kept for the next call")
	}
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/delegations/revoked" && !strings.Contains(r.URL.RawQuery, "since="+itoa(since)) {
			t.Errorf("next fetch must resume from the last answer, got %q", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"owner": k.owner, "revoked": []string{}})
	}))
	t.Cleanup(ts2.Close)
	s.RefreshDelegationState(context.Background(), ts2.URL)

	s.revocations.mu.Lock()
	cutoffAfter := s.revocations.cutoff
	s.revocations.mu.Unlock()
	if cutoffAfter != cutoff {
		t.Fatalf("an answer without session_cutoff means no new cutoff, want %d, got %d", cutoff, cutoffAfter)
	}
}
