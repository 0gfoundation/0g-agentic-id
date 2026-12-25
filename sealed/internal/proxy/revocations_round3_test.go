package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"seal-verify/internal/delegation"
)

func mustParseRecord(t *testing.T, raw []byte) *delegation.Record {
	t.Helper()
	r, err := delegation.Parse(raw)
	if err != nil {
		t.Fatalf("parse operator record: %v", err)
	}
	return r
}

func base64Of(raw []byte) string {
	return base64.StdEncoding.EncodeToString(raw)
}

func revokedAnswer(owner string, extra map[string]any) map[string]any {
	body := map[string]any{
		"owner":           owner,
		"revoked":         []string{},
		"session_cutoff":  0,
		"operator_cutoff": nil,
		"owner_since":     nil,
		"as_of":           time.Now().Unix(),
	}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

func attestorAnswering(t *testing.T, answer func() map[string]any) (*httptest.Server, *[]string) {
	t.Helper()
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	var queries []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/delegations/revoked" {
			queries = append(queries, r.URL.RawQuery)
			_ = json.NewEncoder(w).Encode(answer())
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts, &queries
}

func TestRevocationsGoStaleAfterFiveMinutes(t *testing.T) {
	rs := newRevocationState("")
	now := time.Now()
	rs.pulled(now.Add(-4 * time.Minute - 50 * time.Second))
	if rs.stale(now) {
		t.Fatalf("four minutes fifty without a pull is not stale yet")
	}
	rs.pulled(now.Add(-5 * time.Minute - time.Second))
	if !rs.stale(now) {
		t.Fatalf("five minutes without a successful pull must be stale")
	}
	rs.pulled(now)
	if rs.stale(now) {
		t.Fatalf("a fresh pull is not stale")
	}
}

func TestRevocationPullNamesTheSeal(t *testing.T) {
	k := newDelegationKeys(t)
	s, sealID := delegationServer(t, k.owner)
	ts, queries := attestorAnswering(t, func() map[string]any { return revokedAnswer(k.owner, nil) })
	s.RefreshDelegationState(context.Background(), ts.URL)
	if len(*queries) == 0 {
		t.Fatal("the pull never reached the attestor")
	}
	if !strings.Contains((*queries)[0], "seal=0x"+sealID) {
		t.Fatalf("the pull query %q must name this seal", (*queries)[0])
	}
}

func TestUnknownOwnerSinceClearsOnTheNextPullThatAnswersIt(t *testing.T) {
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

	s.SetOwnerSince(0, false)
	if w, ok := record(); ok || !strings.Contains(w.Body.String(), "issued_before_owner") {
		t.Fatalf("unknown owner_since at boot: want refused, got ok=%v HTTP %d: %s", ok, w.Code, w.Body.String())
	}

	ts, _ := attestorAnswering(t, func() map[string]any { return revokedAnswer(k.owner, nil) })
	s.RefreshDelegationState(context.Background(), ts.URL)
	w, ok := record()
	if ok || !strings.Contains(w.Body.String(), "issued_before_owner") {
		t.Fatalf("a pull answering owner_since null must keep records refused, got ok=%v HTTP %d: %s", ok, w.Code, w.Body.String())
	}

	ts2, _ := attestorAnswering(t, func() map[string]any {
		return revokedAnswer(k.owner, map[string]any{"owner_since": k.issuedAt})
	})
	s.RefreshDelegationState(context.Background(), ts2.URL)
	if w, ok := record(); !ok {
		t.Fatalf("a pull answering owner_since %d must clear the refusal, got HTTP %d: %s", k.issuedAt, w.Code, w.Body.String())
	}
}

func requestOver(tag, sealID string, raw []byte, sign func(string) string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	msg := tag + ":0x" + sealID + ":" + itoa(time.Now().Unix()) + ":"
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", sign(msg))
	r.Header.Set(DelegationRecordHeader, base64Of(raw))
	return r
}

func TestOperatorCutoffRefusesOperatorRecordsIssuedBeforeIt(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.OperatorAllowed
	k.issuedAt = time.Now().Unix() - 3600
	s, sealID := delegationServer(t, k.owner)
	_, raw := k.operatorRecordListing([]string{"0x" + sealID})
	sig := k.ownerSignatureOver(s.delegationDomain(), mustParseRecord(t, raw))
	ask := func() (*httptest.ResponseRecorder, bool) {
		r := requestOver("0GSealLog", sealID, raw, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, sig)
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}

	if w, ok := ask(); !ok {
		t.Fatalf("before the cutoff the operator record must be served, got HTTP %d: %s", w.Code, w.Body.String())
	}
	ts, _ := attestorAnswering(t, func() map[string]any {
		return revokedAnswer(k.owner, map[string]any{"operator_cutoff": time.Now().Unix() - 1800, "owner_since": 0})
	})
	s.RefreshDelegationState(context.Background(), ts.URL)
	w, ok := ask()
	if ok || !strings.Contains(w.Body.String(), "revoked") {
		t.Fatalf("an operator record issued before the operator cutoff must be refused, got ok=%v HTTP %d: %s", ok, w.Code, w.Body.String())
	}

	k2 := newDelegationKeys(t)
	k2.owner = k.owner
	k2.holder = k.holder
	k2.ownerKey = k.ownerKey
	k2.holderKey = k.holderKey
	k2.permissions = delegation.OperatorAllowed
	k2.issuedAt = time.Now().Unix() - 900
	k2.recordID = "0x" + strings.Repeat("d1", 32)
	_, raw2 := k2.operatorRecordListing([]string{"0x" + sealID})
	sig2 := k2.ownerSignatureOver(s.delegationDomain(), mustParseRecord(t, raw2))
	r2 := requestOver("0GSealLog", sealID, raw2, holderSigner(k.holderKey))
	r2.Header.Set(DelegationSignatureHeader, sig2)
	w2 := httptest.NewRecorder()
	if _, ok := s.verifyOwnerSigAs(w2, r2, "0GSealLog", sealID, k2.owner, ""); !ok {
		t.Fatalf("an operator record issued after the operator cutoff must stay served, got HTTP %d: %s", w2.Code, w2.Body.String())
	}
}

func TestARevokeIsRefusedWithinOnePullInterval(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := delegationServer(t, k.owner)
	s.adapter = authBridgeAdapter{}
	s.revocations = newRevocationState("")
	s.revocations.pulled(time.Now())
	ts, _ := attestorAnswering(t, func() map[string]any {
		return revokedAnswer(k.owner, map[string]any{"revoked": []string{k.recordID}, "owner_since": 0})
	})
	record := func() (*httptest.ResponseRecorder, bool) {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}

	interval := 50 * time.Millisecond
	stop := make(chan struct{})
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				s.RefreshDelegationState(context.Background(), ts.URL)
			}
		}
	}()
	defer func() {
		close(stop)
		done.Wait()
	}()
	pulls := ts.URL
	_ = pulls
	bound := time.Now().Add(10 * interval)
	for {
		w, ok := record()
		if !ok && strings.Contains(w.Body.String(), "revoked") {
			return
		}
		if time.Now().After(bound) {
			t.Fatalf("a revoke must be refused within one pull interval, still ok=%v HTTP %d: %s", ok, w.Code, w.Body.String())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestBothCutoffsRefuseTheirOwnKinds(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.OperatorAllowed
	k.issuedAt = time.Now().Unix() - 3600
	cutoff := time.Now().Unix() - 1800
	s, sealID := delegationServer(t, k.owner)

	sessionOlder := newDelegationKeys(t)
	sessionOlder.owner, sessionOlder.holder = k.owner, k.holder
	sessionOlder.ownerKey, sessionOlder.holderKey = k.ownerKey, k.holderKey
	sessionOlder.permissions = delegation.SessionPreset
	sessionOlder.issuedAt = cutoff - 60
	sessionOlder.recordID = "0x" + strings.Repeat("e1", 32)
	sessionNewer := newDelegationKeys(t)
	sessionNewer.owner, sessionNewer.holder = k.owner, k.holder
	sessionNewer.ownerKey, sessionNewer.holderKey = k.ownerKey, k.holderKey
	sessionNewer.permissions = delegation.SessionPreset
	sessionNewer.issuedAt = cutoff + 60
	sessionNewer.recordID = "0x" + strings.Repeat("e2", 32)

	ts, _ := attestorAnswering(t, func() map[string]any {
		return revokedAnswer(k.owner, map[string]any{"session_cutoff": cutoff, "operator_cutoff": cutoff, "owner_since": 0})
	})
	s.RefreshDelegationState(context.Background(), ts.URL)

	score := func(w *httptest.ResponseRecorder, ok bool) string {
		switch {
		case ok:
			return "served"
		case strings.Contains(w.Body.String(), "revoked"):
			return "revoked"
		default:
			return fmt.Sprintf("other %d: %s", w.Code, w.Body.String())
		}
	}

	operatorAsk := func() (*httptest.ResponseRecorder, bool) {
		_, raw := k.operatorRecordListing([]string{"0x" + sealID})
		sig := k.ownerSignatureOver(s.delegationDomain(), mustParseRecord(t, raw))
		r := requestOver("0GSealLog", sealID, raw, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, sig)
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, "")
		return w, ok
	}
	sessionAsk := func(which *delegationKeys) (*httptest.ResponseRecorder, bool) {
		r := which.delegationRequest("0GSealLog", sealID, holderSigner(which.holderKey))
		r.Header.Set(DelegationSignatureHeader, which.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		_, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, which.owner, "")
		return w, ok
	}

	if w, ok := sessionAsk(sessionOlder); score(w, ok) != "revoked" {
		t.Fatalf("a session record issued before the session cutoff: %s", score(w, ok))
	}
	if w, ok := sessionAsk(sessionNewer); score(w, ok) != "served" {
		t.Fatalf("a session record issued after the session cutoff: %s", score(w, ok))
	}
	if w, ok := operatorAsk(); score(w, ok) != "revoked" {
		t.Fatalf("an operator record issued before the operator cutoff: %s", score(w, ok))
	}
}
