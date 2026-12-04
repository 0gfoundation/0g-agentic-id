package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/framework"
	"seal-verify/internal/merge"
	"seal-verify/internal/state"
)

type fakeMerges struct {
	starts int
	busy   bool
	last   *merge.Status
}

func (f *fakeMerges) Start() (merge.Status, error) {
	f.starts++
	if f.busy {
		return merge.Status{MergeID: "running", State: merge.StateMerging}, merge.ErrBusy
	}
	st := merge.Status{MergeID: fmt.Sprintf("m%d", f.starts), State: merge.StateChecking}
	f.last = &st
	return st, nil
}

func (f *fakeMerges) Last() (merge.Status, bool) {
	if f.last == nil {
		return merge.Status{}, false
	}
	return *f.last, true
}

type plainAdapter struct{ framework.Framework }

func (plainAdapter) Name() string { return "openclaw" }

type taskAdapter struct{ plainAdapter }

func (taskAdapter) Name() string                                         { return "0g-harness" }
func (taskAdapter) TaskHome() string                                     { return "/home/agent" }
func (taskAdapter) CreateTask(context.Context, framework.TaskSpec) error { return nil }
func (taskAdapter) ArchiveTask(context.Context, string) error            { return nil }
func (taskAdapter) Task(context.Context, string) (framework.TaskState, error) {
	return framework.TaskState{}, nil
}

func mergeServer(t *testing.T) (*Server, func(string) string) {
	t.Helper()
	sign, owner := mustKey(t)
	ag := state.New()
	ag.Set([]byte{1}, "http://127.0.0.1:1", "deadbeef", owner, "1", "0x00", "1", "0x00", "")
	return &Server{agent: ag, publicURL: credAudience}, sign
}

// mergeReq signs a /_seal/merge request: a POST binds the body digest
// (also of an empty body), a GET does not.
func mergeReq(sign func(string) string, method, tag, body string) *http.Request {
	msg := fmt.Sprintf("%s:0xdeadbeef:%d:%s", tag, time.Now().Unix(), credAudience)
	if method == http.MethodPost {
		msg = fmt.Sprintf("%s:0xdeadbeef:%d:%s:%s", tag, time.Now().Unix(), sha256hex(body), credAudience)
	}
	r := httptest.NewRequest(method, "/_seal/merge", strings.NewReader(body))
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", sign(msg))
	return r
}

func serveMerge(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.handleMerge(w, r)
	return w
}

func TestMerge_StartsOncePerSignedRequest(t *testing.T) {
	s, sign := mergeServer(t)
	m := &fakeMerges{}
	s.SetMerge(m)

	req := mergeReq(sign, http.MethodPost, "0GSealMerge", "")
	w := serveMerge(s, req)
	if w.Code != http.StatusAccepted || m.starts != 1 {
		t.Fatalf("start: HTTP %d (%s), starts %d", w.Code, w.Body.String(), m.starts)
	}
	var st merge.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || st.MergeID != "m1" || st.State != merge.StateChecking {
		t.Fatalf("answer %s", w.Body.String())
	}

	// The same signed request again: refused, nothing starts.
	again := mergeReq(sign, http.MethodPost, "0GSealMerge", "")
	again.Header.Set("X-Auth-Message", req.Header.Get("X-Auth-Message"))
	again.Header.Set("X-Auth-Signature", req.Header.Get("X-Auth-Signature"))
	if w := serveMerge(s, again); w.Code != http.StatusConflict || m.starts != 1 {
		t.Fatalf("replay: HTTP %d, starts %d", w.Code, m.starts)
	}

	// A merge running: 409 with its status.
	m.busy = true
	refused := mergeReq(sign, http.MethodPost, "0GSealMerge", "{}")
	w = serveMerge(s, refused)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "merge_in_progress") || !strings.Contains(w.Body.String(), `"running"`) {
		t.Fatalf("busy: HTTP %d: %s", w.Code, w.Body.String())
	}

	// The refused request, sent again once the merge ended, starts nothing:
	// it was used.
	m.busy = false
	replay := mergeReq(sign, http.MethodPost, "0GSealMerge", "{}")
	replay.Header.Set("X-Auth-Message", refused.Header.Get("X-Auth-Message"))
	replay.Header.Set("X-Auth-Signature", refused.Header.Get("X-Auth-Signature"))
	starts := m.starts
	if w := serveMerge(s, replay); w.Code != http.StatusConflict || m.starts != starts {
		t.Fatalf("replay of a refused request: HTTP %d, starts %d → %d", w.Code, starts, m.starts)
	}
}

// The used requests are kept on disk: the next sealed refuses them too.
func TestMerge_ReplayAfterARestartIsRefused(t *testing.T) {
	record := filepath.Join(t.TempDir(), "owner-merges.json")
	s, sign := mergeServer(t)
	s.SetMergeRecord(record)
	m := &fakeMerges{}
	s.SetMerge(m)
	req := mergeReq(sign, http.MethodPost, "0GSealMerge", "")
	if w := serveMerge(s, req); w.Code != http.StatusAccepted {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
	next := &Server{agent: s.agent, publicURL: credAudience}
	next.SetMergeRecord(record)
	next.SetMerge(m)
	again := mergeReq(sign, http.MethodPost, "0GSealMerge", "")
	again.Header.Set("X-Auth-Message", req.Header.Get("X-Auth-Message"))
	again.Header.Set("X-Auth-Signature", req.Header.Get("X-Auth-Signature"))
	if w := serveMerge(next, again); w.Code != http.StatusConflict || m.starts != 1 {
		t.Fatalf("replay after a restart: HTTP %d, starts %d", w.Code, m.starts)
	}
}

// GET is owner-signed like GET /_seal/settings: 404 before any merge, then
// the status.
func TestMerge_StatusIsOwnerSigned(t *testing.T) {
	s, sign := mergeServer(t)
	other, _ := mustKey(t)
	m := &fakeMerges{}
	s.SetMerge(m)

	if w := serveMerge(s, httptest.NewRequest(http.MethodGet, "/_seal/merge", nil)); w.Code != http.StatusBadRequest {
		t.Fatalf("unsigned: HTTP %d", w.Code)
	}
	if w := serveMerge(s, mergeReq(other, http.MethodGet, "0GSealMerge", "")); w.Code != http.StatusUnauthorized {
		t.Fatalf("not the owner: HTTP %d", w.Code)
	}
	if w := serveMerge(s, mergeReq(sign, http.MethodGet, "0GSealSettings", "")); w.Code != http.StatusBadRequest {
		t.Fatalf("another tag: HTTP %d", w.Code)
	}
	if w := serveMerge(s, mergeReq(sign, http.MethodGet, "0GSealMerge", "")); w.Code != http.StatusNotFound {
		t.Fatalf("no merge yet: HTTP %d: %s", w.Code, w.Body.String())
	}
	m.last = &merge.Status{MergeID: "abc", State: merge.StateCommitted, Summary: "took 2"}
	w := serveMerge(s, mergeReq(sign, http.MethodGet, "0GSealMerge", ""))
	var st merge.Status
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.MergeID != "abc" || st.Summary != "took 2" {
		t.Fatalf("status: HTTP %d: %s", w.Code, w.Body.String())
	}
	if m.starts != 0 {
		t.Fatal("a GET started a merge")
	}
}

// A signature over one grammar does not pass the other: a GET's (no body
// digest) does not start a merge.
func TestMerge_POSTNeedsTheBodyDigest(t *testing.T) {
	s, sign := mergeServer(t)
	m := &fakeMerges{}
	s.SetMerge(m)
	get := mergeReq(sign, http.MethodGet, "0GSealMerge", "")
	post := httptest.NewRequest(http.MethodPost, "/_seal/merge", nil)
	post.Header.Set("X-Auth-Message", get.Header.Get("X-Auth-Message"))
	post.Header.Set("X-Auth-Signature", get.Header.Get("X-Auth-Signature"))
	if w := serveMerge(s, post); w.Code == http.StatusAccepted || m.starts != 0 {
		t.Fatalf("a GET signature started a merge: HTTP %d", w.Code)
	}
	// A digest of another body.
	r := mergeReq(sign, http.MethodPost, "0GSealMerge", `{"a":1}`)
	r.Body = http.NoBody
	r.ContentLength = 0
	if w := serveMerge(s, r); w.Code != http.StatusUnauthorized || m.starts != 0 {
		t.Fatalf("body swapped: HTTP %d", w.Code)
	}
	if w := serveMerge(s, mergeReq(sign, http.MethodPost, "0GSealMerge", `[1]`)); w.Code != http.StatusBadRequest || m.starts != 0 {
		t.Fatalf("not an object: HTTP %d", w.Code)
	}
}

// Only a framework that runs owner tasks merges: 400 for another, 503 while
// the runner is not installed yet.
func TestMerge_OtherFrameworksAre400(t *testing.T) {
	s, sign := mergeServer(t)
	if w := serveMerge(s, mergeReq(sign, http.MethodPost, "0GSealMerge", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no adapter yet: HTTP %d", w.Code)
	}
	s.mu.Lock()
	s.adapter = plainAdapter{}
	s.mu.Unlock()
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		w := serveMerge(s, mergeReq(sign, method, "0GSealMerge", ""))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unsupported_framework") || !strings.Contains(w.Body.String(), "openclaw") {
			t.Fatalf("%s on openclaw: HTTP %d: %s", method, w.Code, w.Body.String())
		}
	}
	s.mu.Lock()
	s.adapter = taskAdapter{}
	s.mu.Unlock()
	if w := serveMerge(s, mergeReq(sign, http.MethodPost, "0GSealMerge", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("0g-harness before the runner: HTTP %d", w.Code)
	}
}
