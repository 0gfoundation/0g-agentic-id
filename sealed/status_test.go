package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ── severityOf ─────────────────────────────────────────────────────────────

func TestSeverityOf_NilIsRunning(t *testing.T) {
	if got := severityOf(nil); got != "running" {
		t.Errorf("severityOf(nil) = %q; want running", got)
	}
}

func TestSeverityOf_InsufficientFundsIsWarning(t *testing.T) {
	// The 0g-storage client raises "Failed to submit log entry: Failed to
	// send transaction to append log entry: failed to send transaction:
	// insufficient funds for transfer" — the substring "insufficient funds"
	// is the stable signal.
	err := errors.New("upload openclaw.json: 0g-storage upload: " +
		"Failed to submit log entry: insufficient funds for transfer")
	if got := severityOf(err); got != "warning" {
		t.Errorf("severityOf(insufficient funds err) = %q; want warning", got)
	}
}

func TestSeverityOf_InsufficientBalanceIsWarning(t *testing.T) {
	// Some chains say "insufficient balance" instead.
	err := errors.New("rpc error: insufficient balance for transaction fee")
	if got := severityOf(err); got != "warning" {
		t.Errorf("severityOf(insufficient balance err) = %q; want warning", got)
	}
}

func TestSeverityOf_CaseInsensitive(t *testing.T) {
	// Some upstreams shout. Make sure casing doesn't sneak past the matcher.
	err := errors.New("INSUFFICIENT FUNDS FOR TRANSFER")
	if got := severityOf(err); got != "warning" {
		t.Errorf("severityOf(uppercase err) = %q; want warning", got)
	}
}

func TestSeverityOf_GasExhaustedBareRevertIsWarning(t *testing.T) {
	// A near-empty seal wallet can fail as a data-less revert rather than
	// "insufficient funds": eth_estimateGas caps the gas budget at what the
	// balance affords, execution runs out mid-way. Reproduced against a
	// real 0.0008 OG balance.
	err := errors.New("Failed to submit file: Failed to send transaction to append log entry: " +
		"failed to send transaction: execution reverted; data: 0x")
	if got := severityOf(err); got != "warning" {
		t.Errorf("severityOf(gas-exhausted bare revert) = %q; want warning", got)
	}
}

// uploadFailure builds an upload error in the shape the uploader returns
// for a failed blob: the role, then dataplane.Upload's single line
// "0g-storage upload: <cause>", where the cause is the storage SDK's error
// flattened onto that line.
func uploadFailure(cause string) error {
	return fmt.Errorf("upload openclaw.json: %w", errors.New("0g-storage upload: "+
		"Failed to submit log entry: Failed to send transaction to append log entry: "+
		"failed to send transaction: "+cause))
}

func TestSeverityOf_UploadFailureShape(t *testing.T) {
	for cause, want := range map[string]string{
		"insufficient funds for gas * price + value": "warning",
		"execution reverted; data: 0x":               "warning",
		"nonce too low":                              "error",
		"context deadline exceeded":                  "error",
	} {
		if got := severityOf(uploadFailure(cause)); got != want {
			t.Errorf("severityOf(upload failure %q) = %q; want %s", cause, got, want)
		}
	}
}

func TestSeverityOf_GenericErrorIsError(t *testing.T) {
	// Unknown / system-level errors stay "error" so the 5-failure escalation
	// still defends against silent system failures.
	for _, msg := range []string{
		"connection refused",
		"chain reverted: nonce too low",
		"openclaw not responding",
		"tee attestation expired",
		"",
	} {
		err := errors.New(msg)
		if got := severityOf(err); got != "error" {
			t.Errorf("severityOf(%q) = %q; want error", msg, got)
		}
	}
}

// ── summarizeError ─────────────────────────────────────────────────────────

func TestSummarizeError_NilIsEmpty(t *testing.T) {
	if got := summarizeError(nil); got != "" {
		t.Errorf("summarizeError(nil) = %q; want \"\"", got)
	}
}

func TestSummarizeError_SingleLinePassthrough(t *testing.T) {
	err := errors.New("connection refused")
	if got := summarizeError(err); got != "connection refused" {
		t.Errorf("summarizeError(single-line) = %q; want passthrough", got)
	}
}

func TestSummarizeError_UploadFailureIsWhole(t *testing.T) {
	// An upload error is one line naming the role and the SDK's cause; the
	// owner sees all of it.
	err := uploadFailure("insufficient funds for gas * price + value")
	want := "upload openclaw.json: 0g-storage upload: Failed to submit log entry: " +
		"Failed to send transaction to append log entry: failed to send transaction: " +
		"insufficient funds for gas * price + value"
	if got := summarizeError(err); got != want {
		t.Errorf("summarizeError(upload failure):\n got %q\n want %q", got, want)
	}
}

func TestSummarizeError_MultilineKeepsLastNonEmpty(t *testing.T) {
	// Legacy shape: the 0g-storage CLI's multi-line output (uploads ran
	// through it before they moved in-process): many INFO/WARN lines, then
	// the final FATA on terminal failure. We want the FATA.
	raw := "INFO[2026-05-15T02:18:36Z] Selecting nodes ...\n" +
		"INFO[2026-05-15T02:18:38Z] submit with fee fee(neuron)=122934579848\n" +
		"WARN[2026-05-15T02:18:39Z] Upload failed, retrying error=\"...\"\n" +
		"FATA[2026-05-15T02:18:45Z] Failed to upload file error=\"insufficient funds for transfer\"\n"
	err := errors.New(raw)
	got := summarizeError(err)
	if !strings.HasPrefix(got, "FATA") {
		t.Errorf("summarizeError multiline:\n got %q\n want a line starting with FATA", got)
	}
	if !strings.Contains(got, "insufficient funds") {
		t.Errorf("summarizeError dropped the actual cause: %q", got)
	}
}

func TestSummarizeError_TrailingBlanksIgnored(t *testing.T) {
	err := errors.New("real cause\n\n   \n")
	if got := summarizeError(err); got != "real cause" {
		t.Errorf("summarizeError(trailing blanks) = %q; want \"real cause\"", got)
	}
}

// ── runtimeStatus ──────────────────────────────────────────────────────────

func TestRuntimeStatus_DefaultIsRunning(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	level, msg := s.Get()
	if level != "running" || msg != "" {
		t.Errorf("default status = (%q, %q); want (running, \"\")", level, msg)
	}
}

func TestRuntimeStatus_SetReturnsPrevious(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	if prev := s.Set("warning", "needs funds"); prev != "running" {
		t.Errorf("Set returned %q; want running", prev)
	}
	if prev := s.Set("warning", "needs funds"); prev != "warning" {
		t.Errorf("re-Set returned %q; want warning (no transition)", prev)
	}
	if prev := s.Set("running", ""); prev != "warning" {
		t.Errorf("recover Set returned %q; want warning", prev)
	}
}

func TestRuntimeStatus_GetReflectsLatestSet(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	s.Set("error", "openclaw exit")
	level, msg := s.Get()
	if level != "error" || msg != "openclaw exit" {
		t.Errorf("Get = (%q, %q); want (error, openclaw exit)", level, msg)
	}
}

func TestRuntimeStatus_ConcurrentSetGetSafe(t *testing.T) {
	// Race-detector test: Set and Get from many goroutines should not
	// trip the race detector. (Run with `go test -race`.)
	s := &runtimeStatus{level: "running"}
	const N = 200
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				s.Set("warning", "x")
			} else {
				s.Set("running", "")
			}
		}(i)
		go func() {
			defer wg.Done()
			_, _ = s.Get()
		}()
	}
	wg.Wait()
}

// A pinned warning (an owner-supplied sealed key that did not apply) is what
// a "running" runtime reports, so neither a drift success nor a heartbeat can
// report the keyless agent healthy; a real warning or error still wins, and
// the pin shows again once they clear.
func TestRuntimeStatus_PinnedWarningOverridesRunning(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	s.Pin("secret_env_not_applied: owner_mismatch")
	if level, msg := s.Get(); level != "warning" || msg != "secret_env_not_applied: owner_mismatch" {
		t.Fatalf("pinned Get = (%q, %q)", level, msg)
	}

	s.Set("warning", "insufficient funds")
	if level, msg := s.Get(); level != "warning" || msg != "insufficient funds" {
		t.Fatalf("a real warning must win: (%q, %q)", level, msg)
	}
	if prev := s.Set("running", ""); prev != "warning" {
		t.Fatalf("recover Set returned %q", prev)
	}
	if level, msg := s.Get(); level != "warning" || msg != "secret_env_not_applied: owner_mismatch" {
		t.Fatalf("after recovery the pin shows again: (%q, %q)", level, msg)
	}
	// Set reports the effective previous level, so a caller that pushes on
	// a transition away from "running" does not mistake the pin for health.
	if prev := s.Set("running", ""); prev != "warning" {
		t.Fatalf("Set with only the pin returned %q; want warning", prev)
	}

	s.Set("error", "openclaw exit")
	if level, _ := s.Get(); level != "error" {
		t.Fatalf("an error must win over the pin, got %q", level)
	}

	s.Set("running", "")
	s.Pin("")
	if level, msg := s.Get(); level != "running" || msg != "" {
		t.Fatalf("cleared pin: (%q, %q)", level, msg)
	}
}

func TestSupervisorFailureCannotBeClearedByDriftOrHeartbeat(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	s.SupervisorFailed("supervisor exhausted retries")
	s.Set("running", "")
	level, message := s.Get()
	if level != "error" || message != "supervisor exhausted retries" {
		t.Fatal("upload recovery revived a dead process")
	}
	s.Set("warning", "needs funds")
	level, _ = s.Get()
	if level != "error" {
		t.Fatal("warning hid the supervisor failure")
	}
	s.SupervisorRecovered()
	level, _ = s.Get()
	if level != "warning" {
		t.Fatal("confirmed process recovery did not release supervisor failure")
	}
}

// Settings that give the agent no usable model show as a warning (the agent
// is up but cannot answer) until a settings push applies.
func TestRuntimeStatus_SettingsIssueShowsUntilCleared(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	if prev := s.SettingsIssue("owner settings: model is required"); prev != "running" {
		t.Fatalf("SettingsIssue returned %q", prev)
	}
	if level, msg := s.Get(); level != "warning" || msg != "owner settings: model is required" {
		t.Fatalf("settings issue Get = (%q, %q)", level, msg)
	}
	s.Pin("secret_env_not_applied: owner_mismatch")
	if _, msg := s.Get(); msg != "secret_env_not_applied: owner_mismatch" {
		t.Fatalf("the credential pin comes first, got %q", msg)
	}
	s.Pin("")
	s.Set("error", "openclaw exit")
	if level, _ := s.Get(); level != "error" {
		t.Fatalf("an error must win over the settings issue, got %q", level)
	}
	s.Set("running", "")
	if prev := s.SettingsIssue(""); prev != "warning" {
		t.Fatalf("clearing returned %q", prev)
	}
	if level, msg := s.Get(); level != "running" || msg != "" {
		t.Fatalf("cleared: (%q, %q)", level, msg)
	}
}

// While the agent belongs to another owner, the container reports so, over
// any other state, until it is back with its owner.
func TestRuntimeStatus_AStartThatIsTriedAgainAndASaveThatWaits(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	want := func(level, msg string) {
		t.Helper()
		if l, m := s.Get(); l != level || m != msg {
			t.Fatalf("%s %q, want %s %q", l, m, level, msg)
		}
	}
	if !s.SaveIssue("waits") || s.SaveIssue("waits") {
		t.Fatal("changed is wrong")
	}
	want("warning", "waits")
	s.SettingsIssue("no model")
	want("warning", "no model")
	s.SettingsIssue("")
	s.Set("warning", "storage refused: full")
	want("warning", "storage refused: full")
	s.Set("running", "")
	want("warning", "waits")
	s.StartsAgain("the chain node is behind")
	want("starting", "the chain node is behind")
	s.StartsAgain("")
	if !s.SaveIssue("") {
		t.Fatal("not cleared")
	}
	want("running", "")
}

func TestRuntimeStatus_WhatIsLostIsShownForAWhile(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	s.Lost("the last save did not get on chain", time.Now().Add(time.Hour))
	if level, msg := s.Get(); level != "warning" || msg != "the last save did not get on chain" {
		t.Fatalf("%s %q", level, msg)
	}
	s.SaveIssue("waits")
	if _, msg := s.Get(); msg != "waits; the last save did not get on chain" {
		t.Fatalf("beside what is wrong now: %q", msg)
	}
	s.ModelKeyIssue("no key")
	if level, msg := s.Get(); level != "error" || msg != "no key; the last save did not get on chain" {
		t.Fatalf("beside an error: %s %q", level, msg)
	}
	s.OwnerChanged("sold")
	if _, msg := s.Get(); msg != "sold" {
		t.Fatalf("somebody else's agent: %q", msg)
	}
	s.OwnerChanged("")
	s.ModelKeyIssue("")
	s.SaveIssue("")
	s.Lost("the last save did not get on chain", time.Now().Add(-time.Second))
	if level, msg := s.Get(); level != "running" || msg != "" {
		t.Fatalf("still %s %q", level, msg)
	}
}

func TestRuntimeStatus_ALossIsUntoldUntilAReportWithItWasHeard(t *testing.T) {
	inTempState(t)
	was := currentStatus
	t.Cleanup(func() { currentStatus = was })
	starts := func(lost string) string {
		currentStatus = &runtimeStatus{level: "running"}
		noteWhatIsLost(lost, nil, nil)
		_, msg := currentStatus.Get()
		return msg
	}
	if got := starts(""); got != "" || currentStatus.LossUntold() {
		t.Fatalf("nothing is lost, and it shows %q", got)
	}
	for _, found := range []string{"memory/: lost", "", ""} {
		if got := starts(found); got != "memory/: lost" || !currentStatus.LossUntold() {
			t.Fatalf("found %q, it shows %q", found, got)
		}
		if currentStatus.Tell(func(string, string) bool { return false }) || !currentStatus.LossUntold() {
			t.Fatal("told, and nobody has heard it")
		}
	}
	currentStatus.OwnerChanged("sold")
	if currentStatus.Tell(func(string, string) bool { return true }); !currentStatus.LossUntold() {
		t.Fatal("told by a report that does not say it")
	}
	currentStatus.OwnerChanged("")
	if currentStatus.Tell(func(string, string) bool { return true }); currentStatus.LossUntold() {
		t.Fatal("heard, and not told")
	}
	if _, msg := currentStatus.Get(); msg != "memory/: lost" {
		t.Fatalf("shown once only: %q", msg)
	}
	if got := starts(""); got != "" {
		t.Fatalf("told again: %q", got)
	}
}

func TestOwnerChangedStatus(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	s.Pin("pinned warning")
	if prev := s.OwnerChanged("transferred"); prev != "warning" {
		t.Fatalf("previous level %q", prev)
	}
	if level, msg := s.Get(); level != "error" || msg != "transferred" {
		t.Fatalf("%s %q", level, msg)
	}
	s.OwnerChanged("")
	if level, msg := s.Get(); level != "warning" || msg != "pinned warning" {
		t.Fatalf("after the owner is back: %s %q", level, msg)
	}
}

// A model key that cannot be used reports an error until a key renders,
// whichever start path renders it.
func TestModelKeyIssueStatus(t *testing.T) {
	s := &runtimeStatus{level: "running"}
	if !s.ModelKeyIssue("stopped over its model key") {
		t.Fatal("setting the issue is a change")
	}
	if level, msg := s.Get(); level != "error" || msg != "stopped over its model key" {
		t.Fatalf("got %s %q", level, msg)
	}
	// The restarts the supervisor gave up on failed over the key: the key says so.
	s.SupervisorFailed("supervisor exhausted retries")
	if _, msg := s.Get(); msg != "stopped over its model key" {
		t.Fatalf("got %q", msg)
	}
	s.SupervisorRecovered()
	if !s.ModelKeyIssue("") || s.ModelKeyIssue("") {
		t.Fatal("clearing is a change once")
	}
	if level, _ := s.Get(); level != "running" {
		t.Fatalf("got %s", level)
	}
}

// ── statusReporter.Flush ───────────────────────────────────────────────────

// Flush returns only once the report has left, carrying the status in force
// (a sealed exits right after it: the agent start failure must reach the
// attestor), and waits for a report already under way so that its own is
// the last.
func TestStatusReporterFlushSendsBeforeReturning(t *testing.T) {
	prev := currentStatus
	t.Cleanup(func() { currentStatus = prev })
	currentStatus = &runtimeStatus{level: "running"}

	var mu sync.Mutex
	var sent []string
	release := make(chan struct{})
	first := true
	r := newStatusReporter(func(level, msg string) bool {
		mu.Lock()
		wait := first
		first = false
		mu.Unlock()
		if wait {
			<-release // a report under way when Flush is called
		}
		mu.Lock()
		sent = append(sent, level+": "+msg)
		mu.Unlock()
		return true
	})
	r.Soon()
	currentStatus.SupervisorFailed("start harness: exit 1")
	done := make(chan struct{})
	go func() { r.Flush(5 * time.Second); close(done) }()
	select {
	case <-done:
		t.Fatal("Flush returned while a report was still under way")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Flush did not return")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) == 0 || !strings.Contains(sent[len(sent)-1], "start harness: exit 1") {
		t.Fatalf("last report %q, want the start failure", sent)
	}
	if level, _ := currentStatus.Get(); !strings.HasPrefix(sent[len(sent)-1], level+":") {
		t.Fatalf("last report %q, want level %s", sent[len(sent)-1], level)
	}
}

// Flush gives up after its timeout when the report hangs (an attestor that
// does not answer), so a sealed about to exit still exits.
func TestStatusReporterFlushTimesOut(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	r := newStatusReporter(func(string, string) bool { <-block; return true })
	start := time.Now()
	r.Flush(100 * time.Millisecond)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Flush took %v with a 100ms timeout", d)
	}
}

// The attestor takes "running" for the word that the agent runs. So what
// reports the status on its own starts after the agent did, and only there.
func TestPendingChangesAreReportedOnlyOnceTheAgentIsUp(t *testing.T) {
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	calls := map[string][]token.Position{}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, source, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				name := types.ExprString(call.Fun)
				calls[name] = append(calls[name], fset.Position(call.Pos()))
			}
			return true
		})
	}
	started, reported := calls["startAgent"], calls["reportPendingChanges"]
	if len(started) != 1 || len(reported) != 1 {
		t.Fatalf("startAgent is called at %v, reportPendingChanges at %v", started, reported)
	}
	if started[0].Filename != reported[0].Filename || reported[0].Line <= started[0].Line {
		t.Fatalf("changes are reported from %v on, before the agent starts at %v", reported[0], started[0])
	}
}
