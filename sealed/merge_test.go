package main

import (
	"testing"
	"time"

	"seal-verify/internal/report"
)

// Only the upstream record is left out of the boot restore; a legacy role
// still goes to HandleLegacy.
func TestIsUpstreamRecord(t *testing.T) {
	for desc, want := range map[string]bool{
		`{"role":"upstream","storage_ptr":{"root_hash":"0x01"},"upstream":{"source":"5","digest":"0x02"}}`: true,
		`{"role":"upstream"}`: true,
		`{"role":"persona"}`:  false,
		`{"role":"skills/"}`:  false,
		`upstream`:            false,
		`{"role":"Upstream"}`: false,
	} {
		if got := isUpstreamRecord(desc); got != want {
			t.Errorf("isUpstreamRecord(%s) = %v", desc, got)
		}
	}
}

// An upstream merge's commit carries all drift, so the ticks after it see
// none: it clears what failed watcher commits left (merge.go Commit).
func TestCommitSucceededClearsFailures(t *testing.T) {
	prevFailures, prevRetry, prevStatus := consecutiveApplyFailures, commitRetry, currentStatus
	t.Cleanup(func() { consecutiveApplyFailures, commitRetry, currentStatus = prevFailures, prevRetry, prevStatus })
	commitRetry = &commitBackoff{}
	currentStatus = &runtimeStatus{level: "running"}
	now := time.Now()
	commitRetry.Failed(now, "c")
	consecutiveApplyFailures = 6
	currentStatus.Set("error", "agent data not committed")

	commitSucceeded("", nil, "", report.NewBinding(""))

	if wait, _ := commitRetry.Wait(now, "c"); wait != 0 || consecutiveApplyFailures != 0 {
		t.Fatalf("backoff %s, failures %d; want both cleared", wait, consecutiveApplyFailures)
	}
	if level, _ := currentStatus.Get(); level != "running" {
		t.Fatalf("status %q; want running", level)
	}
}
