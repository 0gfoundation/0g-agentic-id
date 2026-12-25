package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

func TestUseStorage(t *testing.T) {
	t.Cleanup(func() { dataplane.UseV2(nil) })
	key := "0x" + strings.Repeat("11", 32)
	doc := map[string]any{"version": 1, "relayer": "https://relayer.example", "chain_id": 16602, "payouts": "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b",
		"write": map[string]any{"account": "mine", "key": key}, "read": []any{}}
	raw, _ := json.Marshal(doc)
	if err := useStorage(raw); err != nil {
		t.Fatal(err)
	}
	if v := dataplane.ActiveV2(); v == nil || v.Write.Account != "mine" || v.Relayer != "https://relayer.example" {
		t.Fatalf("active %+v", v)
	}
	doc["version"] = 2
	raw, _ = json.Marshal(doc)
	if err := useStorage(raw); err == nil || strings.Contains(err.Error(), "1111") {
		t.Fatalf("err = %v", err)
	}
	if err := useStorage(nil); err != nil || dataplane.ActiveV2() != nil {
		t.Fatalf("without the field: %v, active %+v", err, dataplane.ActiveV2())
	}
}

type noRoles struct{ framework.Framework }

func (noRoles) Roles() []framework.RoleSpec { return nil }

func TestKeepChain_CommitsUntilTheChainIsRightAndLooksAgainLater(t *testing.T) {
	first, most := checkFirst, checkAtMost
	checkFirst, checkAtMost = time.Millisecond, 4*time.Millisecond
	t.Cleanup(func() { checkFirst, checkAtMost = first, most })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	answers := []struct {
		why string
		err error
	}{{"", errors.New("rpc down")}, {"skills/ is not in the agent's storage account", nil}, {"skills/ is not in the agent's storage account", nil}, {"", nil}, {"persona on chain is not what this container wrote or read", nil}, {"", nil}}
	asked, log := 0, []string{}
	done := make(chan struct{})
	behind := func(context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if asked == len(answers) {
			cancel()
			return "", nil
		}
		a := answers[asked]
		asked++
		log = append(log, "asked")
		return a.why, a.err
	}
	commit := func(context.Context, map[string][]byte) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, "committed")
	}
	go func() {
		keepChain(ctx, watcher.New(noRoles{}, state.New(), watcher.Config{}), behind, commit)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("does not end with its context")
	}
	want := []string{"asked", "asked", "committed", "asked", "committed", "asked", "asked", "committed", "asked"}
	if !slices.Equal(log, want) {
		t.Fatalf("%v, want %v", log, want)
	}
}

func TestHandInLast_TriesAgainWhileAnotherRuns(t *testing.T) {
	again := lastAgain
	lastAgain = time.Millisecond
	t.Cleanup(func() { lastAgain = again })
	w := watcher.New(noRoles{}, state.New(), watcher.Config{})
	tries := 0
	handInLast(context.Background(), w, func(context.Context, map[string][]byte) error {
		if tries++; tries < 3 {
			return &uploader.Later{After: time.Hour, Why: "commit_running"}
		}
		return nil
	})
	if tries != 3 {
		t.Fatalf("%d tries", tries)
	}
	tries = 0
	handInLast(context.Background(), w, func(context.Context, map[string][]byte) error {
		tries++
		return errors.New("refused")
	})
	if tries != 1 {
		t.Fatalf("%d tries after a refusal", tries)
	}
	ctx, cancel := context.WithCancel(context.Background())
	handInLast(ctx, w, func(context.Context, map[string][]byte) error {
		cancel()
		return &uploader.Later{After: time.Hour, Why: "commit_running"}
	})
	tries = 0
	handInLast(ctx, w, func(context.Context, map[string][]byte) error { tries++; return nil })
	if tries != 0 {
		t.Fatal("begins after the budget is spent")
	}
}
