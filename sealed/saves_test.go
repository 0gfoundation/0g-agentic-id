package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		keepChain(ctx, watcher.New(noRoles{}, state.New(), watcher.Config{}), behind, func() bool { return false }, commit)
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

func TestKeepChain_LooksAgainSoonWhileACommitIsNotSettled(t *testing.T) {
	first, most, open := checkFirst, checkAtMost, checkOpen
	checkFirst, checkAtMost, checkOpen = time.Hour, time.Hour, time.Millisecond
	t.Cleanup(func() { checkFirst, checkAtMost, checkOpen = first, most, open })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	looks, asked := 0, 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepChain(ctx, watcher.New(noRoles{}, state.New(), watcher.Config{}), func(context.Context) (string, error) {
			if looks++; looks == 3 {
				cancel()
			}
			return "", nil
		}, func() bool { asked++; return asked%4 == 0 }, func(context.Context, map[string][]byte) {})
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("waits the whole hour although a commit is not settled")
	}
	if looks != 3 || asked != 8 {
		t.Fatalf("%d looks, asked %d times", looks, asked)
	}
}

func TestHandInLast_TriesAgainAsLongAsItMayHelp(t *testing.T) {
	again := lastAgain
	lastAgain = time.Millisecond
	t.Cleanup(func() { lastAgain = again })
	w := watcher.New(noRoles{}, state.New(), watcher.Config{})
	soon, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	for _, c := range []struct {
		name  string
		err   error
		again bool
	}{
		{"another one runs", &uploader.Answered{Err: &uploader.Later{After: time.Hour, Why: "commit_running"}}, true},
		{"taken, and not on chain yet", fmt.Errorf("commit: %w", uploader.ErrUnsettled), true},
		{"unsettled, whatever else is said", fmt.Errorf("%w; %w", &uploader.Answered{Err: errors.New("no")}, uploader.ErrUnsettled), true},
		{"the chain moved on", &uploader.Answered{Err: uploader.ErrStale}, true},
		{"the connection broke before anything was handed in", errors.New("read chain entries: connection reset"), true},
		{"the pace, soon enough", &uploader.Later{After: time.Second, Why: "commit_pace"}, true},
		{"the pace, too late", &uploader.Later{After: time.Hour, Why: "commit_pace"}, false},
		{"refused by the attestor", &uploader.Answered{Err: errors.New("files_missing")}, false},
		{"commits are off", &uploader.Answered{Err: &uploader.Closed{Code: "commits_off", Text: "commits_off: m"}}, false},
		{"another boot is the present one, and a commit is open", fmt.Errorf("%w; %w", &uploader.Answered{Err: &uploader.Closed{Code: "not_the_current_boot"}}, uploader.ErrUnsettled), false},
		{"no money for storage", &dataplane.Refused{Reason: "no_funds"}, false},
	} {
		tries := 0
		handInLast(soon, w, func(context.Context, map[string][]byte) error {
			if tries++; tries < 3 {
				return c.err
			}
			return nil
		})
		if want := map[bool]int{true: 3, false: 1}[c.again]; tries != want {
			t.Errorf("%s: %d tries, want %d", c.name, tries, want)
		}
	}
	tries := 0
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
