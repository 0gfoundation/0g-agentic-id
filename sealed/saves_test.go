package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/config"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/layers"
	"seal-verify/internal/report"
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
		{"all is saved but a role that waits", fmt.Errorf("everything but skills/ is saved: %w", &uploader.Waiting{Err: errors.New("connection reset")}), false},
	} {
		tries := 0
		handInLast(soon, w, func(context.Context, func() map[string][]byte) error {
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
	handInLast(ctx, w, func(context.Context, func() map[string][]byte) error {
		cancel()
		return &uploader.Later{After: time.Hour, Why: "commit_running"}
	})
	tries = 0
	handInLast(ctx, w, func(context.Context, func() map[string][]byte) error { tries++; return nil })
	if tries != 0 {
		t.Fatal("begins after the budget is spent")
	}
}

type everNew struct {
	framework.Framework
	reads int
}

func (*everNew) Roles() []framework.RoleSpec { return []framework.RoleSpec{{Name: "notes.md"}} }

func (f *everNew) EvolutionFor(context.Context, string) ([]byte, error) {
	f.reads++
	return fmt.Appendf(nil, "read %d", f.reads), nil
}

func TestHandInLast_ReadsTheDiskAgainForEachTry(t *testing.T) {
	again := lastAgain
	lastAgain = time.Millisecond
	t.Cleanup(func() { lastAgain = again })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var had []string
	handInLast(ctx, watcher.New(&everNew{}, state.New(), watcher.Config{}), func(_ context.Context, read func() map[string][]byte) error {
		if had = append(had, string(read()["notes.md"])); len(had) < 3 {
			return uploader.ErrUnsettled
		}
		return nil
	})
	if want := []string{"read 1", "read 2", "read 3"}; !slices.Equal(had, want) {
		t.Fatalf("it hands in %v, want %v", had, want)
	}
}

type stopNoted struct {
	graceful time.Duration
	disk     func()
}

func (m *stopNoted) Stop(ctx context.Context) { m.StopWithin(ctx, 0) }

func (m *stopNoted) StopWithin(_ context.Context, graceful time.Duration) {
	m.graceful = graceful
	if m.disk != nil {
		m.disk()
	}
}

func savedWorld(t *testing.T, wallet bool) *modelWorld {
	t.Helper()
	inAHurry(t)
	w := newModelWorld(t, 7, rand.New(rand.NewSource(7)), wallet, false)
	w.patient = true
	w.boot(0, false)
	if w.proc == nil {
		t.Fatal("the world does not start")
	}
	t.Cleanup(w.close)
	return w
}

func TestTheFirstReportIsSentUntilItIsHeard(t *testing.T) {
	was := reportAgain
	reportAgain = time.Millisecond
	t.Cleanup(func() { reportAgain = was })
	var said atomic.Int32
	untilHeard(func() bool { return said.Add(1) == 1 })
	if time.Sleep(20 * time.Millisecond); said.Load() != 1 {
		t.Fatalf("heard at once, and said %d times", said.Load())
	}
	said.Store(0)
	untilHeard(func() bool { return said.Add(1) == 3 })
	waitFor(t, "it is heard", func() bool { return said.Load() == 3 })
	if time.Sleep(20 * time.Millisecond); said.Load() != 3 {
		t.Fatalf("heard the third time, and said %d times", said.Load())
	}
}

func TestWhatIsLost(t *testing.T) {
	on := decryptedEntry{Role: "memory/", DataHash: [32]byte{1}}
	hash := fmt.Sprintf("0x%x", on.DataHash)
	for _, c := range []struct{ name, words, lastWord, want string }{
		{"nothing to tell", "", `{"stored":{"memory/":[]}}`, ""},
		{"it was killed before it said a word", "it ended", "", "it ended"},
		{"its word cannot be read", "it ended", `[]`, "it ended"},
		{"its word is of another kind", "it ended", `{"kept":{"memory/":["` + hash + `"]}}`, "it ended"},
		{"all is on chain", "it ended", `{"stored":{"memory/":["0x02","` + hash + `"],"skills/":[""]}}`, ""},
		{"one is not", "it ended", `{"stored":{"memory/":["0x02"],"skills/":[""]}}`, "memory/: it ended"},
		{"two are not", "it ended", `{"stored":{"skills/":["0x03"],"memory/":[""]}}`, "memory/, skills/: it ended"},
	} {
		if got := whatIsLost(c.words, json.RawMessage(c.lastWord), []decryptedEntry{on, {Role: "memory/", DataHash: [32]byte{9}}}); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSaves_AStopHandsInWhatIsThere(t *testing.T) {
	for _, c := range []struct {
		name             string
		wallet, sold, v1 bool
		held             bool
		last             bool
	}{
		{name: "through the attestor", last: true},
		{name: "by the agent's own wallet", wallet: true},
		{name: "sold", sold: true},
		{name: "on v1 with nothing held back", v1: true},
		{name: "on v1 with a change held back", v1: true, held: true, last: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := savedWorld(t, c.wallet)
			s := w.proc.saving
			s.sold = func() bool { return c.sold }
			if c.held {
				w.att.pace = 1
				w.disk.write("APPEND_SYSTEM.md", "persona 1")
				w.note("APPEND_SYSTEM.md", "persona 1")
				if err := w.save(w.proc, false); err == nil || !s.upload.HeldBack() {
					t.Fatalf("err = %v, held back %v", err, s.upload.HeldBack())
				}
			}
			if c.v1 {
				dataplane.UseV2(nil)
			}
			mgr := &stopNoted{disk: func() { w.disk.write("APPEND_SYSTEM.md", "written while it stops") }}
			go s.watch.Run(w.ctx)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s.stop(ctx, mgr)
			asked := 0
			for _, r := range w.att.rows {
				if r.last {
					asked++
				}
			}
			if said := w.att.over == w.att.token; said != (!c.wallet && !c.sold) {
				t.Fatalf("it has said that nothing more is saved: %v", said)
			}
			tried := asked > 0 || w.att.lastAsks > 0
			if tried != c.last || (mgr.graceful == stopBeforeSave) == c.wallet {
				t.Fatalf("a last save: %v, want %v; the framework had %s", tried, c.last, mgr.graceful)
			}
			if c.last && !c.v1 && !strings.Contains(w.onChain()["APPEND_SYSTEM.md"], "while it stops") {
				t.Fatalf("on chain %q", w.onChain()["APPEND_SYSTEM.md"])
			}
			select {
			case <-s.watch.Done():
			default:
				t.Fatal("the watcher still runs")
			}
			select {
			case <-s.hurry:
			default:
				t.Fatal("a commit under way is waited for")
			}
		})
	}
}

func TestSaves_TheRecordSaysWhatMayBeOpen(t *testing.T) {
	w := savedWorld(t, false)
	w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
	for _, stuck := range []bool{false, true} {
		w.att.stuck = stuck
		w.writes("APPEND_SYSTEM.md", fmt.Sprintf("written while the attestor is stuck: %v", stuck))
		err := w.save(w.proc, false)
		rec, ok := loadSynced()
		if (err != nil) != stuck || !ok || rec.Open != stuck {
			t.Fatalf("stuck %v: %v, the record says open %v", stuck, err, rec.Open)
		}
	}
}

func TestSaves_WhatIsSaidToBeLeft(t *testing.T) {
	late := fmt.Errorf("commit: %w", context.DeadlineExceeded)
	for _, c := range []struct {
		err          error
		before, want string
	}{
		{nil, "before", ""},
		{&uploader.Answered{Err: &uploader.Later{Why: "commit_pace"}}, "", "the attestor took no more saves"},
		{late, "storage refused: full", "storage refused: full"},
		{late, "", "there was no time left"},
		{fmt.Errorf("%w: no answer", uploader.ErrUnsettled), "", "the attestor did not say that it took the last save"},
		{&dataplane.Refused{Reason: "no_funds"}, "before", "storage refused: no_funds"},
	} {
		if got := leftBehind(c.err, c.before); got != c.want {
			t.Errorf("%v (before %q): %q, want %q", c.err, c.before, got, c.want)
		}
	}
}

func (w *modelWorld) writes(name, content string) {
	w.disk.write(name, content)
	w.note(name, content)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited in vain: %s", what)
}

func TestSaves_AStopWhileASaveIsOpenSavesWhatCameAfterIt(t *testing.T) {
	for _, c := range []struct{ closed, afterTheStop bool }{{false, false}, {true, false}, {true, true}} {
		closed := c.closed
		w := savedWorld(t, false)
		s := w.proc.saving
		w.att.stuck = true
		w.writes("APPEND_SYSTEM.md", "persona 1")
		ticked := make(chan error, 1)
		go s.watch.Exclusive(func() { ticked <- s.upload.Apply(w.ctx, s.watch.Read(w.ctx)) })
		waitFor(t, "the save is taken", func() bool {
			w.att.mu.Lock()
			defer w.att.mu.Unlock()
			return len(w.att.rows) == 1
		})
		w.writes("APPEND_SYSTEM.md", "persona 2, written while the save was open")
		w.att.mu.Lock()
		if closed {
			w.att.token, w.att.closed = "closed", w.att.token
		}
		w.att.mu.Unlock()
		worked := func() {
			w.att.mu.Lock()
			defer w.att.mu.Unlock()
			w.att.stuck = false
			w.att.carryOutAll()
		}
		budget := 10 * time.Second
		if c.afterTheStop {
			budget = 2 * time.Second
		} else {
			time.AfterFunc(200*time.Millisecond, worked)
		}
		go s.watch.Run(w.ctx)
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		s.stop(ctx, &stopNoted{})
		cancel()
		if c.afterTheStop {
			worked()
		}
		if err := <-ticked; !errors.Is(err, uploader.ErrUnsettled) {
			t.Fatalf("the open save says %v", err)
		}
		if got := w.onChain()["APPEND_SYSTEM.md"]; got != "persona 2, written while the save was open" || len(w.att.rows) < 2 || !w.att.rows[1].last {
			t.Fatalf("%+v: %q on chain, %d saves", c, got, len(w.att.rows))
		}
	}
}

func TestSaves_AStopEndsALook(t *testing.T) {
	w := savedWorld(t, false)
	s := w.proc.saving
	w.writes("APPEND_SYSTEM.md", "persona 1")
	never := make(chan struct{})
	defer close(never)
	w.chain.mu.Lock()
	w.chain.hangs = never
	w.chain.mu.Unlock()
	go s.watch.Run(w.ctx)
	go s.keep(w.ctx)
	waitFor(t, "the look has begun", func() bool {
		w.chain.mu.Lock()
		defer w.chain.mu.Unlock()
		return w.chain.hangs == nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.stop(ctx, &stopNoted{})
	if got := w.onChain()["APPEND_SYSTEM.md"]; got != "persona 1" {
		t.Fatalf("on chain %q", got)
	}
}

func TestSaves_TheOwnerIsToldWhatWaitsAndWhatCannotBeNoted(t *testing.T) {
	t.Cleanup(func() {
		commitRetry.Succeeded()
		currentStatus.SaveIssue("")
	})
	w := savedWorld(t, false)
	s := w.proc.saving
	reports := 0
	s.watchFor(w.disk, w.proc.agent, func(ctx context.Context, plaintexts map[string][]byte) {
		handleDrift(ctx, plaintexts, s.upload, "http://127.0.0.1:1", w.seal, w.sealID, nil)
	}, func() { reports++ })
	w.att.pace = 1000
	w.writes("APPEND_SYSTEM.md", "persona 1")
	s.commit(w.ctx, s.watch.Read(w.ctx))
	now := time.Now()
	for after, want := range map[time.Duration]string{time.Minute: "", waitsLong: "more than 30 minutes", 2 * time.Hour: "for 2 hours", 5*time.Hour + time.Minute: "for 5 hours"} {
		if got := s.issue(now.Add(after)); (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Fatalf("after %s: %q", after, got)
		}
	}
	commitRetry.since = now.Add(-time.Hour)
	s.tell()
	s.tell()
	if level, msg := currentStatus.Get(); level != "warning" || !strings.Contains(msg, "more than 30 minutes") || reports != 1 {
		t.Fatalf("%s %q, %d reports", level, msg, reports)
	}
	w.att.pace = 0
	commitRetry.held = time.Time{}
	s.commit(w.ctx, s.watch.Read(w.ctx))
	if level, msg := currentStatus.Get(); level != "running" || reports != 2 || w.onChain()["APPEND_SYSTEM.md"] != "persona 1" {
		t.Fatalf("%s %q, %d reports", level, msg, reports)
	}

	w.rel.refuse = "runway"
	w.writes("APPEND_SYSTEM.md", "persona without a card")
	s.commit(w.ctx, s.watch.Read(w.ctx))
	if got := s.issue(now); got != "" {
		t.Fatalf("an agent that has moved reads %q", got)
	}
	w.rel.refuse = ""
	commitRetry.Succeeded()
	s.commit(w.ctx, s.watch.Read(w.ctx))

	commitRetry.Hold(now.Add(-time.Hour), time.Hour)
	if got := s.issue(now); got != "" {
		t.Fatalf("nothing has changed, and the owner reads %q", got)
	}

	writeState = func(string, []byte) error { return errors.New("no space left on device") }
	framework.StateDir = "/dev/null/full"
	w.writes("APPEND_SYSTEM.md", "persona 2")
	s.commit(w.ctx, s.watch.Read(w.ctx))
	if level, msg := currentStatus.Get(); level != "warning" || !strings.Contains(msg, "no space left on device") || w.onChain()["APPEND_SYSTEM.md"] != "persona 2" {
		t.Fatalf("%s %q", level, msg)
	}
	writeState, framework.StateDir = framework.WriteState, w.stateDir
	s.tell()
	if level, _ := currentStatus.Get(); level != "running" {
		t.Fatal("there is room again, and nobody notices")
	}
	if rec, ok := loadSynced(); !ok || rec.Roles["APPEND_SYSTEM.md"] != sha256Hex([]byte("persona 2")) {
		t.Fatalf("record %+v", rec.Roles)
	}
}

func TestStartFailureLevel(t *testing.T) {
	loader := &config.Bootstrap{SealedHash: strings.Repeat("aa", 32)}
	gone := transient(fmt.Errorf("persona is gone from the storage: %w", transfer.ErrNoSuchFile))
	for _, c := range []struct {
		name string
		cfg  *config.Bootstrap
		err  error
		want string
	}{
		{"the chain node is behind", loader, transient(chain.ErrBehind), "starting"},
		{"wrapped", loader, fmt.Errorf("restore: %w", transient(errors.New("connection reset"))), "starting"},
		{"nobody starts it again", &config.Bootstrap{}, transient(chain.ErrBehind), "error"},
		{"nothing from outside", loader, errors.New("open sealedKey: bad key"), "error"},
		{"the owner has to pay first", loader, transient(&dataplane.Refused{Reason: "no_funds"}), "error"},
		{"waiting brings nothing back", loader, gone, "error"},
	} {
		if got := startFailureLevel(c.cfg, c.err); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestSaves_RunWatchesKeepsAndStops(t *testing.T) {
	first := checkFirst
	checkFirst = 10 * time.Millisecond
	t.Cleanup(func() { checkFirst = first })
	for _, sold := range []bool{false, true} {
		w := savedWorld(t, false)
		s := w.proc.saving
		commits := make(chan string, 8)
		s.sold = func() bool { return sold }
		s.watchFor(w.disk, w.proc.agent, func(ctx context.Context, plaintexts map[string][]byte) {
			commits <- string(plaintexts["APPEND_SYSTEM.md"])
		}, nil)
		w.chain.mu.Lock()
		w.chain.write(w.chain.tip().entries, w.chain.tip().keys)
		w.chain.mu.Unlock()
		w.rel.mu.Lock()
		w.rel.files["mine"] = map[common.Hash][]byte{}
		w.rel.mu.Unlock()
		dataplane.ForgetOwn()
		w.disk.write("APPEND_SYSTEM.md", "persona 1")
		var stops stopHooks
		s.run(w.ctx, &stopNoted{}, &stops)
		select {
		case got := <-commits:
			if sold || got != "persona 1" {
				t.Fatalf("sold %v: %q is committed", sold, got)
			}
		case <-time.After(2 * time.Second):
			if !sold {
				t.Fatal("what is behind is not committed")
			}
		}
		if len(stops.hooks) != 1 {
			t.Fatalf("%d hooks for a stop", len(stops.hooks))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stops.run(ctx)
		cancel()
		select {
		case <-s.watch.Done():
		default:
			t.Fatal("the watcher was not running, or does not stop")
		}
	}
}

func TestSaves_WhoSendsIsWhatTheAttestorSaid(t *testing.T) {
	for commits, through := range map[string]bool{"": false, "attestor": true, "something else": false} {
		w := savedWorld(t, false)
		cfg := &config.Bootstrap{AttestorURL: "http://127.0.0.1:1", StatusBinding: report.NewBinding("")}
		res := &chainBootstrapResult{agentID: big.NewInt(1)}
		s, err := newSaves(cfg, w.disk, false, state.New(), res, w.seal, commits, nil, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if s.upload.ThroughAttestor() != through {
			t.Fatalf("commits %q: through the attestor %v", commits, s.upload.ThroughAttestor())
		}
	}
}

func TestUnanswered_AStartThatGotNoAnswerIsTriedAgain(t *testing.T) {
	exit := exitSealedProcess
	t.Cleanup(func() { exitSealedProcess = exit })
	for _, c := range []struct {
		cfg  config.Bootstrap
		want []int
	}{
		{config.Bootstrap{SealedHash: strings.Repeat("aa", 32)}, []int{layers.TrialTransientExit}},
		{config.Bootstrap{SealedHash: strings.Repeat("aa", 32), Trial: true}, []int{layers.TrialTransientExit}},
		{config.Bootstrap{}, nil},
	} {
		var codes []int
		exitSealedProcess = func(code int) { codes = append(codes, code) }
		unanswered(&c.cfg)
		if !slices.Equal(codes, c.want) {
			t.Fatalf("trial %v, loader %v: exits %v, want %v", c.cfg.Trial, c.cfg.SealedHash != "", codes, c.want)
		}
	}
}
