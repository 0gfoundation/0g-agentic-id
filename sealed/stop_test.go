package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
)

func (w *modelWorld) tickUnderWay() (ended chan struct{}) {
	s, watch := w.proc.saving, w.proc.saving.watch
	s.watchFor(w.disk, w.proc.agent, func(ctx context.Context, plaintexts map[string][]byte) { _ = s.upload.Apply(ctx, plaintexts) }, nil)
	s.watch = watch
	ended = make(chan struct{})
	go watch.Exclusive(func() {
		defer close(ended)
		s.commit(context.Background(), watch.Read(w.ctx))
	})
	return ended
}

func (w *modelWorld) theAttestor(f func(a *modelAttestor) bool) bool {
	w.att.mu.Lock()
	defer w.att.mu.Unlock()
	return f(w.att)
}

func (w *modelWorld) stops(budget time.Duration) (ended chan time.Duration) {
	ended = make(chan time.Duration, 1)
	s, began := w.proc.saving, time.Now()
	go s.watch.Run(w.ctx)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		s.stop(ctx, &stopNoted{})
		ended <- time.Since(began)
	}()
	return ended
}

func TestStop_EndsWhatIsUnderWay(t *testing.T) {
	for _, what := range []string{"an answer", "an upload"} {
		w := savedWorld(t, false)
		w.attestorWorksBeside(8 * time.Second)
		w.theAttestor(func(a *modelAttestor) bool { a.stuck = what == "an answer"; return true })
		if what == "an upload" {
			w.rel.mu.Lock()
			w.rel.delay = 300 * time.Millisecond
			w.rel.mu.Unlock()
		}
		for i := range 5 {
			w.writes(fmt.Sprintf("memory/m%d.md", i%4), fmt.Sprintf("written before the stop %d", i))
		}
		w.writes("skills/s0.md", "new")
		ended := w.tickUnderWay()
		waitFor(t, what+" is waited for", func() bool {
			w.rel.mu.Lock()
			defer w.rel.mu.Unlock()
			return len(w.rel.uploads) > 0 && (what == "an upload" || w.theAttestor(func(a *modelAttestor) bool { return len(a.rows) == 1 }))
		})
		w.writes("APPEND_SYSTEM.md", "written while it was waited for")
		began := time.Now()
		stopped := w.stops(20 * time.Second)
		waitFor(t, "a last save is asked for", func() bool {
			return w.theAttestor(func(a *modelAttestor) bool { return a.lastAsks > 0 })
		})
		if took := time.Since(began); took > 3*time.Second {
			t.Fatalf("%s: a last save is asked for %s after the signal", what, took)
		}
		<-ended
		w.rel.mu.Lock()
		w.rel.delay = 0
		w.rel.mu.Unlock()
		w.theAttestor(func(a *modelAttestor) bool { a.stuck = false; return true })
		if took := <-stopped; took > 8*time.Second {
			t.Fatalf("%s: the stop takes %s", what, took)
		}
		if disk, chain := w.disk.files(), w.onChain(); fmt.Sprint(disk) != fmt.Sprint(chain) {
			t.Fatalf("%s: on the disk %v, on chain %v", what, disk, chain)
		}
	}
}

func TestStop_LearnsWhatBecameOfTheLastSave(t *testing.T) {
	for _, lands := range []time.Duration{0, 60 * time.Millisecond, 400 * time.Millisecond} {
		w := savedWorld(t, false)
		w.attestorWorksBeside(time.Millisecond)
		w.theAttestor(func(a *modelAttestor) bool { a.stuck = true; return true })
		w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
		w.writes("APPEND_SYSTEM.md", "handed in before the stop")
		if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) {
			t.Fatal(err)
		}
		w.writes("APPEND_SYSTEM.md", "written while that one was open")
		w.rel.mu.Lock()
		w.rel.delay = 50 * time.Millisecond
		w.rel.mu.Unlock()
		time.AfterFunc(lands, func() {
			w.theAttestor(func(a *modelAttestor) bool { a.carryOutAll(); a.stuck = false; return true })
		})
		if took := <-w.stops(20 * time.Second); took > 10*time.Second {
			t.Fatalf("lands after %s: the stop takes %s", lands, took)
		}
		if got := w.onChain()["APPEND_SYSTEM.md"]; got != "written while that one was open" || len(w.att.rows) > 3 {
			t.Fatalf("lands after %s: on chain %q, %d saves", lands, got, len(w.att.rows))
		}
	}
}

func TestStop_SaysWhatIsLeft(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(w *modelWorld)
		left  string
	}{
		{"all is saved", func(*modelWorld) {}, ""},
		{"the card has ended", func(w *modelWorld) { w.rel.refuse = "no_funds" }, "storage refused: no_funds"},
		{"uploads fail", func(w *modelWorld) { w.rel.failNext = 1 << 20 }, "not today"},
		{"another one runs", func(w *modelWorld) { w.att.refuses = "commit_pace" }, "the attestor took no more saves"},
	} {
		w := savedWorld(t, false)
		w.writes("APPEND_SYSTEM.md", "persona 1")
		c.spoil(w)
		<-w.stops(time.Second)
		if w.att.over != w.att.token || c.left == "" && w.att.left != "" || !strings.Contains(w.att.left, c.left) {
			t.Fatalf("%s: over %v, left %q, want %q", c.name, w.att.over == w.att.token, w.att.left, c.left)
		}
	}
}

func TestStop_NoLastSaveWhereTheDiskStays(t *testing.T) {
	diskStays.Store(true)
	t.Cleanup(func() { diskStays.Store(false) })
	w := savedWorld(t, false)
	w.writes("APPEND_SYSTEM.md", "written before the owner restarts sealed")
	<-w.stops(5 * time.Second)
	if w.att.lastAsks != 0 || len(w.att.rows) != 0 || w.att.over != w.att.token || w.att.left == "" {
		t.Fatalf("%d questions, %d saves, left %q", w.att.lastAsks, len(w.att.rows), w.att.left)
	}
	w.startAgain(t)
	if err := w.save(w.proc, false); err != nil || w.onChain()["APPEND_SYSTEM.md"] != "written before the owner restarts sealed" {
		t.Fatalf("%v, on chain %q", err, w.onChain()["APPEND_SYSTEM.md"])
	}
}

func TestStop_ASaveThatNobodyTookIsLeft(t *testing.T) {
	for _, c := range []struct {
		name  string
		onV1  bool
		saves string
	}{
		{"on v1, the attestor was away when it was handed in", true, "no answer"},
		{"on v1, it was turned away", true, "chain_behind"},
		{"the last save is turned away", false, "chain_behind"},
		{"the last save, no answer each time", false, "no answer"},
	} {
		w := savedWorld(t, false)
		w.att.turnsAway = c.saves
		w.writes("APPEND_SYSTEM.md", "nobody has taken this")
		if c.onV1 {
			if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) {
				t.Fatal(err)
			}
			dataplane.UseV2(nil)
		}
		<-w.stops(5 * time.Second)
		if len(w.att.rows) != 0 || w.att.over != w.att.token {
			t.Fatalf("%s: %d saves were taken, it has said that it is over: %v", c.name, len(w.att.rows), w.att.over == w.att.token)
		}
		if w.att.left == "" {
			t.Errorf("%s: the attestor has no save, and the container says that nothing is left", c.name)
		}
	}
}

func TestStop_ASaveWhoseAnswerGotLostIsNotLeft(t *testing.T) {
	for _, landed := range []bool{false, true} {
		w := savedWorld(t, false)
		w.writes("APPEND_SYSTEM.md", "handed in, and no answer came")
		w.att.stuck, w.att.turnsAway = true, "answer lost"
		if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) {
			t.Fatal(err)
		}
		w.att.turnsAway = ""
		if len(w.att.rows) != 1 {
			t.Fatalf("%d saves were taken", len(w.att.rows))
		}
		if landed {
			w.att.carryOutAll()
		}
		dataplane.UseV2(nil)
		<-w.stops(5 * time.Second)
		if w.att.over != w.att.token || w.att.left != "" {
			t.Fatalf("landed %v: over %v, left %q", landed, w.att.over == w.att.token, w.att.left)
		}
	}
}

func TestStop_OnTheOldStorageSaysWhetherAnythingIsLeft(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after string
		left          bool
	}{
		{"nothing has changed", "", "", false},
		{"something is not saved", "", "written before the stop", true},
		{"a save is open and has it all", "handed in", "", false},
		{"written while a save was open", "handed in", "written after it", true},
	} {
		w := savedWorld(t, false)
		w.att.stuck = true
		if c.before != "" {
			w.writes("APPEND_SYSTEM.md", c.before)
			w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
			if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) {
				t.Fatal(err)
			}
		}
		if c.after != "" {
			w.writes("APPEND_SYSTEM.md", c.after)
		}
		saves := len(w.att.rows)
		dataplane.UseV2(nil)
		<-w.stops(5 * time.Second)
		if w.att.lastAsks != 0 || len(w.att.rows) != saves || w.att.over != w.att.token || (w.att.left != "") != c.left {
			t.Fatalf("%s: %d questions, %d saves, left %q", c.name, w.att.lastAsks, len(w.att.rows)-saves, w.att.left)
		}
	}
}

func TestStop_AtAnyMoment(t *testing.T) {
	inAHurry(t)
	bad := 0
	for seed := *modelFirst; seed < *modelFirst+int64(*modelBeside) && bad < 3; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		w := newModelWorld(t, 1<<20+seed, rnd, false, rnd.Intn(3) == 0)
		w.patient = true
		if w.boot(0, false); w.proc == nil {
			t.Fatal("no start")
		}
		w.attestorWorksBeside(time.Duration(1+rnd.Intn(40)) * time.Millisecond)
		w.rel.mu.Lock()
		w.rel.delay = time.Duration(rnd.Intn(4)) * time.Millisecond
		w.rel.mu.Unlock()
		done := []string{}
		for range 1 + rnd.Intn(3) {
			for range 1 + rnd.Intn(3) {
				w.edit()
			}
			if rnd.Intn(3) == 0 {
				w.merge()
				done = append(done, "a merge")
				if w.proc == nil {
					w.boot(0, false)
				}
				continue
			}
			ended := w.tickUnderWay()
			if rnd.Intn(2) == 0 {
				<-ended
				done = append(done, "a tick")
				continue
			}
			time.Sleep(time.Duration(rnd.Intn(60)) * time.Millisecond)
			done = append(done, "a tick under way")
		}
		w.edit()
		if rnd.Intn(2) == 0 {
			w.theAttestor(func(a *modelAttestor) bool { a.token, a.closed = "closed", a.token; return true })
		}
		took := <-w.stops(10 * time.Second)
		w.theAttestor(func(a *modelAttestor) bool { a.carryOutAll(); return true })
		disk, chain := w.disk.files(), w.onChain()
		for name := range w.history {
			if len(disk[name]) <= modelTooLarge && disk[name] != chain[name] {
				t.Errorf("seed %d (clone %v): %v, a stop of %s: %s is %q on the disk and %q on chain\n  %s", seed, w.clone, done, took, name, short(disk[name]), short(chain[name]), strings.Join(w.log, "\n  "))
				w.failed = true
				break
			}
		}
		if !w.failed {
			w.died("by order")
			w.newBox()
			w.rel.delay = 0
			if w.boot(0, false); w.proc == nil {
				t.Errorf("seed %d: the new container does not start", seed)
				w.failed = true
			}
		}
		if w.failed {
			bad++
		}
		w.close()
	}
}

type slowDisk struct {
	*modelDisk
	takes time.Duration
}

func (d *slowDisk) EvolutionFor(ctx context.Context, role string) ([]byte, error) {
	time.Sleep(d.takes)
	return d.modelDisk.EvolutionFor(ctx, role)
}

func TestStart_ReadingTheDiskIsNoWaitForTheStorage(t *testing.T) {
	inAHurry(t)
	idle := restoreIdle
	restoreIdle = 400 * time.Millisecond
	t.Cleanup(func() { restoreIdle = idle })
	w := worldOfManyFiles(t, 60)
	w.boot(60, false)
	if n := len(w.memories()); n == 0 || n == 60 {
		t.Fatalf("%d of 60 files; the test proves nothing", n)
	}
	srv := w.serve(&modelGate{frozen: make(chan struct{}), over: w.over})
	dataplane.UseV2(w.storage(srv[2].URL))
	res, err := chainBootstrap(srv[0].URL, modelContract, w.sealID, w.seal, nil, "http://indexer", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	disk := &slowDisk{modelDisk: w.disk, takes: 600 * time.Millisecond}
	if _, _, err = restoreRoles(context.Background(), disk, disk, state.New(), res, w.sealID); err != nil || len(w.memories()) != 60 {
		t.Fatalf("%v, %d of 60 files", err, len(w.memories()))
	}
}

func TestStart_ATrialEndsBeforeTheLoaderEndsIt(t *testing.T) {
	inAHurry(t)
	w := worldOfManyFiles(t, 60)
	w.rel.delay = 50 * time.Millisecond
	srv := w.serve(&modelGate{frozen: make(chan struct{}), over: w.over})
	dataplane.UseV2(w.storage(srv[2].URL))
	res, err := chainBootstrap(srv[0].URL, modelContract, w.sealID, w.seal, nil, "http://indexer", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, trial := range []bool{true, false} {
		ctx, enough := trialEnds(trial, time.Now().Add(300*time.Millisecond-trialRestore))
		_, _, err = restoreRoles(ctx, w.disk, w.disk, state.New(), res, w.sealID)
		enough()
		n := len(w.memories())
		if trial && (!isTransient(err) || !strings.Contains(err.Error(), "goes on from here") || n == 0 || n == 60) || !trial && (err != nil || n != 60) {
			t.Fatalf("on trial %v: %v, %d of 60 files", trial, err, n)
		}
	}
}

func TestStart_SavesThoughNoStoredFileCanBeLookedAt(t *testing.T) {
	w := savedWorld(t, false)
	w.writes("memory/m2.md", "saved while all is well")
	if err := w.save(w.proc, true); err != nil {
		t.Fatal(err)
	}
	w.startAgain(t)
	w.rel.mu.Lock()
	w.rel.noReads = true
	w.rel.mu.Unlock()
	w.writes("APPEND_SYSTEM.md", "written while no stored file can be looked at")
	if err := w.save(w.proc, false); err != nil || w.onChain()["APPEND_SYSTEM.md"] != "written while no stored file can be looked at" {
		t.Fatalf("%v, on chain %q", err, w.onChain()["APPEND_SYSTEM.md"])
	}
}

func TestStart_KeepsTheRecordOfAMergeWhoseSaveIsOpen(t *testing.T) {
	for _, killed := range []bool{true, false} {
		w := savedWorld(t, false)
		s := w.proc.saving
		w.att.stuck, w.patient = true, false
		s.once.Do(func() { close(s.hurry) })
		w.merge()
		if len(w.att.opens()) != 1 {
			t.Fatal("the merge's save is not open")
		}
		if !killed {
			<-w.stops(200 * time.Millisecond)
		}
		w.died("by the test")
		w.att.stuck = false
		w.settled = true
		w.rnd = staysOpen()
		if w.boot(0, false); w.proc == nil {
			t.Fatal("no start")
		}
		w.writes("memory/m2.md", "written after the start")
		for range 3 {
			_ = w.save(w.proc, true)
		}
		if got := w.onChain(); got["memory/m1.md"] != "merged 1" || got["memory/m2.md"] != "written after the start" || w.mergeOnChain() != 1 {
			t.Fatalf("killed %v: on chain %v, the record names merge %d", killed, got, w.mergeOnChain())
		}
	}
}

func staysOpen() *rand.Rand {
	for seed := int64(1); ; seed++ {
		if rand.New(rand.NewSource(seed)).Intn(3) > 0 {
			return rand.New(rand.NewSource(seed))
		}
	}
}
