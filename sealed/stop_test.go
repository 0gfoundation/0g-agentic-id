package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/commit"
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

func (w *modelWorld) toldAfter(boot string) (told string) {
	w.theAttestor(func(a *modelAttestor) bool {
		a.carryOutAll()
		told = w.lostBefore(boot)
		return true
	})
	return told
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
		if told := w.toldAfter(w.att.token); w.att.over != w.att.token || (told == "") != (c.left == "") || !strings.Contains(told, c.left) {
			t.Fatalf("%s: over %v, told %q, want %q", c.name, w.att.over == w.att.token, told, c.left)
		}
	}
}

func TestStop_NoLastSaveWhereTheDiskStays(t *testing.T) {
	diskStays.Store(true)
	t.Cleanup(func() { diskStays.Store(false) })
	w := savedWorld(t, false)
	w.writes("APPEND_SYSTEM.md", "written before the owner restarts sealed")
	<-w.stops(5 * time.Second)
	if w.att.lastAsks != 0 || len(w.att.rows) != 0 || w.att.over != w.att.token || w.toldAfter(w.att.token) == "" {
		t.Fatalf("%d questions, %d saves, it says %s", w.att.lastAsks, len(w.att.rows), w.att.word)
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
		if w.toldAfter(w.att.token) == "" {
			t.Errorf("%s: the attestor has no save, and the container says %+v", c.name, w.att.word)
		}
	}
}

func (w *modelWorld) theBootIsClosed() {
	w.theAttestor(func(a *modelAttestor) bool { a.token, a.closed = "closed", a.token; return true })
}

func (w *modelWorld) hasItAllOnChain() bool {
	disk, chain := w.disk.files(), w.onChain()
	for name := range w.history {
		if disk[name] != chain[name] {
			return false
		}
	}
	return true
}

func TestStop_OnV1WhatBecomesOfTheSaveOnItsWay(t *testing.T) {
	inAHurry(t)
	const awaited, lost, landed, givenUp, takenBack, silent, unread = "the answer is awaited", "the answer got lost", "it has landed", "it was given up", "the change was taken back", "nobody answers for a moment", "the chain cannot be read"
	for _, closed := range []bool{false, true} {
		for _, what := range []string{awaited, lost, landed, givenUp, takenBack, silent, unread} {
			w := savedWorld(t, false)
			w.theAttestor(func(a *modelAttestor) bool { a.stuck = true; return true })
			w.writes("APPEND_SYSTEM.md", "handed in before the reset")
			var ended chan struct{}
			if what == awaited {
				w.attestorWorksBeside(8 * time.Second)
				ended = w.tickUnderWay()
				waitFor(t, "the save is taken", func() bool {
					return w.theAttestor(func(a *modelAttestor) bool { return len(a.rows) == 1 })
				})
			} else {
				w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
				if what == lost || what == landed {
					w.att.turnsAway = "answer lost"
				}
				if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) || len(w.att.rows) != 1 {
					t.Fatalf("%v, %d saves", err, len(w.att.rows))
				}
				w.att.turnsAway = ""
			}
			switch what {
			case landed:
				w.att.carryOutAll()
			case givenUp:
				w.att.giveUp(w.att.rows[0])
			case takenBack:
				w.writes("APPEND_SYSTEM.md", w.onChain()["APPEND_SYSTEM.md"])
			case silent:
				w.att.fault = "away"
			case unread:
				w.chain.fails = map[string]int{"intelligentDatasOf": 1 << 20}
			}
			boot := w.att.token
			if closed {
				w.theBootIsClosed()
			}
			dataplane.UseV2(nil)
			<-w.stops(5 * time.Second)
			if ended != nil {
				<-ended
			}
			w.chain.fails = nil
			told, all := w.toldAfter(boot), w.hasItAllOnChain()
			if w.att.over != boot || all != (told == "") || all != (what != givenUp && what != takenBack) {
				t.Errorf("%s, the boot is closed %v: it says %s, told %q, everything is on chain: %v", what, closed, w.att.word, told, all)
			}
		}
	}
}

func TestStop_OnV1WhileTheSaveOfTheBootBeforeIsOpen(t *testing.T) {
	inAHurry(t)
	for _, c := range []struct {
		saved string
		out   bool
		then  string
	}{
		{"handed in", false, "handed in"}, {"handed in", true, "handed in"}, {"handed in", true, "written after it"},
		{"handed in", true, "the one before"}, {"handed in", true, "the oldest"},
		{"the oldest", true, "the oldest"}, {"the oldest", true, "the one before"}, {"the oldest", true, "written after it"},
	} {
		for _, lands := range []bool{true, false} {
			w := savedWorld(t, false)
			for _, persona := range []string{"the oldest", "the one before"} {
				w.writes("APPEND_SYSTEM.md", persona)
				if err := w.save(w.proc, true); err != nil {
					t.Fatal(err)
				}
			}
			w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
			w.att.stuck = true
			w.writes("APPEND_SYSTEM.md", c.saved)
			if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrTaken) {
				t.Fatal(err)
			}
			w.att.opens()[0].out = c.out
			if again := slices.Equal(w.att.rows[0].wire.entries(), w.att.rows[2].wire.entries()); again != (c.saved == "the oldest") {
				t.Fatalf("%+v: the version of the first save again: %v; the test proves nothing", c, again)
			}
			w.rnd = staysOpen()
			w.startAgain(t)
			if len(w.att.opens()) != 1 {
				t.Fatal("the test proves nothing")
			}
			w.writes("APPEND_SYSTEM.md", c.then)
			boot := w.att.token
			w.theBootIsClosed()
			dataplane.UseV2(nil)
			<-w.stops(5 * time.Second)
			if !lands {
				w.att.giveUp(w.att.opens()[0])
			}
			told, all := w.toldAfter(boot), w.hasItAllOnChain()
			if want := c.then == c.saved && lands || c.then == "the one before" && !lands; w.att.over != boot || all != want || all != (told == "") {
				t.Errorf("%+v, it lands %v: it says %s, told %q, everything is on chain: %v", c, lands, w.att.word, told, all)
			}
		}
	}
}

func TestStop_ALastSaveBehindAnotherOne(t *testing.T) {
	inAHurry(t)
	for _, then := range []string{"handed in", "written after it", "the one before"} {
		for _, starts := range []bool{false, true} {
			for _, lands := range [][]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
				w := savedWorld(t, false)
				w.writes("APPEND_SYSTEM.md", "the one before")
				if err := w.save(w.proc, true); err != nil {
					t.Fatal(err)
				}
				w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
				w.att.stuck = true
				w.writes("APPEND_SYSTEM.md", "handed in")
				if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrTaken) {
					t.Fatal(err)
				}
				w.att.opens()[0].out = true
				if starts {
					w.rnd = staysOpen()
					w.startAgain(t)
				}
				w.writes("APPEND_SYSTEM.md", then)
				boot := w.att.token
				w.theBootIsClosed()
				<-w.stops(time.Second)
				open := w.att.opens()
				if len(open) != 2 {
					t.Fatalf("%s, a start %v: %d saves are open; the test proves nothing", then, starts, len(open))
				}
				for i, r := range open {
					if lands[i] {
						w.att.carryOut(r)
					} else {
						w.att.giveUp(r)
					}
				}
				told, all := w.toldAfter(boot), w.hasItAllOnChain()
				if w.att.over != boot || all != (told == "") {
					t.Errorf("%s, a start %v, they land %v: it says %s, told %q, everything is on chain: %v", then, starts, lands, w.att.word, told, all)
				}
			}
		}
	}
}

func TestStop_OnV1ASaveNobodyTookIsLeftThoughAnotherIsOpen(t *testing.T) {
	w := savedWorld(t, false)
	w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
	w.att.stuck = true
	w.writes("APPEND_SYSTEM.md", "taken, and it lands unseen")
	if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrTaken) {
		t.Fatal(err)
	}
	w.att.carryOutAll()
	w.att.turnsAway = "answer lost"
	w.writes("memory/m0.md", "more")
	_ = w.save(w.proc, false)
	if len(w.att.opens()) != 1 || w.att.opens()[0].payload != w.att.rows[0].payload {
		t.Fatalf("%d saves are open; the test proves nothing", len(w.att.opens()))
	}
	w.att.opens()[0].out = false
	w.rnd = staysOpen()
	w.startAgain(t)
	w.att.turnsAway = "no answer"
	w.writes("APPEND_SYSTEM.md", "nobody has taken this")
	if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) {
		t.Fatal(err)
	}
	w.att.turnsAway = ""
	dataplane.UseV2(nil)
	<-w.stops(5 * time.Second)
	if told := w.toldAfter(w.att.token); told == "" || w.hasItAllOnChain() {
		t.Fatalf("it says %s, told %q, everything is on chain: %v", w.att.word, told, w.hasItAllOnChain())
	}
}

func TestStop_OnTheOldStorageAsksNothingAndHandsNothingIn(t *testing.T) {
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
		asked, rows := w.att.lastAsks, len(w.att.rows)
		if told := w.toldAfter(w.att.token); asked != 0 || rows != saves || w.att.over != w.att.token || (told != "") != c.left {
			t.Fatalf("%s: %d questions, %d saves, told %q", c.name, asked, rows-saves, told)
		}
	}
}

func TestStop_OnV1AFileOverTheLimitThatWasLookedAt(t *testing.T) {
	for _, goes := range []bool{false, true} {
		w := savedWorld(t, false)
		const name = "memory/m0.md"
		was := w.onChain()[name]
		w.writes(name, strings.Repeat("x", modelTooLarge+1))
		if err := w.save(w.proc, false); err != nil || w.onChain()[name] != was {
			t.Fatalf("%v, on chain %q", err, short(w.onChain()[name]))
		}
		if goes {
			w.writes(name, was)
		}
		dataplane.UseV2(nil)
		<-w.stops(5 * time.Second)
		if told := w.toldAfter(w.att.token); told != "" || w.att.over != w.att.token {
			t.Errorf("it went again %v: it says %s, told %q", goes, w.att.word, told)
		}
	}
}

func TestStop_WhatTheBootBeforeSavedLandsAndTheChainCannotBeRead(t *testing.T) {
	inAHurry(t)
	for _, onV1 := range []bool{true, false} {
		w := savedWorld(t, false)
		w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
		w.att.stuck = true
		w.writes("APPEND_SYSTEM.md", "handed in")
		if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrTaken) {
			t.Fatal(err)
		}
		w.att.opens()[0].out = true
		w.rnd = staysOpen()
		w.startAgain(t)
		w.att.carryOutAll()
		w.chain.fails = map[string]int{"intelligentDatasOf": 1 << 20}
		if onV1 {
			if _, err := w.proc.saving.upload.Behind(w.ctx); err == nil {
				t.Fatal("the chain was read; the test proves nothing")
			}
			dataplane.UseV2(nil)
		}
		<-w.stops(time.Second)
		w.chain.fails = nil
		if told := w.toldAfter(w.att.token); told != "" || w.att.over != w.att.token || !w.hasItAllOnChain() || len(w.att.rows) != 1 {
			t.Errorf("on v1 %v: %d saves, it says %s, told %q, everything is on chain: %v", onV1, len(w.att.rows), w.att.word, told, w.hasItAllOnChain())
		}
	}
}

func TestStop_IsNotHeldUpByARefusal(t *testing.T) {
	w := savedWorld(t, false)
	w.theAttestor(func(a *modelAttestor) bool { a.token = "the next boot"; return true })
	dataplane.UseV2(nil)
	if took := <-w.stops(5 * time.Second); took > 2*time.Second || w.att.over != "" {
		t.Fatalf("the stop takes %s, over %q", took, w.att.over)
	}
}

func TestStop_WhatCannotBeReadIsNotSaidToBeSaved(t *testing.T) {
	w := savedWorld(t, false)
	w.disk.illegible = "memory/"
	dataplane.UseV2(nil)
	<-w.stops(5 * time.Second)
	if w.att.over != w.att.token || w.toldAfter(w.att.token) == "" {
		t.Fatalf("over %v, it says %s", w.att.over == w.att.token, w.att.word)
	}
}

func inBoot(t *testing.T) *modelWorld {
	w := savedWorld(t, false)
	w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
	w.patient, w.att.stuck = false, true
	return w
}

func (w *modelWorld) handsIn(t *testing.T) {
	t.Helper()
	before := len(w.att.rows)
	if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) || len(w.att.rows) != before+1 {
		t.Fatalf("%v, %d saves", err, len(w.att.rows))
	}
}

func (w *modelWorld) startsWhileOpen(t *testing.T, out bool) {
	t.Helper()
	open := w.att.opens()
	for i, r := range open {
		r.out = out || i < len(open)-1
	}
	w.rnd = staysOpen()
	if w.startAgain(t); len(w.att.opens()) != len(open) {
		t.Fatal("the test proves nothing")
	}
}

func (w *modelWorld) isReset(v2 bool) (boot string) {
	boot = w.att.token
	w.theBootIsClosed()
	if !v2 {
		dataplane.UseV2(nil)
	}
	<-w.stops(time.Second)
	return boot
}

func (w *modelWorld) isToldRight(t *testing.T, what, boot string) {
	t.Helper()
	told, all := w.lostBefore(boot), w.hasItAllOnChain()
	if w.att.over != boot || all != (told == "") {
		t.Errorf("%s: it says %s, told %q, everything is on chain: %v", what, w.att.word, told, all)
	}
}

func TestStop_ASaveTakenAfterTheOneBeforeHadLanded(t *testing.T) {
	for _, then := range []string{"nothing more", "it is taken back"} {
		w := inBoot(t)
		had := w.disk.files()["memory/m0.md"]
		w.writes("memory/m0.md", "handed in by the boot before")
		w.handsIn(t)
		w.startsWhileOpen(t, false)
		w.att.meanwhile = func() { w.att.meanwhile = nil; w.att.carryOutAll() }
		if w.handsIn(t); w.att.rows[0].state != "done" {
			t.Fatal("the test proves nothing")
		}
		if then == "it is taken back" {
			w.writes("memory/m0.md", had)
		}
		boot := w.isReset(false)
		w.att.carryOutAll()
		w.isToldRight(t, then, boot)
	}
}

func TestStop_ASaveInThePlaceOfTheLastOneBehindAnother(t *testing.T) {
	for _, back := range []bool{false, true} {
		for _, v2 := range []bool{false, true} {
			w := inBoot(t)
			had, m1 := w.disk.files()["APPEND_SYSTEM.md"], w.disk.files()["memory/m1.md"]
			w.writes("APPEND_SYSTEM.md", "the first save")
			w.handsIn(t)
			w.att.opens()[0].out = true
			w.isReset(true)
			if open := w.att.opens(); len(open) != 2 || !open[1].last {
				t.Fatalf("%d are open; the test proves nothing", len(open))
			}
			w.startsWhileOpen(t, false)
			w.writes("memory/m1.md", "something new")
			w.handsIn(t)
			if open := w.att.opens(); len(open) != 2 || open[0].number != 1 {
				t.Fatalf("%d are open; the test proves nothing", len(open))
			}
			w.writes("memory/m1.md", m1)
			if back {
				w.writes("APPEND_SYSTEM.md", had)
			}
			boot := w.isReset(v2)
			for i, r := range w.att.opens() {
				if i == 0 {
					w.att.carryOut(r)
				} else {
					w.att.giveUp(r)
				}
			}
			w.isToldRight(t, fmt.Sprintf("back to what the chain had %v, a last save %v", back, v2), boot)
		}
	}
}

func TestStop_ARoleThatIsGoneSinceTheSaveOfTheBootBefore(t *testing.T) {
	for _, again := range []bool{false, true} {
		w := inBoot(t)
		w.att.stuck = false
		w.writes("skills/s0.md", "a skill")
		if err := w.save(w.proc, false); err != nil {
			t.Fatal(err)
		}
		w.att.stuck = true
		w.writes("skills/s0.md", "")
		w.handsIn(t)
		w.startsWhileOpen(t, true)
		w.att.carryOutAll()
		if why, err := w.proc.saving.upload.Behind(w.ctx); err != nil || why == "" {
			t.Fatalf("%q, %v; the test proves nothing", why, err)
		}
		if again {
			w.writes("skills/s0.md", "a skill")
		}
		w.isToldRight(t, fmt.Sprintf("the file is written again %v", again), w.isReset(false))
	}
}

func TestStop_ANewAgentIsResetBeforeItsFirstSave(t *testing.T) {
	inAHurry(t)
	for _, c := range []struct {
		name                   string
		handsIn, starts, edits bool
	}{
		{name: "at once"}, {name: "its first save is given up", handsIn: true}, {name: "after another start", starts: true},
		{name: "after another start, its first save is given up", handsIn: true, starts: true},
		{name: "the agent has changed it", edits: true}, {name: "changed after another start", starts: true, edits: true},
	} {
		for _, lands := range []bool{false, true} {
			w := newModelWorld(t, 7, rand.New(rand.NewSource(7)), false, false)
			t.Cleanup(w.close)
			w.mintedWithAPersonaRole()
			if w.boot(0, false); w.proc == nil {
				t.Fatal("no start")
			}
			w.att.stuck = true
			if c.handsIn {
				w.handsIn(t)
			}
			if c.starts {
				w.startsWhileOpen(t, true)
			}
			if c.edits {
				w.writes("APPEND_SYSTEM.md", "changed by the agent")
			}
			boot := w.isReset(false)
			for _, r := range w.att.opens() {
				if lands {
					w.att.carryOut(r)
				} else {
					w.att.giveUp(r)
				}
			}
			w.isToldRight(t, fmt.Sprintf("%s, it lands %v", c.name, lands), boot)
		}
	}
}

func TestStop_ALossNobodyHasHeardIsHandedOn(t *testing.T) {
	was := currentStatus
	t.Cleanup(func() { currentStatus = was })
	for _, heard := range []bool{false, true} {
		currentStatus = &runtimeStatus{level: "running"}
		w := inBoot(t)
		noteWhatIsLost("memory/: lost by the container before", nil, nil)
		currentStatus.Tell(func(string, string) bool { return heard })
		if told := w.lostBefore(w.isReset(false)); !w.hasItAllOnChain() || (told == "") != heard {
			t.Errorf("heard %v: it says %s, told %q", heard, w.att.word, told)
		}
	}
}

func TestStop_TheVersionOfAnEarlierBootComesBack(t *testing.T) {
	w := inBoot(t)
	for i, skill := range []string{"", "a skill", ""} {
		w.writes("APPEND_SYSTEM.md", "another")
		w.writes("skills/s0.md", skill)
		w.att.turnsAway = "answer lost"
		w.handsIn(t)
		if w.att.turnsAway = ""; i < 2 {
			w.att.carryOutAll()
			w.startsWhileOpen(t, false)
		}
	}
	if !slices.Equal(w.att.rows[0].wire.entries(), w.att.rows[2].wire.entries()) {
		t.Fatal("the versions differ; the test proves nothing")
	}
	w.writes("skills/s0.md", "a skill")
	boot := w.isReset(false)
	w.att.carryOutAll()
	w.isToldRight(t, "the skill is written again", boot)
}

type modelLife struct {
	*modelWorld
	rnd     *rand.Rand
	v2      bool
	oneFile bool
	narrow  bool
	faults  string
}

func (l *modelLife) theChain(f func(c *modelChain)) {
	l.chain.mu.Lock()
	defer l.chain.mu.Unlock()
	f(l.chain)
}

func (l *modelLife) works(when string) {
	for _, r := range l.att.opens() {
		if l.rnd.Intn(3) > 0 || commit.Digest(l.chain.tip().entries) == commit.Digest(r.wire.entries()) {
			l.att.carryOut(r)
		} else {
			l.att.giveUp(r)
		}
		l.say("%ssave %d of boot %s is %s", when, r.number, r.boot[62:], r.state)
	}
}

func (l *modelLife) theWorkerWorks() {
	l.theAttestor(func(*modelAttestor) bool { l.works(""); return true })
}

func (l *modelLife) writesSomething() {
	if l.narrow {
		name := []string{"memory/m0.md", "skills/s0.md"}[l.rnd.Intn(2)]
		content := []string{"", "", "one", "one", "two", l.history[name][0]}[l.rnd.Intn(6)]
		l.writes(name, content)
		l.say("writes %s: %q", name, content)
		return
	}
	name := modelNames[l.rnd.Intn(len(modelNames))]
	if l.oneFile {
		name = modelNames[0]
	}
	l.counter++
	content, had := fmt.Sprintf("%s %d", name, l.counter), l.history[name]
	if l.rnd.Intn(5) < 2 || l.oneFile && len(had) > 1 && l.rnd.Intn(6) > 0 {
		content = had[l.rnd.Intn(len(had))]
	}
	l.writes(name, content)
	l.say("writes %s: %q", name, content)
}

func (l *modelLife) ticks() {
	l.theAttestor(func(a *modelAttestor) bool {
		a.turnsAway, a.stuck = []string{"answer lost", "no answer", "chain_behind", "", "", "", "", ""}[l.rnd.Intn(8)], l.rnd.Intn(4) > 0
		if l.rnd.Intn(6) == 0 {
			a.fault = []string{"away", "answer lost", "gateway"}[l.rnd.Intn(3)]
		}
		a.pace = l.rnd.Intn(8) / 7
		if l.rnd.Intn(3) == 0 {
			a.meanwhile = func() { a.meanwhile = nil; l.works("(before it arrives) ") }
		}
		l.say("a tick, turned away %q, fault %q, pace %d, stuck %v, the worker acts before it arrives %v", a.turnsAway, a.fault, a.pace, a.stuck, a.meanwhile != nil)
		return true
	})
	if l.rnd.Intn(8) == 0 {
		l.theChain(func(c *modelChain) {
			c.fails = map[string]int{[]string{"eth_blockNumber", "intelligentDatasOf", "sealedKeysOf"}[l.rnd.Intn(3)]: 1 + l.rnd.Intn(6)}
		})
	}
	l.act("tick", func(p *modelProc) error { return l.save(p, l.rnd.Intn(3) == 0) })
	l.theAttestor(func(a *modelAttestor) bool { a.turnsAway, a.fault, a.pace, a.meanwhile = "", "", 0, nil; return true })
	l.theChain(func(c *modelChain) { c.fails = nil })
}

func (l *modelLife) starts(t *testing.T) {
	if l.boot(0, false); l.proc == nil {
		t.Fatalf("it does not start:\n  %s", strings.Join(l.log, "\n  "))
	}
}

func (l *modelLife) ends(budget time.Duration) (boot string) {
	boot = l.att.token
	if l.rnd.Intn(5) > 0 {
		l.theBootIsClosed()
	}
	if !l.v2 {
		dataplane.UseV2(nil)
	}
	<-l.stops(budget)
	l.say("it has ended (closed %v): over %v, it says %s, left %q", l.att.closed == boot, l.att.over == boot, l.att.word, l.att.left)
	return boot
}

func (l *modelLife) until(t *testing.T) (told string) {
	steps := 3 + l.rnd.Intn(11)
	if l.narrow {
		steps *= 2
	}
	for range steps {
		if l.proc == nil {
			l.starts(t)
		}
		switch k := l.rnd.Intn(23); {
		case k < 7:
			l.writesSomething()
		case k < 13:
			l.ticks()
		case k == 13:
			for _, r := range l.att.opens() {
				r.out = true
			}
			l.say("what is open is sent, and hangs")
		case k < 16:
			l.theWorkerWorks()
		case k == 16:
			l.died("and starts again on the same disk")
		case k == 17:
			l.ends(300 * time.Millisecond)
			l.died("by order, the disk stays")
		case k == 18:
			l.theAttestor(func(a *modelAttestor) bool { a.stuck = l.rnd.Intn(2) > 0; return true })
			l.merge()
		case k == 19:
			why, err := l.proc.saving.upload.Behind(l.ctx)
			l.say("a look whose commit is held back: %q, %v", why, err)
		case k > 20:
			l.died("and starts again on the same disk, too")
		default:
			l.theChain(func(c *modelChain) { c.lag = uint64(l.rnd.Intn(4)) })
			l.say("a node may be some blocks behind")
		}
	}
	if l.proc == nil {
		l.starts(t)
	}
	var ended chan struct{}
	if l.rnd.Intn(3) == 0 {
		l.theAttestor(func(a *modelAttestor) bool {
			a.beside, a.stuck, a.holds = true, false, time.Duration(l.rnd.Intn(60))*time.Millisecond
			a.turnsAway = []string{"", "", "", "answer lost", "no answer"}[l.rnd.Intn(5)]
			return true
		})
		ended = l.tickUnderWay()
		time.Sleep(time.Duration(l.rnd.Intn(30)) * time.Millisecond)
		l.theAttestor(func(a *modelAttestor) bool { a.turnsAway = ""; return true })
		l.say("a tick is under way")
	}
	budget := 5 * time.Second
	if l.v2 || l.proc.saving.upload.HeldBack() {
		budget = 400 * time.Millisecond
	}
	switch l.rnd.Intn(8) {
	case 0:
		l.faults = "nobody answers for a moment"
		l.theAttestor(func(a *modelAttestor) bool { a.fault = "away"; return true })
	case 1:
		l.faults = "the chain cannot be read"
		l.theChain(func(c *modelChain) { c.fails = map[string]int{"intelligentDatasOf": 1 + l.rnd.Intn(6)} })
	case 2:
		l.faults = "the attestor is away"
		l.theAttestor(func(a *modelAttestor) bool { a.gone = true; return true })
		budget = 100 * time.Millisecond
	}
	l.theAttestor(func(a *modelAttestor) bool { a.stuck = l.rnd.Intn(3) > 0; return true })
	boot := l.ends(budget)
	if ended != nil {
		<-ended
	}
	l.theChain(func(c *modelChain) { c.fails, c.lag = nil, 0 })
	l.theWorkerWorks()
	l.theAttestor(func(a *modelAttestor) bool { told = l.lostBefore(boot); return true })
	if silent := told == endedSilently; silent && (l.att.over == boot || budget == 5*time.Second) {
		l.fail("over %v: a container that has time says a word", l.att.over == boot)
	}
	return told
}

func TestStop_TheOwnerIsToldOfALossAndOfNothingElse(t *testing.T) {
	inAHurry(t)
	count, bad := map[string]int{}, 0
	for seed := *modelFirst; seed < *modelFirst+int64(*modelLives) && bad < 3; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		l := &modelLife{modelWorld: newModelWorld(t, 1<<22+seed, rnd, false, false), rnd: rnd, v2: seed%3 == 0, oneFile: seed%5 == 0, narrow: seed%5 > 2}
		l.att.max = 1 << 20
		if seed%7 < 2 {
			l.mintedWithAPersonaRole()
		}
		l.starts(t)
		told := l.until(t)
		all := l.hasItAllOnChain()
		kind := "told"
		switch told {
		case "":
			kind = "told nothing"
		case endedSilently:
			kind = "told that something may be missing"
		}
		count[fmt.Sprintf("v2 %v, all saved %v, %s", l.v2, all, kind)]++
		if l.failed || told != endedSilently && all != (told == "") {
			bad++
			t.Errorf("seed %d (v2 %v, %s): everything is on chain: %v, the owner is told %q\n  %s", seed, l.v2, l.faults, all, told, strings.Join(l.log, "\n  "))
		}
		l.close()
	}
	t.Logf("%v", count)
	for _, v2 := range []bool{false, true} {
		for _, kind := range []string{"all saved true, told nothing", "all saved false, told"} {
			if what := fmt.Sprintf("v2 %v, %s", v2, kind); *modelLives >= 60 && count[what] == 0 {
				t.Errorf("no life in which: %s", what)
			}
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
	for within, n := 300*time.Millisecond, 0; n == 0; within *= 2 {
		ctx, enough := trialEnds(true, time.Now().Add(within-trialRestore))
		_, _, err = restoreRoles(ctx, w.disk, w.disk, state.New(), res, w.sealID)
		enough()
		if n = len(w.memories()); !isTransient(err) || !strings.Contains(err.Error(), "goes on from here") || n == 60 {
			t.Fatalf("on trial for %s: %v, %d of 60 files", within, err, n)
		}
	}
	ctx, enough := trialEnds(false, time.Now().Add(-trialRestore))
	defer enough()
	if _, _, err = restoreRoles(ctx, w.disk, w.disk, state.New(), res, w.sealID); err != nil || len(w.memories()) != 60 {
		t.Fatalf("not on trial: %v, %d of 60 files", err, len(w.memories()))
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
