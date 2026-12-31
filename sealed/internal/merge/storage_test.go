package merge

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

func onV2(t *testing.T) *world {
	t.Helper()
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.v2, w.from = true, &dataplane.V2{Relayer: "the source's"}
	w.cloneAtMint = w.version(base, w.clonePub)
	w.clone = w.cloneAtMint
	w.source = w.version(theirs, w.sourcePub)
	return w
}

func TestMerge_ASourceOnV2IsReadWithItsKeys(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.v2, w.from = true, &dataplane.V2{Relayer: "the source's"}
	w.source = w.version(theirs, w.sourcePub)
	st := w.run()
	if st.State != StateCommitted || st.Units.Auto != 4 || st.Units.Agent != 1 {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
	rec, err := DecodeRecord(w.commits[0].Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range rec.Merged {
		if m.Storage != dataplane.StorageV2 {
			t.Fatalf("the record does not say where %s is: %+v", m.Role, m)
		}
	}
}

func TestMerge_TheBaseIsReadWhereItWas(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	if st := w.run(); st.State != StateCommitted {
		t.Fatalf("first merge: %+v", st)
	}
	for _, step := range []struct{ persona, account string }{{"P2", "first"}, {"P3", "second"}} {
		theirs.persona = step.persona
		w.v2, w.from = true, &dataplane.V2{Relayer: step.account}
		w.source = w.version(theirs, w.sourcePub)
		w.tasks.ran = false
		st := w.run()
		if st.State != StateCommitted || st.Units.Auto != 1 || st.Units.Agent != 0 || st.Note != "" {
			t.Fatalf("%s: status %+v units %+v", step.persona, st, st.Units)
		}
		if got := w.files.snapshot(); got[leafRole] != step.persona {
			t.Fatalf("files %v", got)
		}
	}
}

func TestMerge_ACloneOfAV2AgentStartsFromItsMint(t *testing.T) {
	w := onV2(t)
	if st := w.run(); st.State != StateCommitted || st.Units.Auto != 4 || st.Units.Agent != 1 || st.Note != "" {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
}

func TestMerge_ABaseThatIsGoneIsNoBase(t *testing.T) {
	w := onV2(t)
	w.noneAt[w.cloneAtMint.entries[w.cloneAtMint.index(t, "skills/")].DataHash] = true
	st := w.run()
	if st.State != StateCommitted || !strings.Contains(st.Note, "skills/ has no base") || !strings.Contains(st.Note, "no such file") {
		t.Fatalf("status %+v", st)
	}
}

func TestMerge_ALeftUnitRemembersWhereItsBaseWas(t *testing.T) {
	w := onV2(t)
	w.tasks.agent = func(spec framework.TaskSpec) {
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		if err := os.WriteFile(l.deferred(), []byte("skills/a.md\n"), 0o644); err != nil {
			t.Error(err)
		}
	}
	if st := w.run(); st.State != StateCommitted || len(st.Deferred) != 1 {
		t.Fatalf("status %+v", st)
	}
	rec, err := DecodeRecord(w.commits[0].Plaintext)
	if err != nil || len(rec.Deferred) != 1 || rec.Deferred[0].Storage != dataplane.StorageV2 {
		t.Fatalf("record %+v, %v", rec, err)
	}
	w.tasks.ran, w.tasks.agent = false, nil
	if st := w.run(); st.State != StateCommitted || st.Units.Agent != 1 || strings.Contains(st.Note, "no base") {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
}

func TestMerge_ACommitTheAttestorTakesLaterIsWaitedFor(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	deps := w.deps()
	commit, asked := deps.Commit, 0
	deps.Commit = func(ctx context.Context, up *uploader.UpstreamCommit) error {
		if asked++; asked <= 5 {
			return fmt.Errorf("uploader.Apply: commit: %w", &uploader.Later{After: time.Millisecond, Why: "commit_pace"})
		}
		return commit(ctx, up)
	}
	if st := w.runWith(deps); st.State != StateCommitted || asked != 6 {
		t.Fatalf("status %+v after %d asks", st, asked)
	}
	w = newWorld(t, base, theirs, ours)
	w.commitErr = &uploader.Later{After: 2 * commitTimeout, Why: "commit_pace"}
	st := w.run()
	if st.State != StateFailed || !strings.Contains(st.Reason, "put back") || w.commitN != 1+len(commitRetries) {
		t.Fatalf("status %+v, %d commits", st, w.commitN)
	}
}

func TestMerge_ACommitTheAttestorMayStillSendKeepsTheFiles(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = fmt.Errorf("uploader.Apply: commit: %w: commit 3 is not on chain after 2m0s", uploader.ErrUnsettled)
	deps := w.deps()
	var carried *uploader.UpstreamCommit
	deps.Carry = func(up *uploader.UpstreamCommit) { carried = up }
	st := w.runWith(deps)
	if st.State != StateFailed || !strings.Contains(st.Reason, "stay on disk") || w.commitN != 1+len(commitRetries) || carried == nil {
		t.Fatalf("status %+v, %d commits, carried %v", st, w.commitN, carried)
	}
	if got := w.files.snapshot(); got[leafRole] != "P1" || journalLeft() {
		t.Fatalf("files %v, journal left %v", got, journalLeft())
	}
	w = newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("attestor POST /agent/commit: HTTP 400: files_missing")
	if st := w.run(); st.State != StateFailed || !strings.Contains(st.Reason, "put back") {
		t.Fatalf("status %+v", st)
	}
}

func TestStop_EndsAMergeThatWaitsForItsTurnOrIsAtWork(t *testing.T) {
	for _, atWork := range []bool{false, true} {
		base, theirs, ours := scenario(t)
		w := newWorld(t, base, theirs, ours)
		before := w.files.snapshot()
		watch := watcher.New(w.files, state.New(), watcher.Config{})
		stopping, asked := make(chan struct{}), make(chan struct{})
		deps := w.deps()
		deps.Exclusive, deps.Stopping = watch.Exclusive, stopping
		tries := 0
		deps.Commit = func(ctx context.Context, _ *uploader.UpstreamCommit) error {
			if tries++; tries == 1 {
				close(asked)
			}
			if atWork {
				<-ctx.Done()
				return ctx.Err()
			}
			return &uploader.Answered{Err: &uploader.Later{After: 7 * time.Minute, Why: "commit_pace"}}
		}
		svc := New(deps)
		if _, err := svc.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-asked:
		case <-time.After(10 * time.Second):
			t.Fatal("the merge commits nothing")
		}
		close(stopping)
		free := make(chan map[string]string, 1)
		go watch.Exclusive(func() { free <- w.files.snapshot() })
		select {
		case got := <-free:
			if !maps.Equal(got, before) {
				t.Fatalf("at work %v: the last save finds %v, want %v", atWork, got, before)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("at work %v: the last save does not get its turn", atWork)
		}
		if st := waitEnd(t, svc); st.State != StateFailed || tries != 1 {
			t.Fatalf("at work %v: %+v after %d tries", atWork, st, tries)
		}
	}
}
