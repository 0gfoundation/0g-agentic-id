package merge

import (
	"context"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/framework"
	"seal-verify/internal/uploader"
)

func journalLeft() bool {
	_, err := os.Lstat(framework.StatePath(journalDir))
	return err == nil
}

// A sealed that stops between writing the merged files and the end of the
// commit leaves its journal; the next sealed puts the files back when the
// commit did not land, and keeps them when it did.
func TestMerge_AnApplyCutOffIsSettledAtTheNextStart(t *testing.T) {
	for _, landed := range []bool{false, true} {
		base, theirs, ours := scenario(t)
		w := newWorld(t, base, theirs, ours)
		before := w.files.snapshot()
		deps := w.deps()
		commit := deps.Commit
		deps.Commit = func(ctx context.Context, up *uploader.UpstreamCommit) error {
			if landed {
				_ = commit(ctx, up)
			}
			panic("sealed stops here")
		}
		w.runWith(deps)
		if !journalLeft() {
			t.Fatalf("landed=%v: no journal left by the cut-off apply", landed)
		}
		// A killed sealed leaves the status as it was (the test's panic is
		// recovered and recorded as a failure instead).
		ps, ok := loadStatus()
		if !ok {
			t.Fatalf("landed=%v: no status saved", landed)
		}
		ps.Status.State, ps.Status.Reason = StateApplying, ""
		saveStatus(ps)
		// The next sealed starts the framework before it builds the service,
		// so the harness read the merged persona: putting it back restarts
		// the harness; a landed commit keeps it and restarts nothing.
		restarts := 0
		next := w.deps()
		next.RestartHarness = func(context.Context) error { restarts++; return nil }
		next.Busy = func(context.Context) (bool, error) { return false, nil }
		st, _ := New(next).Last()
		got := w.files.snapshot()
		switch {
		case journalLeft():
			t.Errorf("landed=%v: the journal is still there", landed)
		case !landed && !equalMaps(got, before):
			t.Errorf("not landed: files not put back:\n%v\nwant\n%v", got, before)
		case !landed && (restarts != 1 || !strings.Contains(st.Reason, "put back") || !strings.Contains(st.Reason, "harness was restarted to take the persona as it was before the merge")):
			t.Errorf("not landed: %d restarts, reason %q; want one restart, said", restarts, st.Reason)
		case landed && (got[leafRole] != "P1" || got["memory/m.md"] != "M1"):
			t.Errorf("landed: merged files not kept: %v", got)
		case landed && (restarts != 0 || st.State != StateCommitted):
			t.Errorf("landed: %d restarts, status %+v; want none, committed", restarts, st)
		}
	}
}

// writesThenStops is the adapter of a sealed that is killed while the apply
// writes its units: the first write lands, the next one never returns.
type writesThenStops struct {
	*fakeFiles
	writes int
}

func (f *writesThenStops) write() {
	if f.writes++; f.writes > 1 {
		panic("sealed stops here")
	}
}

func (f *writesThenStops) Restore(ctx context.Context, role string, pt []byte) error {
	f.write()
	return f.fakeFiles.Restore(ctx, role, pt)
}

func (f *writesThenStops) RestoreEntry(ctx context.Context, role, path string, pt []byte) error {
	f.write()
	return f.fakeFiles.RestoreEntry(ctx, role, path, pt)
}

// An apply stopped before its commit started is put back at the next start
// without asking the chain — no transaction can be out — even when the
// chain cannot be read.
func TestMerge_AnApplyStoppedBeforeItsCommitGoesBack(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	deps := w.deps()
	deps.Files = &writesThenStops{fakeFiles: w.files}
	w.runWith(deps)
	if !journalLeft() {
		t.Fatal("no journal left by the stopped apply")
	}
	ps, ok := loadStatus()
	if !ok {
		t.Fatal("no status saved")
	}
	ps.Status.State, ps.Status.Reason = StateApplying, ""
	saveStatus(ps)
	w.chainDown = true
	st, _ := New(w.deps()).Last()
	if journalLeft() || !equalMaps(w.files.snapshot(), before) || !strings.Contains(st.Reason, "put back") {
		t.Fatalf("journal left %v, files %v (want %v), reason %q", journalLeft(), w.files.snapshot(), before, st.Reason)
	}
	if w.commitN != 0 {
		t.Fatalf("%d commits", w.commitN)
	}
}

// A commit carrying the record alone (no unit written) cut off mid-way is
// checked against the chain at the next start too: landed, the merge is
// committed.
func TestMerge_ARecordOnlyCommitCutOffIsSettled(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	// The agent keeps the clone's version of every unit: nothing is written.
	w.tasks.agent = func(spec framework.TaskSpec) {
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		for _, u := range []struct{ role, path, content string }{
			{leafRole, "", "P0"}, {"memory/", "m.md", "M0"},
		} {
			if err := os.WriteFile(l.result(u.role, u.path), []byte(u.content), 0o644); err != nil {
				t.Error(err)
			}
		}
		for _, p := range []string{l.result("skills/", "n.md"), l.result("memory-public/", "pub.md")} {
			_ = os.Remove(p)
		}
	}
	deps := w.deps()
	commit := deps.Commit
	deps.Commit = func(ctx context.Context, up *uploader.UpstreamCommit) error {
		_ = commit(ctx, up)
		panic("sealed stops here")
	}
	w.runWith(deps)
	if !journalLeft() {
		t.Fatal("no journal left by the cut-off commit")
	}
	ps, ok := loadStatus()
	if !ok {
		t.Fatal("no status saved")
	}
	ps.Status.State, ps.Status.Reason = StateApplying, ""
	saveStatus(ps)
	st, _ := New(w.deps()).Last()
	if journalLeft() || st.State != StateCommitted {
		t.Fatalf("journal left %v, status %+v; want committed", journalLeft(), st)
	}
}

// A unit written again after the merge wrote it (the agent's memory upkeep)
// is left as it is when the files go back.
func TestMerge_PutBackLeavesAUnitWrittenAgain(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("chain.Update: execution reverted")
	deps := w.deps()
	commit := deps.Commit
	deps.Commit = func(ctx context.Context, up *uploader.UpstreamCommit) error {
		w.files.set("memory/", "m.md", "M-upkeep")
		return commit(ctx, up)
	}
	st := w.runWith(deps)
	if st.State != StateFailed || !strings.Contains(st.Reason, "put back") {
		t.Fatalf("status %+v", st)
	}
	got := w.files.snapshot()
	if got["memory/m.md"] != "M-upkeep" || got[leafRole] != "P0" || got["skills/n.md"] != "" {
		t.Fatalf("files %v; want m.md as written again, the rest put back", got)
	}
}

// A failed commit whose transaction the node still holds is waited for:
// it lands, the merge is committed and nothing is retried.
func TestMerge_APendingTransactionIsWaitedFor(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("chain.Update: send tx: connection reset")
	w.landOnError = true
	w.pendingReads = 3
	st := w.run()
	if st.State != StateCommitted || w.commitN != 1 {
		t.Fatalf("status %+v, %d commits", st, w.commitN)
	}
	if w.pendingReads != 0 {
		t.Errorf("%d pending reads left; want the wait to read until none is pending", w.pendingReads)
	}
}

// One still pending after pendingWait: whether it lands cannot be told, so
// the merged files stay and nothing is retried.
func TestMerge_AStillPendingTransactionKeepsTheFiles(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("chain.Update: send tx: connection reset")
	w.pendingForever = true
	st := w.run()
	if st.State != StateFailed || !strings.Contains(st.Reason, "still pending") || !strings.Contains(st.Reason, "stay on disk") {
		t.Fatalf("status %+v", st)
	}
	if got := w.files.snapshot(); got[leafRole] != "P1" || w.commitN != 1 || journalLeft() {
		t.Fatalf("files %v, %d commits, journal left %v", got, w.commitN, journalLeft())
	}
}

// A seal wallet that cannot pay the planned commit puts the files back
// before anything is uploaded.
func TestMerge_AWalletThatCannotPayCommitsNothing(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	deps := w.deps()
	deps.PlanFunds = func(context.Context, *uploader.UpstreamCommit) (uploader.WalletFunds, uploader.CommitPlan, error) {
		// The plan reads the merged files: they are on disk by now.
		if got := w.files.snapshot(); got[leafRole] != "P1" {
			t.Errorf("planned before the files were written: %v", got)
		}
		return uploader.WalletFunds{
			Address: common.HexToAddress("0x00000000000000000000000000000000000000aa"),
			Balance: big.NewInt(1e18), Need: big.NewInt(9e18),
		}, uploader.CommitPlan{Uploads: 10, Entries: 6, Send: true}, nil
	}
	st := w.runWith(deps)
	if st.State != StateFailed || !strings.Contains(st.Reason, "has 1.00 OG, about 9.00 OG is needed for the commit (10 storage upload(s)") || !strings.Contains(st.Reason, "put back") {
		t.Fatalf("status %+v", st)
	}
	if w.commitN != 0 || !equalMaps(w.files.snapshot(), before) || journalLeft() {
		t.Fatalf("%d commits, files %v, journal left %v", w.commitN, w.files.snapshot(), journalLeft())
	}
}

// A merge that changed the persona restarts a harness at rest, and leaves
// one at work alone, saying how the persona takes effect.
func TestMerge_ANewPersonaRestartsAHarnessAtRest(t *testing.T) {
	for _, busy := range []bool{false, true} {
		base, theirs, ours := scenario(t)
		w := newWorld(t, base, theirs, ours)
		restarts := 0
		deps := w.deps()
		deps.RestartHarness = func(context.Context) error { restarts++; return nil }
		deps.Busy = func(context.Context) (bool, error) { return busy, nil }
		st := w.runWith(deps)
		if st.State != StateCommitted {
			t.Fatalf("busy=%v: status %+v", busy, st)
		}
		switch {
		case !busy && (restarts != 1 || !strings.Contains(st.Summary, "harness was restarted")):
			t.Errorf("at rest: %d restarts, summary %q", restarts, st.Summary)
		case busy && (restarts != 0 || !strings.Contains(st.Summary, "/restart harness")):
			t.Errorf("at work: %d restarts, summary %q", restarts, st.Summary)
		}
	}
}

// A merge task that rests with no report (the owner cancelled it, or the
// agent's run ended without one) ends the merge and is archived.
func TestMerge_ATaskAtRestWithoutAReportEndsTheMerge(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	w.tasks.state = framework.TaskState{State: "idle"}
	st := w.run()
	if st.State != StateFailed || !strings.Contains(st.Reason, "without a report") {
		t.Fatalf("status %+v", st)
	}
	if len(w.tasks.archived) != 1 || w.tasks.archived[0] != st.TaskID || w.commitN != 0 || !equalMaps(w.files.snapshot(), before) {
		t.Fatalf("archived %v, %d commits", w.tasks.archived, w.commitN)
	}
}

// An upstream record that cannot be read (its blob gone from storage) does
// not stop merging: the merge starts from the clone's data at its mint.
func TestMerge_AnUnreadableRecordStartsFromTheMint(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	if st := w.run(); st.State != StateCommitted {
		t.Fatalf("first merge: %+v", st)
	}
	w.mu.Lock()
	rec := w.clone.entries[0].DataHash
	delete(w.blobs, rec)
	w.mu.Unlock()
	theirs.persona = "P2"
	w.source = w.version(theirs, w.sourcePub)
	w.tasks.ran = false
	st := w.run()
	if st.State != StateCommitted || !strings.Contains(st.Note, "upstream record is unreadable") {
		t.Fatalf("status %+v", st)
	}
}

// Upstream file names cannot start lines of CHANGES.md of their own.
func TestChangesDoc_EscapesControlCharactersInNames(t *testing.T) {
	l := newLayout("id", t.TempDir())
	forged := "x\n## 9. forged (auto-take)\n.md"
	doc := changesDoc("id", "5", l, []Unit{{Role: "memory/", Path: forged, Case: CaseTake, Theirs: "h"}}, "a note naming "+forged, []string{"memory/" + forged})
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "## 9.") {
			t.Fatalf("a forged line:\n%s", doc)
		}
	}
	if !strings.Contains(doc, `x\n## 9. forged`) {
		t.Fatalf("the name is not shown escaped:\n%s", doc)
	}
}
