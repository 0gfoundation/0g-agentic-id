package merge

import (
	"context"
	"errors"
	"testing"

	"seal-verify/internal/uploader"
)

func TestAttested_AMergeCutOffWhileItsSaveIsOpenStays(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	deps := w.deps()
	deps.Attested = true
	var carried *uploader.UpstreamCommit
	deps.Carry = func(up *uploader.UpstreamCommit) { carried = up }
	send := deps.Commit
	deps.Commit = func(_ context.Context, up *uploader.UpstreamCommit) error {
		if carried == nil || carried.Merge != up.Merge {
			t.Error("handed in before the record is kept")
		}
		panic("sealed is killed here")
	}
	w.runWith(deps)
	merged, taken := w.files.snapshot(), carried
	ps, ok := loadStatus()
	if !ok || taken == nil || equalMaps(merged, before) {
		t.Fatal("no merge under way")
	}
	ps.Status.State, ps.Status.Reason = StateApplying, ""
	saveStatus(ps)

	next := w.deps()
	next.Attested, next.Carry = true, deps.Carry
	st, _ := New(next).Last()
	if !equalMaps(w.files.snapshot(), merged) || carried != taken || st.State != StateCommitted || st.Reason != "" {
		t.Fatalf("the merge was put back, or it is not said: %s %q, carried %v", st.State, st.Reason, carried)
	}
	if err := send(context.Background(), taken); err != nil {
		t.Fatal(err)
	}
	if again := w.run(); again.State != StateNothingNew || !equalMaps(w.files.snapshot(), merged) {
		t.Fatalf("again: %s %q", again.State, again.Reason)
	}
}

func TestAttested_AMergeThatIsRefusedIsPutBackAndNotCarried(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	deps := w.deps()
	deps.Attested = true
	var carried []*uploader.UpstreamCommit
	deps.Carry = func(up *uploader.UpstreamCommit) { carried = append(carried, up) }
	deps.Commit = func(context.Context, *uploader.UpstreamCommit) error { return errors.New("storage refused: no_funds") }
	if st := w.runWith(deps); st.State != StateFailed || !equalMaps(w.files.snapshot(), before) {
		t.Fatalf("%s %q", st.State, st.Reason)
	}
	if n := len(carried); n < 2 || carried[0] == nil || carried[n-1] != nil {
		t.Fatalf("carried %v", carried)
	}
}

func TestAttested_AStopLeavesTheMergeToTheLastSave(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	deps := w.deps()
	stopping := make(chan struct{})
	deps.Attested, deps.Stopping = true, stopping
	var carried *uploader.UpstreamCommit
	deps.Carry = func(up *uploader.UpstreamCommit) { carried = up }
	deps.Commit = func(ctx context.Context, _ *uploader.UpstreamCommit) error {
		close(stopping)
		<-ctx.Done()
		return ctx.Err()
	}
	if w.runWith(deps); equalMaps(w.files.snapshot(), before) || carried == nil {
		t.Fatal("a stop takes the merge back")
	}
}
