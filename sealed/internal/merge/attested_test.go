package merge

import (
	"context"
	"errors"
	"math/big"
	"os"
	"testing"

	"seal-verify/internal/framework"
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
	w.pendingForever = true
	if st := w.runWith(deps); st.State != StateFailed || !equalMaps(w.files.snapshot(), before) {
		t.Fatalf("%s %q", st.State, st.Reason)
	}
	if n := len(carried); n < 2 || carried[0] == nil || carried[n-1] != nil {
		t.Fatalf("carried %v", carried)
	}
}

func TestAttested_TheAgentsWalletNeedsNoMoney(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	deps := w.deps()
	deps.Attested = true
	deps.PlanFunds = func(context.Context, *uploader.UpstreamCommit) (uploader.WalletFunds, uploader.CommitPlan, error) {
		return uploader.WalletFunds{Balance: big.NewInt(0), Need: big.NewInt(9e18)}, uploader.CommitPlan{Entries: 6, Send: true}, nil
	}
	if st := w.runWith(deps); st.State != StateCommitted || w.commitN != 1 {
		t.Fatalf("%s %q, %d commits", st.State, st.Reason, w.commitN)
	}
}

func TestAttested_AMergeKilledBeforeItWroteAnythingIsNotCarried(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	if err := os.MkdirAll(framework.StatePath(journalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	carried := []*uploader.UpstreamCommit{{Merge: "m1"}}
	deps := w.deps()
	deps.Attested = true
	deps.Carry = func(up *uploader.UpstreamCommit) { carried = append(carried, up) }
	if New(deps).Last(); carried[len(carried)-1] != nil || journalLeft() {
		t.Fatalf("carried %v, the journal is left %v", carried, journalLeft())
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
