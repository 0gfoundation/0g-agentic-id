package uploader

import (
	"context"
	"math/big"
	"testing"

	"seal-verify/internal/framework"
)

// planThenApply checks that PlanCommit counts exactly the uploads the
// following ApplyWith makes, and whether it sends a transaction.
func planThenApply(t *testing.T, h *uploadHarness, up *UpstreamCommit, what string) CommitPlan {
	t.Helper()
	ctx := context.Background()
	p, err := h.up.PlanCommit(ctx, h.plaintexts(), up)
	if err != nil {
		t.Fatalf("%s: PlanCommit: %v", what, err)
	}
	uploads, updates := h.storage.uploadCount, h.chain.updateCount
	if err := h.up.ApplyWith(ctx, h.plaintexts(), up); err != nil {
		t.Fatalf("%s: ApplyWith: %v", what, err)
	}
	if got := h.storage.uploadCount - uploads; got != p.Uploads {
		t.Errorf("%s: planned %d uploads; ApplyWith made %d", what, p.Uploads, got)
	}
	if sent := h.chain.updateCount > updates; sent != p.Send {
		t.Errorf("%s: planned send=%v; ApplyWith sent=%v", what, p.Send, sent)
	}
	if p.Send && p.Entries != len(h.chain.entries) {
		t.Errorf("%s: planned %d entries; the update carried %d", what, p.Entries, len(h.chain.entries))
	}
	return p
}

func TestPlanCommit_CountsWhatApplyUploads(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{
		{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf},
		{Name: "skills/", Shape: framework.DirectoryManifest},
	})
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona v1"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a/": []byte("a1"), "b/": []byte("b1")})
	if p := planThenApply(t, h, nil, "first commit"); p.Uploads != 4 {
		t.Errorf("first commit: %d uploads; want 4 (persona, two skills, the manifest)", p.Uploads)
	}

	if p := planThenApply(t, h, nil, "nothing changed"); p.Uploads != 0 || p.Send {
		t.Errorf("nothing changed: %+v; want no upload, no transaction", p)
	}

	h.stubManifestRole(t, "skills/", map[string][]byte{"a/": []byte("a2"), "b/": []byte("b1")})
	if p := planThenApply(t, h, nil, "one skill changed"); p.Uploads != 2 {
		t.Errorf("one skill changed: %d uploads; want 2 (the skill, the manifest)", p.Uploads)
	}

	// A skill moved to another path keeps its committed blob.
	h.stubManifestRole(t, "skills/", map[string][]byte{"c/": []byte("a2"), "b/": []byte("b1")})
	if p := planThenApply(t, h, nil, "skill renamed"); p.Uploads != 1 {
		t.Errorf("skill renamed: %d uploads; want 1 (the manifest)", p.Uploads)
	}

	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona v2"))
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0xab"}
	if p := planThenApply(t, h, up, "persona and record"); p.Uploads != 2 || p.Entries != 3 {
		t.Errorf("persona and record: %+v; want 2 uploads, 3 entries", p)
	}
}

func TestPlanCommit_CountsARetryAtWhatItStillUploads(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{
		{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf},
		{Name: "skills/", Shape: framework.DirectoryManifest},
	})
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona v1"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a/": []byte("a1")})
	fc := &failingChain{mockChain: h.chain, failUpdates: 1}
	h.with(t, h.storage, fc)
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0xab"}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err == nil {
		t.Fatal("a failed update reported success")
	}
	if p := planThenApply(t, h, up, "retry"); p.Uploads != 0 || !p.Send {
		t.Errorf("retry: %+v; want no upload (all kept from the failed attempt), a transaction", p)
	}
}

func TestCommitFunds_PricesThePlan(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "framework", Shape: framework.Leaf}})
	price := big.NewInt(2000_000_000_000)
	fc := &fundsChain{mockChain: h.chain, balance: big.NewInt(1), price: price}
	h.with(t, h.storage, fc)
	f, err := h.up.CommitFunds(context.Background(), CommitPlan{Uploads: 3, Entries: 6, Send: true})
	if err != nil {
		t.Fatal(err)
	}
	want := new(big.Int).Mul(price, big.NewInt(3*StorageSubmitGas+UpdateGasFor(6)))
	if f.Need.Cmp(want) != 0 || !f.Short() {
		t.Errorf("need %s (short %v); want %s, short", f.Need, f.Short(), want)
	}
	f, _ = h.up.CommitFunds(context.Background(), CommitPlan{})
	if f.Need.Sign() != 0 {
		t.Errorf("a plan with nothing to send needs %s; want 0", f.Need)
	}
}
