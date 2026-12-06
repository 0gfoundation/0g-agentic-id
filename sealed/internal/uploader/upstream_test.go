package uploader

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
)

// upstreamHarness is a harness with one declared leaf role on chain and an
// upstream record committed through ApplyWith.
func upstreamHarness(t *testing.T) *uploadHarness {
	t.Helper()
	h := newHarness(t, []framework.RoleSpec{{Name: "framework", Shape: framework.Leaf}})
	h.stubLeafRole("framework", []byte("fw"))
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0x" + string(bytes.Repeat([]byte("ab"), 32))}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err != nil {
		t.Fatalf("ApplyWith (seed): %v", err)
	}
	return h
}

// A commit carries the upstream record verbatim (entry and sealed key): an
// undeclared role, but sealed's own, so it is never dropped.
func TestApply_CarriesTheUpstreamRecord(t *testing.T) {
	h := upstreamHarness(t)
	before := h.findRoleOnChain(t, UpstreamRole)
	sealedBefore := append([]byte(nil), h.chain.keys[before.DataHash]...)
	updates := h.chain.updateCount

	h.stubLeafRole("framework", []byte("fw-2"))
	if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if h.chain.updateCount != updates+1 {
		t.Fatalf("updates = %d, want one more than %d", h.chain.updateCount, updates)
	}
	after := h.findRoleOnChain(t, UpstreamRole)
	if after != before {
		t.Fatalf("upstream entry changed: %+v -> %+v", before, after)
	}
	if !bytes.Equal(h.chain.keys[after.DataHash], sealedBefore) {
		t.Fatal("upstream sealed key changed")
	}
	if len(h.chain.entries) != 2 {
		t.Fatalf("chain has %d entries, want framework and upstream", len(h.chain.entries))
	}
}

// The carried record is no drift: with every declared role in sync there is
// no transaction.
func TestApply_UpstreamRecordAloneSendsNoTransaction(t *testing.T) {
	h := upstreamHarness(t)
	updates := h.chain.updateCount
	if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if h.chain.updateCount != updates {
		t.Fatalf("an in-sync tick sent a transaction (%d -> %d)", updates, h.chain.updateCount)
	}
}

// ApplyWith writes the new record and the drifted content in ONE update; the
// record keeps its data key, and its description names the source and the
// digest next to the usual leaf fields.
func TestApplyWith_ReplacesTheRecordInTheSameUpdate(t *testing.T) {
	h := upstreamHarness(t)
	old := h.findRoleOnChain(t, UpstreamRole)
	oldKey, err := dataplane.UnsealDataKey(h.chain.keys[old.DataHash], h.up.agentSealPriv)
	if err != nil {
		t.Fatal(err)
	}
	updates := h.chain.updateCount

	h.stubLeafRole("framework", []byte("fw-merged"))
	digest := "0x" + string(bytes.Repeat([]byte("cd"), 32))
	plaintext := []byte(`{"v":1,"source_agent_id":"9"}`)
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), &UpstreamCommit{Plaintext: plaintext, Source: "9", Digest: digest}); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if h.chain.updateCount != updates+1 {
		t.Fatalf("updates = %d, want exactly one more than %d", h.chain.updateCount, updates)
	}
	if got := h.decryptRole(t, "framework"); string(got) != "fw-merged" {
		t.Fatalf("framework on chain = %q", got)
	}
	e := h.findRoleOnChain(t, UpstreamRole)
	if e.DataHash == old.DataHash {
		t.Fatal("upstream entry not replaced")
	}
	if got := h.decryptRole(t, UpstreamRole); !bytes.Equal(got, plaintext) {
		t.Fatalf("upstream plaintext = %q", got)
	}
	newKey, err := dataplane.UnsealDataKey(h.chain.keys[e.DataHash], h.up.agentSealPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(newKey, oldKey) {
		t.Fatal("the upstream record's data key changed")
	}
	var desc map[string]any
	if err := json.Unmarshal([]byte(e.DataDescription), &desc); err != nil {
		t.Fatal(err)
	}
	if desc["role"] != UpstreamRole || desc["encryption"] != "AES-GCM-256" || desc["storage_ptr"] == nil {
		t.Fatalf("description lacks the leaf fields: %s", e.DataDescription)
	}
	ref, _ := desc["upstream"].(map[string]any)
	if ref["source"] != "9" || ref["digest"] != digest {
		t.Fatalf("description upstream = %v, want source 9 and the digest", desc["upstream"])
	}
	// The declared role's description has no upstream field.
	if bytes.Contains([]byte(h.findRoleOnChain(t, "framework").DataDescription), []byte(`"upstream"`)) {
		t.Fatal("a declared role's description names upstream")
	}
}

// A first record (no upstream entry on chain) gets a key of its own; a
// record with nothing in it is refused before anything is uploaded.
func TestApplyWith_FirstRecordAndRefusals(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "framework", Shape: framework.Leaf}})
	h.stubLeafRole("framework", []byte("fw"))
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), &UpstreamCommit{Plaintext: []byte("x")}); err == nil {
		t.Fatal("an incomplete record was accepted")
	}
	if h.chain.updateCount != 0 {
		t.Fatal("a refused record sent a transaction")
	}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), &UpstreamCommit{Plaintext: []byte("rec"), Source: "1", Digest: "0x01"}); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	if got := h.decryptRole(t, UpstreamRole); string(got) != "rec" {
		t.Fatalf("upstream = %q", got)
	}
}

// A merge whose commit's outcome is unknown has the commits after it carry
// its record (CarryUpstream): the watcher's drift commit of the merged files
// names the new record, not the one before the merge; once the chain names
// it, commits carry the chain's entry again. A commit with a record of its
// own drops the carried one.
func TestApply_CarriesAPendingMergesRecord(t *testing.T) {
	h := upstreamHarness(t)
	ctx := context.Background()
	digest := "0x" + string(bytes.Repeat([]byte("ef"), 32))
	pending := &UpstreamCommit{Plaintext: []byte(`{"v":1,"merge":"m2"}`), Source: "9", Digest: digest, Merge: "m2"}
	h.up.CarryUpstream(pending)

	h.stubLeafRole("framework", []byte("fw-merged"))
	if err := h.up.Apply(ctx, h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := h.decryptRole(t, UpstreamRole); !bytes.Equal(got, pending.Plaintext) {
		t.Fatalf("the drift commit named %q, not the pending merge's record", got)
	}
	carriedEntry := h.findRoleOnChain(t, UpstreamRole)
	if !bytes.Contains([]byte(carriedEntry.DataDescription), []byte(`"merge":"m2"`)) {
		t.Fatalf("description %s", carriedEntry.DataDescription)
	}
	// The chain names it now: the entry is carried as it is.
	h.stubLeafRole("framework", []byte("fw-3"))
	if err := h.up.Apply(ctx, h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if h.findRoleOnChain(t, UpstreamRole) != carriedEntry {
		t.Fatal("the upstream entry was rebuilt after the chain named it")
	}
	// A commit with a record of its own drops a carried one.
	h.up.CarryUpstream(&UpstreamCommit{Plaintext: []byte(`{"v":1,"merge":"m3"}`), Source: "9", Digest: digest, Merge: "m3"})
	own := &UpstreamCommit{Plaintext: []byte(`{"v":1,"merge":"m4"}`), Source: "9", Digest: digest, Merge: "m4"}
	h.stubLeafRole("framework", []byte("fw-4"))
	if err := h.up.ApplyWith(ctx, h.plaintexts(), own); err != nil {
		t.Fatalf("ApplyWith: %v", err)
	}
	h.stubLeafRole("framework", []byte("fw-5"))
	if err := h.up.Apply(ctx, h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := h.decryptRole(t, UpstreamRole); !bytes.Equal(got, own.Plaintext) {
		t.Fatalf("upstream = %q, want the last merge's record", got)
	}
}
