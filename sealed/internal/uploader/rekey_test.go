package uploader

// LEGACY(ecies-data-key)

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/manifest"
)

// rekeyHarness is an agent committed with ECIES data keys: a leaf role, a
// manifest role and an upstream record, on a sealed that now seals hybrid.
func rekeyHarness(t *testing.T) *uploadHarness {
	t.Helper()
	h := newHarness(t, []framework.RoleSpec{
		{Name: "persona", Shape: framework.Leaf},
		{Name: "memory/", Shape: framework.DirectoryManifest},
	})
	h.stubLeafRole("persona", []byte("who I am"))
	h.stubManifestRole(t, "memory/", map[string][]byte{"a.md": []byte("A"), "b.md": []byte("B")})
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0x" + string(bytes.Repeat([]byte("ab"), 32)), Merge: "m1", Deferred: 2}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err != nil {
		t.Fatal(err)
	}
	h.hybrid(t)
	return h
}

func (h *uploadHarness) hybrid(t *testing.T) {
	t.Helper()
	kem, err := hybridkem.AgentKey(bytes.Repeat([]byte{7}, hybridkem.RootSize))
	if err != nil {
		t.Fatal(err)
	}
	h.up.SetAgentKEM(kem)
	h.up.SetHybridDataKeys(true)
}

func (h *uploadHarness) rekey(t *testing.T) (int, error) {
	t.Helper()
	return h.up.Rekey(context.Background(), h.plaintexts)
}

func (h *uploadHarness) dataKey(t *testing.T, e chain.IntelligentData) []byte {
	t.Helper()
	k, err := dataplane.OpenDataKey(h.chain.keys[e.DataHash], h.up.agentSealPriv, h.up.agentKEM)
	if err != nil {
		t.Fatalf("open %s's key: %v", roleOf(e.DataDescription), err)
	}
	return k
}

func (h *uploadHarness) plaintextOf(t *testing.T, role string) []byte {
	t.Helper()
	e := h.findRoleOnChain(t, role)
	root, err := rootOf(e.DataDescription)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := h.up.committedBlob(context.Background(), root, h.up.locationOf(&e), h.dataKey(t, e))
	if err != nil {
		t.Fatalf("%s: %v", role, err)
	}
	return pt
}

// checkMemory opens the committed manifest and every entry of it with the key
// on chain now.
func (h *uploadHarness) checkMemory(t *testing.T, want map[string]string) {
	t.Helper()
	m, err := manifest.Unmarshal(h.plaintextOf(t, "memory/"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Entries) != len(want) {
		t.Fatalf("memory/ has %d entries, want %d", len(m.Entries), len(want))
	}
	memory := h.findRoleOnChain(t, "memory/")
	key := h.dataKey(t, memory)
	for _, e := range m.Entries {
		pt, err := h.up.committedEntry(context.Background(), e.StoragePtr, h.up.locationOf(&memory), key)
		if err != nil || string(pt) != want[e.Path] {
			t.Fatalf("%s = %q, %v; want %q", e.Path, pt, err, want[e.Path])
		}
	}
}

func TestRekey_AMoveTakesTheNewKeysAlong(t *testing.T) {
	for _, from := range []string{"v1", "another account"} {
		var h *uploadHarness
		var hs *houses
		c := &taken{}
		if from == "v1" {
			h = onV1(t)
			hs = newHouses(h.storage, "mine")
			h.nextBoot(t, hs, hs)
		} else {
			h, hs, _ = ofAnotherAccount(t)
		}
		c.chain = h.chain
		h.up.SetCommitter(c)
		h.hybrid(t)
		hs.uploads = 0
		apply(t, h)
		for _, e := range h.chain.entries {
			if !hybridkem.IsHybrid(h.chain.keys[e.DataHash]) || !pointerOf(e.DataDescription).V2() {
				t.Fatalf("from %s: %s", from, e.DataDescription)
			}
		}
		if hs.uploads != 4 || len(hs.accounts["mine"]) != 4 || len(c.commits) != 1 || string(h.plaintextOf(t, "APPEND_SYSTEM.md")) != "persona" {
			t.Fatalf("from %s: %d uploads, %d files, %d commits", from, hs.uploads, len(hs.accounts["mine"]), len(c.commits))
		}
		if left, err := h.rekey(t); left != 0 || err != nil || hs.uploads != 4 || away(t, h) {
			t.Fatalf("from %s: then %d left, %v, %d uploads", from, left, err, hs.uploads)
		}
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		apply(t, h)
		if hs.uploads != 5 || string(h.plaintextOf(t, "APPEND_SYSTEM.md")) != "persona 2" {
			t.Fatalf("from %s: an edit takes %d uploads", from, hs.uploads-4)
		}
	}
}

func TestRekey_MovesEveryEntryInOneUpdate(t *testing.T) {
	h := rekeyHarness(t)
	old := map[string]chain.IntelligentData{}
	oldKey := map[string][]byte{}
	for _, e := range h.chain.entries {
		role := roleOf(e.DataDescription)
		old[role], oldKey[role] = e, h.dataKey(t, e)
	}
	updates, uploads := h.chain.updateCount, h.storage.uploadCount

	plan, err := h.up.planRekey(context.Background(), h.plaintexts())
	if err != nil {
		t.Fatal(err)
	}
	if left, err := h.rekey(t); left != 0 || err != nil {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	if h.chain.updateCount != updates+1 || len(h.chain.entries) != 3 {
		t.Fatalf("updates +%d, %d entries; want +1, 3", h.chain.updateCount-updates, len(h.chain.entries))
	}
	if got := h.storage.uploadCount - uploads; got != 5 || plan.Uploads != got || plan.NewHybrid != 3 || plan.Hybrid != 0 {
		t.Fatalf("uploaded %d blobs, want 5; plan %+v", got, plan)
	}
	for _, e := range h.chain.entries {
		role := roleOf(e.DataDescription)
		if !hybridkem.IsHybrid(h.chain.keys[e.DataHash]) {
			t.Errorf("%s's key is not hybrid", role)
		}
		if e.DataHash == old[role].DataHash || bytes.Equal(h.dataKey(t, e), oldKey[role]) {
			t.Errorf("%s kept its blob or its data key", role)
		}
	}
	if got := h.plaintextOf(t, "persona"); string(got) != "who I am" {
		t.Errorf("persona = %q", got)
	}
	if got := h.plaintextOf(t, UpstreamRole); string(got) != `{"v":1}` {
		t.Errorf("upstream = %q", got)
	}
	if was, is := description(t, old[UpstreamRole].DataDescription).Upstream, description(t, h.findRoleOnChain(t, UpstreamRole).DataDescription).Upstream; is == nil || *was != *is {
		t.Errorf("upstream names %+v, was %+v", is, was)
	}
	h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B"})

	// Done once: neither another Rekey nor a tick sends anything.
	updates, uploads = h.chain.updateCount, h.storage.uploadCount
	left, err := h.up.Rekey(context.Background(), func() map[string][]byte {
		t.Error("read the roles with nothing to move")
		return nil
	})
	if left != 0 || err != nil {
		t.Fatalf("second Rekey = %d, %v", left, err)
	}
	h.apply(t)
	if h.chain.updateCount != updates || h.storage.uploadCount != uploads {
		t.Error("something was sent after the move")
	}
	// A later change goes under the new key and reuses its blobs.
	h.stubManifestRole(t, "memory/", map[string][]byte{"a.md": []byte("A"), "b.md": []byte("B2")})
	if n := h.apply(t); n != 2 {
		t.Errorf("a changed entry uploaded %d blobs, want it and the manifest", n)
	}
	h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B2"})
}

// An entry over its size limit is not on disk as committed: its committed
// version is encrypted again.
func TestRekey_HeldEntryIsEncryptedAgain(t *testing.T) {
	h := rekeyHarness(t)
	m, err := manifest.Unmarshal(h.adapter.evo["memory/"])
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range m.Entries {
		if e.Path == "b.md" {
			m.Entries[i] = manifest.Held(e.Path, e.Kind)
		}
	}
	if h.adapter.evo["memory/"], err = m.Marshal(); err != nil {
		t.Fatal(err)
	}
	delete(h.adapter.entries["memory/"], "b.md")
	if left, err := h.rekey(t); left != 0 || err != nil {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B"})
}

// A failed move leaves the chain as it was, a tick after it commits under the
// old keys, and the next move finishes.
func TestRekey_FailureLeavesTheAgentCommitting(t *testing.T) {
	for name, fail := range map[string]func(*uploadHarness) (StorageClient, ChainClient){
		"upload": func(h *uploadHarness) (StorageClient, ChainClient) {
			return &failingStorage{mockStorage: h.storage, failOn: map[int]bool{3: true}}, h.chain
		},
		"update": func(h *uploadHarness) (StorageClient, ChainClient) {
			return h.storage, &failingChain{mockChain: h.chain, failUpdates: 1}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := rekeyHarness(t)
			s, c := fail(h)
			h.with(t, s, c)
			h.hybrid(t)
			before := append([]chain.IntelligentData(nil), h.chain.entries...)
			if left, err := h.rekey(t); left != 3 || err == nil {
				t.Fatalf("Rekey = %d, %v; want a failure", left, err)
			}
			if !entriesEqual(before, h.chain.entries) {
				t.Fatal("a failed move changed the chain")
			}
			h.stubManifestRole(t, "memory/", map[string][]byte{"a.md": []byte("A"), "b.md": []byte("B2")})
			h.stubLeafRole("persona", []byte("who I am now"))
			if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
				t.Fatal(err)
			}
			for _, e := range h.chain.entries {
				if hybridkem.IsHybrid(h.chain.keys[e.DataHash]) {
					t.Errorf("a tick moved %s", roleOf(e.DataDescription))
				}
			}
			check := func() {
				t.Helper()
				h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B2"})
				if got := h.plaintextOf(t, "persona"); string(got) != "who I am now" {
					t.Errorf("persona = %q", got)
				}
			}
			check()
			if left, err := h.rekey(t); left != 0 || err != nil {
				t.Fatalf("Rekey = %d, %v", left, err)
			}
			check()
		})
	}
}

// A retry of the same content uses the key and the blobs of the failed move.
func TestRekey_RetryUploadsOnlyWhatIsMissing(t *testing.T) {
	h := rekeyHarness(t)
	h.with(t, h.storage, &failingChain{mockChain: h.chain, failUpdates: 1})
	h.hybrid(t)
	if _, err := h.rekey(t); err == nil {
		t.Fatal("the update did not fail")
	}
	uploads := h.storage.uploadCount
	if left, err := h.rekey(t); left != 0 || err != nil {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	if got := h.storage.uploadCount - uploads; got != 0 {
		t.Errorf("the retry uploaded %d blobs again", got)
	}
	h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B"})
}

func TestRekey_LeavesWhatCannotBeRead(t *testing.T) {
	h := rekeyHarness(t)
	persona := h.findRoleOnChain(t, "persona")
	delete(h.adapter.evo, "persona")
	upstream, err := rootOf(h.findRoleOnChain(t, UpstreamRole).DataDescription)
	if err != nil {
		t.Fatal(err)
	}
	delete(h.storage.blobs, upstream)
	if left, err := h.rekey(t); left != 2 || err != nil {
		t.Fatalf("Rekey = %d, %v; want persona and upstream left", left, err)
	}
	if h.findRoleOnChain(t, "persona") != persona {
		t.Error("persona changed")
	}
	h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B"})
}

func TestRekey_SendsNothingItCannotPayFor(t *testing.T) {
	h := rekeyHarness(t)
	h.with(t, h.storage, &fundsChain{mockChain: h.chain, balance: big.NewInt(1_000_000), price: big.NewInt(1)})
	h.hybrid(t)
	uploads := h.storage.uploadCount
	if left, err := h.rekey(t); left != 3 || !errors.Is(err, ErrRekeyFunds) {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	if h.storage.uploadCount != uploads {
		t.Error("it uploaded before it looked at the wallet")
	}
}

func TestRekey_OffWithoutTheSwitchOrTheKey(t *testing.T) {
	h := rekeyHarness(t)
	updates := h.chain.updateCount
	h.up.SetHybridDataKeys(false)
	if left, err := h.rekey(t); left != 0 || err != nil {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	h.up.SetHybridDataKeys(true)
	h.up.SetAgentKEM(nil)
	if left, err := h.rekey(t); left != 0 || err != nil {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	if h.chain.updateCount != updates {
		t.Error("it sent an update")
	}
}

func (h *uploadHarness) heldBack(t *testing.T, path string) {
	t.Helper()
	m, err := manifest.Unmarshal(h.adapter.evo["memory/"])
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range m.Entries {
		if e.Path == path {
			m.Entries[i] = manifest.Held(e.Path, e.Kind)
		}
	}
	if h.adapter.evo["memory/"], err = m.Marshal(); err != nil {
		t.Fatal(err)
	}
	delete(h.adapter.entries["memory/"], path)
}

func TestRekey_IntoTheStorageAccountThroughTheAttestor(t *testing.T) {
	for name, movedBefore := range map[string]bool{"from v1": false, "already there": true} {
		t.Run(name, func(t *testing.T) {
			h := rekeyHarness(t)
			hs := newHouses(h.storage, "mine")
			h.nextBoot(t, hs, hs)
			c := &taken{chain: h.chain}
			h.up.SetCommitter(c)
			if movedBefore {
				apply(t, h)
			}
			h.hybrid(t)
			h.heldBack(t, "b.md")
			before, updates, commits := storedIn(hs, "mine"), h.chain.updateCount, len(c.commits)
			plan, err := h.up.planRekey(context.Background(), h.plaintexts())
			if err != nil {
				t.Fatal(err)
			}
			h.up.room = Room{Held: before, Max: before + plan.Bytes - 1}
			uploads := hs.uploads
			var refused *dataplane.Refused
			if movedBefore {
				if left, err := h.rekey(t); left != 3 || !errors.As(err, &refused) || refused.Reason != Full || hs.uploads != uploads || len(c.commits) != commits {
					t.Fatalf("one byte short: Rekey = %d, %v, %d uploads", left, err, hs.uploads-uploads)
				}
			}
			h.up.room.Max++
			if left, err := h.rekey(t); left != 0 || err != nil {
				t.Fatalf("Rekey = %d, %v", left, err)
			}
			if got := storedIn(hs, "mine") - before; got != plan.Bytes {
				t.Fatalf("stored %d bytes, planned %d", got, plan.Bytes)
			}
			if h.chain.updateCount != updates || len(c.commits) != commits+1 {
				t.Fatalf("%d updates of its own, %d commits", h.chain.updateCount-updates, len(c.commits)-commits)
			}
			last := c.commits[len(c.commits)-1]
			if len(last.Files) != 5 {
				t.Fatalf("files %+v", last.Files)
			}
			for _, f := range last.Files {
				if f.Account != "mine" || hs.accounts["mine"][[32]byte(mustHex(t, f.Hash))] == nil {
					t.Fatalf("%+v is not there", f)
				}
			}
			for _, e := range h.chain.entries {
				if !hybridkem.IsHybrid(h.chain.keys[e.DataHash]) || !pointerOf(e.DataDescription).V2() {
					t.Errorf("%s has an old key or is on v1", roleOf(e.DataDescription))
				}
			}
			h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B"})
			if got := h.plaintextOf(t, "persona"); string(got) != "who I am" {
				t.Errorf("persona = %q", got)
			}
			if away(t, h) {
				t.Error("still away")
			}
		})
	}
}

func TestMove_AnAgentWithHybridKeys(t *testing.T) {
	h := rekeyHarness(t)
	if left, err := h.rekey(t); left != 0 || err != nil {
		t.Fatalf("Rekey = %d, %v", left, err)
	}
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	h.hybrid(t)
	apply(t, h)
	entries := append([]chain.IntelligentData(nil), h.chain.entries...)
	hs.mine, hs.served, hs.reads = "mine", map[[32]byte]string{}, true
	h.nextBoot(t, hs, hs)
	h.hybrid(t)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	apply(t, h)
	if !entriesEqual(entries, h.chain.entries) || len(c.commits) != 1 || len(c.commits[0].Files) != 5 || storedIn(hs, "mine") != storedIn(hs, "source") {
		t.Fatalf("commits %+v", c.commits)
	}
	h.checkMemory(t, map[string]string{"a.md": "A", "b.md": "B"})
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(trim0x(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A role new on chain gets a hybrid key from an ordinary commit.
func TestApply_NewRoleGetsAHybridKey(t *testing.T) {
	h := newHarness(t, []framework.RoleSpec{{Name: "persona", Shape: framework.Leaf}})
	h.hybrid(t)
	h.stubLeafRole("persona", []byte("p"))
	h.apply(t)
	if !hybridkem.IsHybrid(h.chain.keys[h.findRoleOnChain(t, "persona").DataHash]) || string(h.plaintextOf(t, "persona")) != "p" {
		t.Error("the new role's key is not hybrid, or does not open it")
	}
}
