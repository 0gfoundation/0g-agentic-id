package uploader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-client/transfer"
	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/manifest"
	"seal-verify/internal/state"
)

type houses struct {
	mu       sync.Mutex
	v1       *mockStorage
	accounts map[string]map[[32]byte][]byte
	served   map[[32]byte]string
	mine     string
	uploads  int
	failAt   int
	asked    int
	refuse   error
	noPut    error
	gone     map[[32]byte]bool
	reads    bool
	mangle   bool
	onRead   func(root [32]byte)
	doubts   int
	looks    int
	readErr  error
	silent   map[[32]byte]bool
}

func newHouses(v1 *mockStorage, accounts ...string) *houses {
	h := &houses{v1: v1, accounts: map[string]map[[32]byte][]byte{}, served: map[[32]byte]string{}, mine: accounts[0], gone: map[[32]byte]bool{}}
	for _, a := range accounts {
		h.accounts[a] = map[[32]byte][]byte{}
	}
	return h
}

func (h *houses) Upload(_ context.Context, ct []byte) ([32]byte, error) {
	if h.noPut != nil && (h.failAt == 0 || h.uploads+1 >= h.failAt) {
		return [32]byte{}, h.noPut
	}
	h.uploads++
	if h.uploads == h.failAt {
		return [32]byte{}, errors.New("0g-storage upload: connection reset")
	}
	root := sha256.Sum256(ct)
	if h.mangle {
		root[0]++
	}
	h.accounts[h.mine][root] = bytes.Clone(ct)
	h.served[root] = h.mine
	return root, nil
}

func (h *houses) Download(ctx context.Context, root [32]byte, at dataplane.Location) ([]byte, error) {
	if h.onRead != nil {
		h.onRead(root)
	}
	if h.silent[root] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if h.readErr != nil {
		return nil, h.readErr
	}
	if h.gone[root] {
		return nil, fmt.Errorf("attempt 10: %w", transfer.ErrNoSuchFile)
	}
	if !at.V2 {
		return h.v1.Download(ctx, root, at)
	}
	for _, account := range append([]string{h.mine}, h.others()...) {
		if ct, ok := h.accounts[account][root]; ok {
			h.served[root] = account
			return ct, nil
		}
	}
	return nil, fmt.Errorf("0x%x: %w", root[:4], transfer.ErrNoSuchFile)
}

func (h *houses) others() []string {
	out := []string{}
	for a := range h.accounts {
		if a != h.mine {
			out = append(out, a)
		}
	}
	return out
}

func (h *houses) Account() string { return h.mine }

func (h *houses) Served(hash [32]byte) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.served[hash]
	return a, ok
}

func (h *houses) Holds(ctx context.Context, hash [32]byte) (bool, error) {
	if a, ok := h.Served(hash); ok {
		return a == h.mine, nil
	}
	return h.Look(ctx, hash)
}

func (h *houses) Look(_ context.Context, hash [32]byte) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked++
	if h.refuse != nil {
		h.Forget()
		return false, h.refuse
	}
	_, ok := h.accounts[h.mine][hash]
	if ok {
		h.served[hash] = h.mine
	}
	return ok, nil
}

func (h *houses) Forget() {
	h.doubts++
	for hash, a := range h.served {
		if a == h.mine {
			delete(h.served, hash)
		}
	}
}

func (h *houses) Lost(hash [32]byte) { delete(h.served, hash) }

func (h *houses) Doubts() int { return h.doubts }

type taken struct {
	chain     *mockChain
	commits   []Commit
	fail      error
	next      []error
	room      Room
	asked     int
	askedLast bool
	standing  Standing
	askFail   error
	over      int
	word      LastWord
	left      string
	during    func()
}

func (c *taken) NoMore(_ context.Context, _ *big.Int, word LastWord, left string) error {
	c.over++
	c.word, c.left = word, left
	return c.askFail
}

func (c *taken) Ask(_ context.Context, _ *big.Int, last bool, left string) (Standing, error) {
	c.asked++
	c.left = left
	c.askedLast = last
	return c.standing, c.askFail
}

func (c *taken) Commit(ctx context.Context, commit Commit) (Room, error) {
	c.commits = append(c.commits, commit)
	if c.during != nil {
		c.during()
	}
	fail := c.fail
	if len(c.next) > 0 {
		fail, c.next = c.next[0], c.next[1:]
	}
	if fail != nil {
		return c.room, fail
	}
	updates := c.chain.updateCount
	_, err := c.chain.Update(ctx, commit.AgentID, commit.Entries, commit.SealedKeys, nil)
	c.chain.updateCount = updates
	return c.room, err
}

func (h *uploadHarness) nextBoot(t *testing.T, storage StorageClient, home Home) *Uploader {
	t.Helper()
	agent := state.New()
	for _, e := range h.chain.entries {
		role := roleOf(e.DataDescription)
		if pt, ok := h.adapter.evo[role]; ok {
			agent.SeedChainSnapshot(role, sha256Hex(pt), "0x"+hex.EncodeToString(e.DataHash[:]))
		}
	}
	h.state = agent
	h.up = newWith(h.adapter, agent, h.chain, storage, big.NewInt(42), h.up.agentSealPriv, h.up.agentSealPub, "https://indexer.example")
	if home != nil {
		h.up.home, h.up.storageTag, h.up.indexerURL = home, dataplane.StorageV2, testRelayer
		h.up.untold = home.(*houses).reads
		h.up.former.storage = home.(*houses).v1
	}
	return h.up
}

var twoRoles = []framework.RoleSpec{
	{Name: "APPEND_SYSTEM.md", Shape: framework.Leaf},
	{Name: "skills/", Shape: framework.DirectoryManifest},
}

func onV1(t *testing.T) *uploadHarness {
	t.Helper()
	h := newHarness(t, twoRoles)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1")})
	apply(t, h)
	return h
}

func apply(t *testing.T, h *uploadHarness) {
	t.Helper()
	if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

func away(t *testing.T, h *uploadHarness) bool {
	t.Helper()
	why, err := h.up.Behind(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return why != ""
}

func (h *uploadHarness) skillsIn(t *testing.T, hs *houses, account string) *manifest.Manifest {
	t.Helper()
	e := h.findRoleOnChain(t, "skills/")
	key, err := dataplane.UnsealDataKey(h.chain.keys[e.DataHash], h.up.agentSealPriv)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := dataplane.Decrypt(hs.accounts[account][e.DataHash], key)
	if err != nil {
		t.Fatalf("the manifest is not in %s: %v", account, err)
	}
	m, err := manifest.Unmarshal(pt)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range m.Entries {
		raw, _ := hex.DecodeString(trim0x(c.StoragePtr.RootHash))
		pt, err := dataplane.Decrypt(hs.accounts[account][[32]byte(raw)], key)
		if err != nil {
			t.Fatalf("%s is not in %s: %v", c.Path, account, err)
		}
		if manifest.HashHex(pt) != c.ContentHash {
			t.Fatalf("%s holds something else", c.Path)
		}
	}
	return m
}

func TestMove_FromV1WritesEverythingAnewOnce(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	if !away(t, h) {
		t.Fatal("data on v1 does not count as away")
	}
	updates := h.chain.updateCount
	apply(t, h)
	if h.chain.updateCount != updates+1 {
		t.Fatalf("%d updates, want one", h.chain.updateCount-updates)
	}
	for role, p := range pointersOnChain(t, h) {
		if !strings.Contains(p, `"storage":"0g-storage-v2"`) || !strings.Contains(p, testRelayer) {
			t.Fatalf("%s still points at %s", role, p)
		}
	}
	if m := h.skillsIn(t, hs, "mine"); len(m.Entries) != 2 {
		t.Fatalf("%d skills moved, want 2", len(m.Entries))
	}
	if hs.uploads != 4 {
		t.Fatalf("%d uploads, want the persona, two files and their manifest", hs.uploads)
	}
	if away(t, h) {
		t.Fatal("still away after the move")
	}
	apply(t, h)
	if hs.uploads != 4 || h.chain.updateCount != updates+1 {
		t.Fatalf("a second pass uploaded or sent again: %d uploads, %d updates", hs.uploads, h.chain.updateCount-updates)
	}
}

func ofAnotherAccount(t *testing.T) (*uploadHarness, *houses, *taken) {
	t.Helper()
	h := onV1(t)
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.mine, hs.served, hs.uploads, hs.reads = "mine", map[[32]byte]string{}, 0, true
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	return h, hs, c
}

func TestMove_FromAnotherAccountCopiesAndLeavesTheChainAlone(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	if !away(t, h) {
		t.Fatal("data in another account does not count")
	}
	before := append([]chain.IntelligentData{}, h.chain.entries...)
	apply(t, h)
	if hs.uploads != 4 || len(c.commits) != 1 {
		t.Fatalf("%d copies, %d commits", hs.uploads, len(c.commits))
	}
	got := c.commits[0]
	for i, e := range before {
		if h.chain.entries[i] != e || got.Entries[i] != e || got.Base[i] != e {
			t.Fatalf("entry %d changed", i)
		}
	}
	for _, f := range got.Files {
		if f.Account != "mine" {
			t.Fatalf("the list still names %+v", f)
		}
	}
	if len(got.Files) != 4 {
		t.Fatalf("files %+v", got.Files)
	}
	h.skillsIn(t, hs, "mine")
	if away(t, h) {
		t.Fatal("still something to do")
	}
	apply(t, h)
	if hs.uploads != 4 || len(c.commits) != 1 {
		t.Fatalf("a second pass copied or committed again: %d, %d", hs.uploads, len(c.commits))
	}
}

func TestBehind_AFileElsewhereIsSaidToBe(t *testing.T) {
	h, _, _ := ofAnotherAccount(t)
	h.up.untold = false
	if why, err := h.up.Behind(context.Background()); err != nil || why != "APPEND_SYSTEM.md is not in the agent's own storage account" {
		t.Fatalf("Behind = %q, %v", why, err)
	}
}

func TestMove_ACopyCutOffIsFinishedByTheNext(t *testing.T) {
	for at := 1; at <= 4; at++ {
		h, hs, c := ofAnotherAccount(t)
		hs.failAt = at
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || len(c.commits) != 0 {
			t.Fatalf("cut off at upload %d: %v, %d commits", at, err, len(c.commits))
		}
		hs.served = map[[32]byte]string{}
		h.nextBoot(t, hs, hs)
		h.up.SetCommitter(c)
		if !away(t, h) {
			t.Fatalf("cut off at upload %d: nothing left to do", at)
		}
		apply(t, h)
		h.skillsIn(t, hs, "mine")
		if len(c.commits) != 1 || storedIn(hs, "mine") != storedIn(hs, "source") || away(t, h) {
			t.Fatalf("cut off at upload %d: %d commits, %d of %d bytes", at, len(c.commits), storedIn(hs, "mine"), storedIn(hs, "source"))
		}
	}
}

func TestMove_ACopyUnderAnotherHashIsNoneAndTheRoleIsWrittenAnew(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	before := append([]chain.IntelligentData{}, h.chain.entries...)
	hs.mangle = true
	apply(t, h)
	if len(c.commits) != 1 || h.chain.entries[0] == before[0] || h.chain.entries[1] == before[1] || len(c.commits[0].Files) != 4 {
		t.Fatalf("commits %+v", c.commits)
	}
	if len(c.commits[0].Loose) != 2 {
		t.Fatalf("the two copies nobody names are not told: %+v", c.commits[0].Loose)
	}
	h.skillsIn(t, hs, "mine")
	if away(t, h) || len(h.up.loose) != 0 {
		t.Fatalf("still something to do, or %d loose files", len(h.up.loose))
	}
}

func TestMove_TheListIsHandedInUntilItIsTaken(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	c.fail = errors.New("attestor down")
	if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
		t.Fatal("no error")
	}
	if why, err := h.up.Behind(context.Background()); err != nil || !strings.Contains(why, "the attestor has no list") {
		t.Fatalf("Behind = %q, %v", why, err)
	}
	c.fail = nil
	apply(t, h)
	if hs.uploads != 4 || len(c.commits) != 2 || away(t, h) {
		t.Fatalf("%d copies, %d commits", hs.uploads, len(c.commits))
	}
	hs.uploads, hs.served = 0, map[[32]byte]string{}
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(c)
	if !away(t, h) {
		t.Fatal("a boot that was given keys of other accounts does not say that it needs none")
	}
	apply(t, h)
	if hs.uploads != 0 || len(c.commits) != 3 || away(t, h) {
		t.Fatalf("%d copies, %d commits", hs.uploads, len(c.commits))
	}
}

func TestMove_TheListAloneLeavesTheChainAsItIs(t *testing.T) {
	h, _, c := ofAnotherAccount(t)
	slices.Reverse(h.chain.entries)
	apply(t, h)
	if len(c.commits) != 1 || len(c.commits[0].Entries) != 2 {
		t.Fatalf("%+v", c.commits)
	}
	for i, e := range c.commits[0].Entries {
		if e.DataHash != c.commits[0].Base[i].DataHash {
			t.Fatalf("entry %d is another one than on chain: the attestor would pay for a new order", i)
		}
	}
}

func TestMove_AChangeGoesAlong(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a2"), "b.md": []byte("b1")})
	apply(t, h)
	if len(c.commits) != 1 || len(c.commits[0].Files) != 4 || hs.uploads != 4 {
		t.Fatalf("%d commits, %d uploads", len(c.commits), hs.uploads)
	}
	if got := h.skillsIn(t, hs, "mine").EntryByPath("a.md").ContentHash; got != manifest.HashHex([]byte("a2")) {
		t.Fatal("the change is not in it")
	}
}

func TestMove_OnlyWhatIsElsewhere(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine", "source")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.uploads, hs.served = 0, map[[32]byte]string{}
	h.nextBoot(t, hs, hs)
	persona := h.findRoleOnChain(t, "APPEND_SYSTEM.md")
	hs.accounts["source"][persona.DataHash] = hs.accounts["mine"][persona.DataHash]
	delete(hs.accounts["mine"], persona.DataHash)
	apply(t, h)
	if hs.uploads != 1 || h.findRoleOnChain(t, "APPEND_SYSTEM.md") != persona || away(t, h) {
		t.Fatalf("%d uploads", hs.uploads)
	}
}

func TestMove_CarriesAnEntryOverItsSizeLimit(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	m, err := manifest.Unmarshal(h.adapter.evo["skills/"])
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Entries {
		if m.Entries[i].Path == "b.md" {
			m.Entries[i] = manifest.Held("b.md", manifest.EntryFile)
		}
	}
	held, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	h.stubLeafRole("skills/", held)
	delete(h.adapter.entries["skills/"], "b.md")
	h.nextBoot(t, hs, hs)
	p, err := h.up.PlanCommit(context.Background(), h.plaintexts(), nil)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, h)
	if got := storedIn(hs, "mine"); got != p.Bytes {
		t.Fatalf("stored %d bytes, planned %d", got, p.Bytes)
	}
	got := h.skillsIn(t, hs, "mine").EntryByPath("b.md")
	if got == nil || got.ContentHash != manifest.HashHex([]byte("b1")) {
		t.Fatalf("the committed version did not move along: %+v", got)
	}
	if away(t, h) {
		t.Fatal("still away")
	}
}

func TestMove_ARetryUploadsOnlyWhatIsMissing(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	hs.failAt = 3
	if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
		t.Fatal("no error")
	}
	apply(t, h)
	if hs.uploads != 5 {
		t.Fatalf("%d uploads, want four and the failed one", hs.uploads)
	}
	h.skillsIn(t, hs, "mine")
}

func TestMove_AnEmptyDirectoryMovesToo(t *testing.T) {
	h := newHarness(t, twoRoles)
	h.adapter.defaults["skills/"] = []byte("one skill to begin with")
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	h.stubManifestRole(t, "skills/", map[string][]byte{})
	apply(t, h)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	if m := h.skillsIn(t, hs, "mine"); len(m.Entries) != 0 || away(t, h) {
		t.Fatalf("%d entries, still away: %v", len(m.Entries), away(t, h))
	}
}

func TestMove_DefaultsAreDroppedNotMoved(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.adapter.defaults["APPEND_SYSTEM.md"] = []byte("persona")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	if len(h.chain.entries) != 1 || hs.uploads != 3 || away(t, h) {
		t.Fatalf("%d entries, %d uploads", len(h.chain.entries), hs.uploads)
	}
}

func storedIn(hs *houses, account string) int64 {
	var total int64
	for _, ct := range hs.accounts[account] {
		total += int64(len(ct))
	}
	return total
}

func TestApply_MoreThanTheCardPaysForIsNotUploaded(t *testing.T) {
	var refused *dataplane.Refused
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	p, err := h.up.PlanCommit(context.Background(), h.plaintexts(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h.up.room = Room{Held: 1000, Max: 1000 + p.Bytes - 1}
	apply(t, h)
	if h.up.Stays() != "storage refused: full" || hs.uploads != 0 || len(c.commits) != 0 {
		t.Fatalf("stays %q, %d uploads, %d commits", h.up.Stays(), hs.uploads, len(c.commits))
	}
	h.up.room.Max++
	c.room = Room{Held: 2000, Max: 2100}
	apply(t, h)
	if h.up.Stays() != "" {
		t.Fatalf("stays %q", h.up.Stays())
	}
	if got := storedIn(hs, "mine"); got != p.Bytes || h.up.room != c.room {
		t.Fatalf("stored %d bytes, planned %d, room %+v", got, p.Bytes, h.up.room)
	}
	hs.uploads = 0
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": bytes.Repeat([]byte("b"), 90)})
	if err = h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || hs.uploads != 0 {
		t.Fatalf("err = %v, %d uploads", err, hs.uploads)
	}
	before := storedIn(hs, "mine")
	h.up.room.Max = 10000
	if p, err = h.up.PlanCommit(context.Background(), h.plaintexts(), nil); err != nil {
		t.Fatal(err)
	}
	apply(t, h)
	if got := storedIn(hs, "mine") - before; got != p.Bytes || hs.uploads != 2 {
		t.Fatalf("stored %d bytes more in %d uploads, planned %d", got, hs.uploads, p.Bytes)
	}
}

func TestApply_AFullAccountStillTakesWhatAddsNothing(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain, room: Room{Held: 500, Max: 400}}
	h.up.SetCommitter(c)
	apply(t, h)
	h.adapter.defaults["APPEND_SYSTEM.md"] = []byte("persona")
	apply(t, h)
	if len(c.commits) != 2 || len(h.chain.entries) != 1 {
		t.Fatalf("%d commits, %d entries", len(c.commits), len(h.chain.entries))
	}
}

func TestMove_CopiesCountAgainstTheCard(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	all := storedIn(hs, "source")
	h.up.room = Room{Max: all - 1}
	var refused *dataplane.Refused
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || hs.uploads != 0 {
		t.Fatalf("err = %v, %d uploads", err, hs.uploads)
	}
	h.up.room = Room{Max: all}
	apply(t, h)
	if len(c.commits) != 1 || storedIn(hs, "mine") != all {
		t.Fatalf("%d commits, %d of %d bytes", len(c.commits), storedIn(hs, "mine"), all)
	}
}

func TestApply_SaysWhatItHandsInBeforeItDoes(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	var said []map[string]Version
	at := 0
	h.up.OnHandIn(func(changes map[string]Version) {
		at = len(c.commits)
		said = append(said, changes)
	})
	for _, fail := range []error{&Answered{Err: errors.New("no")}, errors.New("no token"), ErrUnsettled} {
		c.fail = fail
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
			t.Fatal("no error")
		}
		if len(c.commits) != at+1 {
			t.Fatalf("after %v: said at %d of %d commits", fail, at, len(c.commits))
		}
	}
	for i, m := range said {
		for role, content := range map[string]string{"APPEND_SYSTEM.md": sha256Hex([]byte("persona")), "skills/": sha256Hex(h.adapter.evo["skills/"])} {
			if want := (Version{Data: rootHexOf(*findChainEntry(c.commits[i].Entries, role)), Content: content}); len(m) != 2 || m[role] != want {
				t.Fatalf("said %v, want %v of %s", m, want, role)
			}
		}
	}
	c.fail = nil
	apply(t, h)
	h.adapter.defaults["APPEND_SYSTEM.md"] = []byte("persona")
	apply(t, h)
	if m := said[len(said)-1]; len(m) != 1 || m["APPEND_SYSTEM.md"] != (Version{Content: sha256Hex([]byte("persona"))}) {
		t.Fatalf("a role that leaves the chain: said %v", m)
	}
}

type deafChain struct {
	*mockChain
	fail error
}

func (c deafChain) Update(context.Context, *big.Int, []chain.IntelligentData, [][]byte, []byte) (common.Hash, error) {
	return common.Hash{}, c.fail
}

func TestApply_ATransactionIsWrittenDownBeforeItIsSent(t *testing.T) {
	fail := fmt.Errorf("no receipt: %w", chain.ErrMayLand)
	h := newHarness(t, twoRoles)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1")})
	h.up.chain = deafChain{h.chain, fail}
	said := 0
	h.up.OnHandIn(func(map[string]Version) { said++ })
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, fail) || said != 1 {
		t.Fatalf("err = %v, written down %d times", err, said)
	}
}

func TestApply_KeepsOnlyTheManifestsOnChain(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	reads := 0
	for i := range 4 {
		h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a" + strings.Repeat("x", i)), "b.md": []byte("b1")})
		apply(t, h)
		if i == 0 {
			reads = h.storage.downloadCount
		}
	}
	if len(h.up.manifests) != 1 || h.up.manifests[h.findRoleOnChain(t, "skills/").DataHash] == nil {
		t.Fatalf("%d manifests kept", len(h.up.manifests))
	}
	if h.storage.downloadCount != reads || len(c.commits) != 4 {
		t.Fatalf("a manifest this container wrote was read again")
	}
}

func TestHandInLast(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	apply(t, h)
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || len(c.commits) != 1 {
		t.Fatalf("nothing changed: %v, %d commits", err, len(c.commits))
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || len(c.commits) != 2 || !c.commits[1].Last || c.commits[0].Last {
		t.Fatalf("%v, commits %+v", err, c.commits)
	}
}

func TestMove_ARefusalStopsTheCommitAndNamesItsReason(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.uploads, hs.served = 0, map[[32]byte]string{}
	h.nextBoot(t, hs, hs)
	hs.refuse = &dataplane.Refused{Reason: "sponsor_cap"}
	updates := h.chain.updateCount
	err := h.up.Apply(context.Background(), h.plaintexts())
	var refused *dataplane.Refused
	if !errors.As(err, &refused) || refused.Reason != "sponsor_cap" || hs.uploads != 0 || h.chain.updateCount != updates {
		t.Fatalf("err = %v, %d uploads", err, hs.uploads)
	}
	if _, err := h.up.Behind(context.Background()); !errors.As(err, &refused) {
		t.Fatalf("Behind = %v", err)
	}
}

func upstreamOnV1(t *testing.T) *uploadHarness {
	t.Helper()
	h := onV1(t)
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0x" + strings.Repeat("ab", 32), Merge: "m1", Deferred: 2}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestMove_TheUpstreamRecordKeepsWhatItNames(t *testing.T) {
	h := upstreamOnV1(t)
	before := h.findRoleOnChain(t, UpstreamRole)
	key := bytes.Clone(h.chain.keys[before.DataHash])
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	after := h.findRoleOnChain(t, UpstreamRole)
	named := func(e chain.IntelligentData) string {
		var d struct {
			Upstream json.RawMessage `json:"upstream"`
		}
		if err := json.Unmarshal([]byte(e.DataDescription), &d); err != nil {
			t.Fatal(err)
		}
		return string(d.Upstream)
	}
	if after.DataHash == before.DataHash || named(after) != named(before) || named(after) == "" {
		t.Fatalf("the record names %s, before %s", named(after), named(before))
	}
	if !bytes.Equal(h.chain.keys[after.DataHash], key) {
		t.Fatal("the record's key changed")
	}
	if got := decryptIn(t, h, hs, after); string(got) != `{"v":1}` {
		t.Fatalf("the record holds %q", got)
	}
	if away(t, h) {
		t.Fatal("still away")
	}
}

func decryptIn(t *testing.T, h *uploadHarness, hs *houses, e chain.IntelligentData) []byte {
	t.Helper()
	key, err := dataplane.UnsealDataKey(h.chain.keys[e.DataHash], h.up.agentSealPriv)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := dataplane.Decrypt(hs.accounts[hs.mine][e.DataHash], key)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

func TestMove_ALostUpstreamRecordHoldsNothingUp(t *testing.T) {
	h := upstreamOnV1(t)
	before := h.findRoleOnChain(t, UpstreamRole)
	hs := newHouses(h.storage, "mine")
	hs.gone[before.DataHash] = true
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	apply(t, h)
	if h.findRoleOnChain(t, UpstreamRole) != before {
		t.Fatal("the record's entry changed")
	}
	h.skillsIn(t, hs, "mine")
	if away(t, h) {
		t.Fatal("asked for again and again")
	}
	if len(c.commits) != 1 || len(c.commits[0].Files) != 4 {
		t.Fatalf("commits %+v", c.commits)
	}
}

func TestMove_AnUpstreamRecordNobodyCanReadOnV2IsLeftOut(t *testing.T) {
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	record := h.findRoleOnChain(t, UpstreamRole)
	hs.mine, hs.served, hs.reads = "mine", map[[32]byte]string{}, true
	hs.gone[record.DataHash] = true
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	apply(t, h)
	if len(c.commits) != 1 || len(c.commits[0].Base) != 3 || len(c.commits[0].Entries) != 2 || findChainEntry(h.chain.entries, UpstreamRole) != nil {
		t.Fatalf("commits %+v", c.commits)
	}
	if away(t, h) {
		t.Fatal("still something to do")
	}
}

func TestMove_AStopWhileTheUpstreamRecordIsReadDropsNothing(t *testing.T) {
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	record := h.findRoleOnChain(t, UpstreamRole)
	hs.mine, hs.served, hs.reads = "mine", map[[32]byte]string{}, true
	hs.gone[record.DataHash] = true
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	ctx, stop := context.WithCancel(context.Background())
	hs.onRead = func(root [32]byte) {
		if root == record.DataHash {
			stop()
		}
	}
	if err := h.up.Apply(ctx, h.plaintexts()); err == nil || len(c.commits) != 0 {
		t.Fatalf("err = %v, %d commits", err, len(c.commits))
	}
	if h.findRoleOnChain(t, UpstreamRole) != record {
		t.Fatal("the record changed")
	}
}

func TestMove_ARetryDoesNotUploadTheUpstreamRecordAgain(t *testing.T) {
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain, fail: ErrUnsettled}
	h.up.SetCommitter(c)
	for range 2 {
		if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, ErrUnsettled) {
			t.Fatalf("err = %v", err)
		}
	}
	if hs.uploads != 5 || !entriesEqual(c.commits[0].Entries, c.commits[1].Entries) {
		t.Fatalf("%d uploads, want five", hs.uploads)
	}
}

func asSet(files []File) map[File]bool {
	out := map[File]bool{}
	for _, f := range files {
		out[f] = true
	}
	return out
}

func TestCommit_NamesBaseEntriesKeysAndFiles(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	base := append([]chain.IntelligentData{}, h.chain.entries...)
	updates := h.chain.updateCount
	apply(t, h)
	if len(c.commits) != 1 || h.chain.updateCount != updates {
		t.Fatalf("%d commits through the attestor, %d updates by the agent itself", len(c.commits), h.chain.updateCount-updates)
	}
	got := c.commits[0]
	if got.AgentID.Int64() != 42 || len(got.Base) != len(base) || got.Base[0] != base[0] || got.Base[1] != base[1] {
		t.Fatalf("agent %v, base %+v", got.AgentID, got.Base)
	}
	if len(got.Entries) != 2 || len(got.SealedKeys) != 2 || got.Entries[0] != h.chain.entries[0] || got.Entries[1] != h.chain.entries[1] {
		t.Fatalf("entries %+v", got.Entries)
	}
	want := map[File]bool{}
	for hash, ct := range hs.accounts["mine"] {
		want[File{Account: "mine", Hash: "0x" + hex.EncodeToString(hash[:]), Size: len(ct)}] = true
	}
	if set := asSet(got.Files); len(got.Files) != 4 || len(set) != 4 || !mapsEqual(set, want) {
		t.Fatalf("files %+v, want %+v", got.Files, want)
	}
}

func mapsEqual(a, b map[File]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func TestCommit_NamesTheFilesOfRolesThatDidNotChange(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.served = map[[32]byte]string{}
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if len(c.commits) != 1 || len(c.commits[0].Files) != 4 {
		t.Fatalf("commits %+v", c.commits)
	}
	persona := h.findRoleOnChain(t, "APPEND_SYSTEM.md").DataHash
	for _, f := range c.commits[0].Files {
		if f.Account != "mine" || f.Size == 0 {
			t.Fatalf("file %+v", f)
		}
	}
	if !asSet(c.commits[0].Files)[File{Account: "mine", Hash: "0x" + hex.EncodeToString(persona[:]), Size: len(hs.accounts["mine"][persona])}] {
		t.Fatal("the new persona is not among the files")
	}
}

func TestCommit_ARoleThatCouldNotBeReadComesAlong(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	plaintexts := h.plaintexts()
	delete(plaintexts, "skills/")
	if err := h.up.Apply(context.Background(), plaintexts); err != nil {
		t.Fatal(err)
	}
	if len(c.commits) != 1 || len(c.commits[0].Files) != 4 {
		t.Fatalf("commits %+v", c.commits)
	}
	hs.served = map[[32]byte]string{}
	skills := h.findRoleOnChain(t, "skills/").DataHash
	hs.gone[skills] = true
	delete(hs.accounts["mine"], skills)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	plaintexts = h.plaintexts()
	delete(plaintexts, "skills/")
	if err := h.up.Apply(context.Background(), plaintexts); err == nil || !strings.Contains(err.Error(), "copy skills/") || len(c.commits) != 1 {
		t.Fatalf("err = %v, want the file nobody has", err)
	}
}

func TestCommit_NamesAFileOnceThoughTwoEntriesHoldIt(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("same"), "b.md": []byte("same")})
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	apply(t, h)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("same"), "b.md": []byte("same"), "c.md": []byte("same")})
	apply(t, h)
	files := c.commits[1].Files
	if len(asSet(files)) != len(files) {
		t.Fatalf("a file twice in %+v", files)
	}
	m := h.skillsIn(t, hs, "mine")
	if m.EntryByPath("c.md").StoragePtr != m.EntryByPath("a.md").StoragePtr {
		t.Fatal("the test needs two entries in one file")
	}
}

func TestCommit_NamesNoFileThatIsNowhere(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.accounts["mine"], hs.served = map[[32]byte][]byte{}, map[[32]byte]string{}
	if files, _, err := h.up.filesOf(context.Background(), h.chain.entries, [][]byte{{1}, {2}}); err == nil {
		t.Fatalf("files %+v", files)
	}
}

func TestCommit_AnAnswerWithoutRoomChangesNone(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(&taken{chain: h.chain})
	h.up.room = Room{Held: 1, Max: 100_000}
	apply(t, h)
	if h.up.room != (Room{Held: 1, Max: 100_000}) {
		t.Fatalf("room %+v", h.up.room)
	}
}

func TestCommit_WithoutV2NamesNoFiles(t *testing.T) {
	h := onV1(t)
	h.nextBoot(t, h.storage, nil)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if len(c.commits) != 1 || c.commits[0].Files == nil || len(c.commits[0].Files) != 0 {
		t.Fatalf("commits %+v", c.commits)
	}
}

func TestCommit_WhatTheAttestorSaysReachesTheCaller(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain, fail: &Later{Why: "commit_pace"}}
	h.up.SetCommitter(c)
	err := h.up.Apply(context.Background(), h.plaintexts())
	var later *Later
	if !errors.As(err, &later) {
		t.Fatalf("err = %v", err)
	}
	c.fail = ErrUnsettled
	if err = h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("err = %v", err)
	}
	if hs.uploads != 4 {
		t.Fatalf("%d uploads; the retry uploaded again", hs.uploads)
	}
	a, b := c.commits[0], c.commits[1]
	if a.Entries[0] != b.Entries[0] || a.Entries[1] != b.Entries[1] || len(a.Files) != len(b.Files) || a.Files[3] != b.Files[3] ||
		!bytes.Equal(a.SealedKeys[1], b.SealedKeys[1]) {
		t.Fatal("the same content makes another commit")
	}
}

func TestPlanCommit_CountsAMove(t *testing.T) {
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "mine")
	fc := &fundsChain{mockChain: h.chain, balance: big.NewInt(0), price: big.NewInt(1)}
	h.nextBoot(t, hs, hs)
	h.up.chain = fc
	p, err := h.up.PlanCommit(context.Background(), h.plaintexts(), nil)
	if err != nil || !p.Send || p.Uploads != 5 || p.Entries != 3 {
		t.Fatalf("plan %+v, %v", p, err)
	}
	f, err := h.up.CommitFunds(context.Background(), p)
	if err != nil || f.Need.Int64() != UpdateGasFor(3) {
		t.Fatalf("need %v, %v; want the update's gas", f.Need, err)
	}
	h.up.SetCommitter(&taken{chain: h.chain})
	if f, err = h.up.CommitFunds(context.Background(), p); err != nil || f.Need.Sign() != 0 {
		t.Fatalf("need %v, %v; want none when the attestor sends", f.Need, err)
	}
	if hs.uploads != 0 {
		t.Fatal("planning uploaded")
	}
	apply(t, h)
	if p, err = h.up.PlanCommit(context.Background(), h.plaintexts(), nil); err != nil || p.Send || p.Uploads != 0 {
		t.Fatalf("after the move: plan %+v, %v", p, err)
	}
}

func TestFundsFor_ACommitThroughTheAttestorNeedsNoGas(t *testing.T) {
	h := newHarness(t, twoRoles)
	fc := &fundsChain{mockChain: h.chain, balance: big.NewInt(0), price: big.NewInt(1)}
	h.with(t, h.storage, fc)
	h.up.SetCommitter(&taken{chain: h.chain, fail: errors.New("HTTP 500")})
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	err := h.up.Apply(context.Background(), h.plaintexts())
	if err == nil {
		t.Fatal("no error")
	}
	f, ferr := h.up.FundsFor(context.Background(), err)
	if ferr != nil || f.Need.Sign() != 0 || f.Short() {
		t.Fatalf("need %v, %v", f.Need, ferr)
	}
}

func TestApply_AnOwnVersionThatComesBackIsReplacedAgain(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	mine := append([]chain.IntelligentData{}, h.chain.entries...)
	keys := map[[32]byte][]byte{}
	for k, v := range h.chain.keys {
		keys[k] = v
	}

	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if away(t, h) {
		t.Fatal("behind right after its own commit")
	}
	hs.uploads = 0
	h.chain.entries, h.chain.keys = mine, keys
	if _, err := h.up.Behind(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := h.state.ChainEntry("APPEND_SYSTEM.md").ContentHash; got != sha256Hex([]byte("persona")) {
		t.Fatalf("the next look at the disk does not see that the chain has the older persona: %s", got)
	}
	apply(t, h)
	if got := decryptIn(t, h, hs, h.findRoleOnChain(t, "APPEND_SYSTEM.md")); string(got) != "persona 2" || hs.uploads != 0 || away(t, h) {
		t.Fatalf("on chain %q after %d uploads", got, hs.uploads)
	}
}

func TestApply_AStaleReadLosesNoCommittedRole(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	stale, keys := append([]chain.IntelligentData{}, h.chain.entries...), h.chain.keys
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	h.chain.entries, h.chain.keys = stale, keys
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a2"), "b.md": []byte("b1")})
	apply(t, h)
	if got := decryptIn(t, h, hs, h.findRoleOnChain(t, "APPEND_SYSTEM.md")); string(got) != "persona 2" {
		t.Fatalf("the commit after a stale read puts %q back", got)
	}
}
