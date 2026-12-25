package uploader

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/manifest"
	"seal-verify/internal/state"
)

type onChainNow struct {
	entries []chain.IntelligentData
	keys    map[[32]byte][]byte
}

func nowOnChain(h *uploadHarness) onChainNow {
	v := onChainNow{entries: append([]chain.IntelligentData{}, h.chain.entries...), keys: map[[32]byte][]byte{}}
	for k, b := range h.chain.keys {
		v.keys[k] = b
	}
	return v
}

func (v onChainNow) serve(h *uploadHarness) {
	h.chain.entries = append([]chain.IntelligentData{}, v.entries...)
	h.chain.keys = map[[32]byte][]byte{}
	for k, b := range v.keys {
		h.chain.keys[k] = b
	}
}

func moved(t *testing.T) (*uploadHarness, *houses, *taken) {
	t.Helper()
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	apply(t, h)
	hs.uploads, c.commits, c.asked = 0, nil, 0
	return h, hs, c
}

func (h *uploadHarness) persona(t *testing.T, hs *houses) string {
	t.Helper()
	return string(decryptIn(t, h, hs, h.findRoleOnChain(t, "APPEND_SYSTEM.md")))
}

func unsettled() error { return fmt.Errorf("%w: no answer", ErrUnsettled) }

func TestForeign_WhatAnotherContainerWroteStaysWhileThisOneChangedNothing(t *testing.T) {
	for _, v2 := range []bool{true, false} {
		t.Run(fmt.Sprintf("v2=%v", v2), func(t *testing.T) {
			h := onV1(t)
			hs := newHouses(h.storage, "mine")
			boot := func() {
				if v2 {
					h.nextBoot(t, hs, hs)
				} else {
					h.nextBoot(t, h.storage, nil)
				}
			}
			boot()
			apply(t, h)
			older := nowOnChain(h)
			h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
			h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1"), "c.md": []byte("c1")})
			apply(t, h)
			newest := nowOnChain(h)

			older.serve(h)
			h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
			h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1")})
			boot()
			newest.serve(h)
			updates := h.chain.updateCount
			if away(t, h) {
				t.Fatal("a version of another container counts as one to replace")
			}
			apply(t, h)
			if h.chain.updateCount != updates {
				t.Fatal("it was replaced")
			}
			h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
			apply(t, h)
			if h.findRoleOnChain(t, "skills/") != *findChainEntry(newest.entries, "skills/") || h.chain.updateCount != updates+1 {
				t.Fatal("the change of one role took the other one's newer version along")
			}
			h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1")})
			apply(t, h)
			if h.findRoleOnChain(t, "skills/") == *findChainEntry(newest.entries, "skills/") {
				t.Fatal("a change of the role itself is not saved")
			}
		})
	}
}

func TestForeign_ARoleThatIsEmptyHereIsNotDropped(t *testing.T) {
	h, hs, _ := moved(t)
	newest := nowOnChain(h)
	h.chain.entries = h.chain.entries[1:]
	h.adapter.evo["APPEND_SYSTEM.md"] = h.adapter.Defaults("APPEND_SYSTEM.md")
	h.nextBoot(t, hs, hs)
	h.state.SeedChainSnapshot("APPEND_SYSTEM.md", sha256Hex(h.adapter.Defaults("APPEND_SYSTEM.md")), "")
	newest.serve(h)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a2")})
	apply(t, h)
	if h.persona(t, hs) != "persona" {
		t.Fatal("gone")
	}
}

func TestForeign_TwoContainersDoNotAnswerEachOther(t *testing.T) {
	h := onV1(t)
	a := h.nextBoot(t, h.storage, nil)
	b := newWith(h.adapter, state.New(), h.chain, h.storage, a.tokenID, a.agentSealPriv, a.agentSealPub, "https://indexer.example")
	for _, e := range h.chain.entries {
		role := roleOf(e.DataDescription)
		b.agent.SeedChainSnapshot(role, h.state.ChainEntry(role).ContentHash, rootHexOf(e))
	}
	disks := map[*Uploader]map[string][]byte{
		a: {"APPEND_SYSTEM.md": []byte("persona A"), "skills/": h.adapter.evo["skills/"]},
		b: {"APPEND_SYSTEM.md": []byte("persona"), "skills/": h.adapter.evo["skills/"]},
	}
	before := h.chain.updateCount
	if err := a.Apply(context.Background(), disks[a]); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		for _, u := range []*Uploader{a, b} {
			why, err := u.Behind(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if why != "" {
				if err := u.Apply(context.Background(), disks[u]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if got := h.chain.updateCount - before; got != 1 {
		t.Fatalf("one edit made %d transactions", got)
	}
}

func TestOpen_IsSettledBeforeAnythingElseGoesUp(t *testing.T) {
	h, hs, c := moved(t)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	c.fail = unsettled()
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, ErrUnsettled) || !h.up.Unsettled() {
		t.Fatalf("err = %v, unsettled %v", err, h.up.Unsettled())
	}
	first, uploads, asked := c.commits[0], hs.uploads, c.asked
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
	for _, fail := range []error{unsettled(), errors.New("no token"), &Answered{Err: &Closed{Code: "not_the_current_boot"}}, &Answered{Err: errors.New("HTTP 401")}} {
		c.fail = fail
		if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, ErrUnsettled) || !h.up.Unsettled() {
			t.Fatalf("%v: err = %v, unsettled %v", fail, err, h.up.Unsettled())
		}
		if last := c.commits[len(c.commits)-1]; !entriesEqual(last.Entries, first.Entries) || len(last.Files) != len(first.Files) || !entriesEqual(last.Base, first.Base) {
			t.Fatalf("%v: another commit was handed in", fail)
		}
	}
	if why, err := h.up.Behind(context.Background()); err != nil || !strings.Contains(why, "handed in before") {
		t.Fatalf("Behind = %q, %v", why, err)
	}
	if hs.uploads != uploads || c.asked != asked {
		t.Fatalf("%d uploads and %d questions while the first commit is open", hs.uploads-uploads, c.asked-asked)
	}
	c.fail = nil
	n := len(c.commits)
	apply(t, h)
	if len(c.commits) != n+2 || !entriesEqual(c.commits[n].Entries, first.Entries) || !entriesEqual(c.commits[n+1].Base, first.Entries) || h.up.Unsettled() {
		t.Fatalf("%d commits", len(c.commits)-n)
	}
	if h.persona(t, hs) != "persona 3" {
		t.Fatalf("on chain %q", h.persona(t, hs))
	}
}

func TestOpen_OneThatCameToNothingMakesRoom(t *testing.T) {
	for _, c := range []struct {
		name  string
		over  error
		saved bool
	}{
		{"stale", ErrStale, true},
		{"never taken, and full by now", &dataplane.Refused{Reason: Full}, true},
		{"given up", errors.New("commit_failed"), false},
		{"never taken, and too soon now", &Later{After: time.Minute, Why: "commit_pace"}, false},
	} {
		h, hs, k := moved(t)
		undone := 0
		h.up.OnHandIn(func(map[string]string) func() { return func() { undone++ } })
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		k.fail = unsettled()
		_ = h.up.Apply(context.Background(), h.plaintexts())
		k.next = []error{&Answered{Err: c.over, Over: true}, nil}
		k.fail = nil
		err := h.up.Apply(context.Background(), h.plaintexts())
		if c.saved != (err == nil) || h.up.Unsettled() || errors.Is(err, ErrUnsettled) || undone != 1 || !c.saved && !errors.Is(err, c.over) {
			t.Fatalf("%s: err = %v, unsettled %v, taken back %d times", c.name, err, h.up.Unsettled(), undone)
		}
		if c.saved && (h.persona(t, hs) != "persona 2" || hs.uploads != 1) {
			t.Fatalf("%s: %q on chain after %d uploads", c.name, h.persona(t, hs), hs.uploads)
		}
	}
}

func TestOpen_AnEditTakenBackIsTakenBackOnChainToo(t *testing.T) {
	h, hs, c := moved(t)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("a secret"))
	c.fail = unsettled()
	_ = h.up.Apply(context.Background(), h.plaintexts())
	open := c.commits[0]
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	if h.state.UpdateCurrentSnapshot("APPEND_SYSTEM.md", sha256Hex([]byte("persona"))) {
		t.Fatal("the tick sees it by itself; the test proves nothing")
	}
	c.fail = nil
	if _, err := h.chain.Update(context.Background(), nil, open.Entries, open.SealedKeys, nil); err != nil {
		t.Fatal(err)
	}
	if !away(t, h) {
		t.Fatal("nothing to do")
	}
	apply(t, h)
	if h.persona(t, hs) != "persona" || away(t, h) {
		t.Fatalf("on chain %q", h.persona(t, hs))
	}
}

func TestOpen_AVersionThatLandedUnseenIsKnownAgain(t *testing.T) {
	h, _, _ := moved(t)
	landed := map[string]string{}
	h.up.OnLanded(func(role, onChain string) { landed[role] = onChain })
	h.up.SetCommitter(nil)
	h.up.chain = &blindChain{mockChain: h.chain}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, chain.ErrMayLand) || len(landed) != 0 {
		t.Fatalf("err = %v, recorded %v", err, landed)
	}
	h.up.chain = h.chain
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
	if away(t, h) {
		t.Fatal("behind")
	}
	if got := h.state.ChainEntry("APPEND_SYSTEM.md").ContentHash; got != sha256Hex([]byte("persona 2")) || landed["APPEND_SYSTEM.md"] != got {
		t.Fatalf("the chain counts as %s, recorded %v", got, landed)
	}
}

type blindChain struct{ *mockChain }

func (c *blindChain) Update(ctx context.Context, id *big.Int, entries []chain.IntelligentData, keys [][]byte, priv []byte) (common.Hash, error) {
	_, _ = c.mockChain.Update(ctx, id, entries, keys, priv)
	return common.Hash{}, fmt.Errorf("%w: wait mined: connection reset", chain.ErrMayLand)
}

func TestAsk_ComesBeforeAnyUpload(t *testing.T) {
	h, hs, c := moved(t)
	apply(t, h)
	if c.asked != 0 {
		t.Fatal("asked although nothing is to be handed in")
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	var closed *Closed
	var later *Later
	c.askFail = &Answered{Err: &Closed{Code: "commits_off", Text: "commits_off: m"}}
	for i := range 20 {
		h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte(fmt.Sprint(i))})
		if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &closed) || errors.Is(err, ErrUnsettled) {
			t.Fatalf("err = %v", err)
		}
	}
	c.askFail, c.standing = nil, Standing{Wait: 7 * time.Minute}
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &later) || later.After != 7*time.Minute || later.Why != "commit_pace" || !h.up.HeldBack() {
		t.Fatalf("err = %v, held back %v", err, h.up.HeldBack())
	}
	if hs.uploads != 0 || len(c.commits) != 0 || c.asked != 21 {
		t.Fatalf("%d uploads, %d commits, asked %d times", hs.uploads, len(c.commits), c.asked)
	}
	c.standing = Standing{}
	apply(t, h)
	if hs.uploads != 3 || h.up.HeldBack() {
		t.Fatalf("%d uploads, held back %v", hs.uploads, h.up.HeldBack())
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
	if err := h.up.HandInLast(context.Background(), h.plaintexts()); err != nil || !c.askedLast {
		t.Fatalf("err = %v, asked for a last one: %v", err, c.askedLast)
	}
}

func TestRoom_TheNumbersAreAskedForEveryTime(t *testing.T) {
	h, hs, c := moved(t)
	c.standing.Room = Room{Held: 990, Max: 1000}
	h.stubLeafRole("APPEND_SYSTEM.md", bytes.Repeat([]byte("x"), 500))
	var refused *dataplane.Refused
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || refused.Reason != Full || hs.uploads != 0 {
		t.Fatalf("err = %v, %d uploads", err, hs.uploads)
	}
	c.standing.Room.Max = 1 << 40
	apply(t, h)
}

func TestRoom_WhatRefusedSavesUploadedCountsAndIsTold(t *testing.T) {
	h, hs, c := moved(t)
	const most = 50_000
	held := storedIn(hs, "mine")
	c.standing.Room = Room{Held: held, Max: most}
	c.fail = &Answered{Err: errors.New("commit_failed"), Over: true}
	full := 0
	for i := range 100 {
		h.stubLeafRole("APPEND_SYSTEM.md", bytes.Repeat([]byte{byte(i)}, 10_000))
		var refused *dataplane.Refused
		if err := h.up.Apply(context.Background(), h.plaintexts()); errors.As(err, &refused) {
			full++
		}
		if got := storedIn(hs, "mine"); got > most {
			t.Fatalf("after %d saves the account holds %d bytes, the card pays for %d", i+1, got, most)
		}
	}
	if full < 90 {
		t.Fatalf("refused as full %d times", full)
	}
	c.fail, c.standing.Room.Max = nil, 1<<30
	apply(t, h)
	last := c.commits[len(c.commits)-1]
	told := asSet(append(append([]File{}, last.Files...), last.Loose...))
	stored := 0
	for hash, ct := range hs.accounts["mine"] {
		if told[File{Account: "mine", Hash: fmt.Sprintf("0x%x", hash), Size: len(ct)}] {
			stored++
		}
	}
	if want := len(last.Files) + 4; len(last.Loose) != 4 || stored != want || len(h.up.loose) != 0 {
		t.Fatalf("%d loose files told, %d of %d told ones are there, %d still loose", len(last.Loose), stored, want, len(h.up.loose))
	}
	apply(t, h)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("small"))
	apply(t, h)
	if n := len(c.commits[len(c.commits)-1].Loose); n != 0 {
		t.Fatalf("%d loose files told again", n)
	}
}

func TestRoom_TheSameFileInSeveralPlacesCountsOnce(t *testing.T) {
	big := bytes.Repeat([]byte("same "), 1000)
	h := newHarness(t, twoRoles)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": big, "b.md": big, "c.md": big})
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	p, err := h.up.PlanCommit(context.Background(), h.plaintexts(), nil)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, h)
	if got := storedIn(hs, "source"); got != p.Bytes || hs.uploads != p.Uploads || hs.uploads != 3 {
		t.Fatalf("stored %d bytes in %d uploads, planned %d in %d", got, hs.uploads, p.Bytes, p.Uploads)
	}
	hs.mine, hs.served, hs.uploads, hs.reads = "mine", map[[32]byte]string{}, 0, true
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(&taken{chain: h.chain})
	h.up.room = Room{Max: p.Bytes}
	apply(t, h)
	if storedIn(hs, "mine") != p.Bytes || hs.uploads != 3 {
		t.Fatalf("%d bytes in %d copies", storedIn(hs, "mine"), hs.uploads)
	}
}

func TestLost_ACloneWhoseSourceIsGoneSavesFromItsDisk(t *testing.T) {
	for _, how := range []string{"no such file", "the source has no money", "the connection breaks"} {
		h, hs, c := ofAnotherAccount(t)
		for _, e := range h.chain.entries {
			hs.gone[e.DataHash] = how == "no such file"
		}
		switch how {
		case "the source has no money":
			hs.readErr = &dataplane.Refused{Reason: "no_funds", Source: true}
		case "the connection breaks":
			hs.readErr = errors.New("connection reset")
		}
		for i := range 3 {
			h.stubLeafRole("APPEND_SYSTEM.md", []byte(fmt.Sprintf("the clone's own persona %d", i)))
			apply(t, h)
		}
		if len(c.commits) != 3 || h.persona(t, hs) != "the clone's own persona 2" {
			t.Fatalf("%s: %d commits", how, len(c.commits))
		}
		h.skillsIn(t, hs, "mine")
	}
}

func TestLost_OwnAccountWithoutMoneyIsNoReasonToWriteAnew(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	hs.readErr = &dataplane.Refused{Reason: "no_funds"}
	var refused *dataplane.Refused
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || len(c.commits) != 0 || hs.uploads != 0 {
		t.Fatalf("err = %v, %d commits, %d uploads", err, len(c.commits), hs.uploads)
	}
}

func TestLost_AManifestOnV1ThatCannotBeReadIsWrittenAnew(t *testing.T) {
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	hs.gone[h.findRoleOnChain(t, "skills/").DataHash] = true
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(&taken{chain: h.chain})
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if h.persona(t, hs) != "persona 2" || len(h.skillsIn(t, hs, "mine").Entries) != 2 || away(t, h) {
		t.Fatal("not saved")
	}
}

func withHeld(t *testing.T, h *uploadHarness, name string) {
	t.Helper()
	m, err := manifest.Unmarshal(h.adapter.evo["skills/"])
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Entries {
		if m.Entries[i].Path == name {
			m.Entries[i] = manifest.Held(name, manifest.EntryFile)
		}
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	h.stubLeafRole("skills/", b)
	delete(h.adapter.entries["skills/"], name)
}

func TestLost_AFileOverItsLimitIsWaitedForAndThenLeftOut(t *testing.T) {
	for _, whole := range []bool{true, false} {
		h := onV1(t)
		hs := newHouses(h.storage, "mine")
		e := h.findRoleOnChain(t, "skills/")
		if whole {
			hs.gone[e.DataHash] = true
		} else {
			raw, err := hashOf(h.committedManifest(t, "skills/").EntryByPath("b.md").StoragePtr.RootHash)
			if err != nil {
				t.Fatal(err)
			}
			hs.gone[raw] = true
		}
		withHeld(t, h, "b.md")
		h.nextBoot(t, hs, hs)
		c := &taken{chain: h.chain}
		h.up.SetCommitter(c)
		for i := range triesForLost - 1 {
			if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || len(c.commits) != 0 {
				t.Fatalf("whole %v, try %d: %v", whole, i, err)
			}
		}
		apply(t, h)
		if m := h.skillsIn(t, hs, "mine"); len(m.Entries) != 1 || m.EntryByPath("a.md") == nil {
			t.Fatalf("whole %v: %+v", whole, m.Entries)
		}
	}
}

func TestLost_AFileOverItsLimitComesAlongFromTheSource(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	withHeld(t, h, "b.md")
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if got := h.skillsIn(t, hs, "mine").EntryByPath("b.md"); got == nil || got.ContentHash != manifest.HashHex([]byte("b1")) || len(c.commits) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestHeld_TheRecordNamesWhatTheNextBootReads(t *testing.T) {
	h, _, _ := moved(t)
	var said map[string]string
	landed := map[string]string{}
	h.up.OnHandIn(func(m map[string]string) func() { said = m; return func() {} })
	h.up.OnLanded(func(role, onChain string) { landed[role] = onChain })
	withHeld(t, h, "b.md")
	m, _ := manifest.Unmarshal(h.adapter.evo["skills/"])
	m.Entries = append(m.Entries, manifest.Entry{Path: "c.md", Kind: manifest.EntryFile, ContentHash: manifest.HashHex([]byte("c1")), Size: 2})
	h.adapter.entries["skills/"]["c.md"] = []byte("c1")
	b, _ := m.Marshal()
	h.stubLeafRole("skills/", b)
	apply(t, h)
	hs := h.up.home.(*houses)
	bare, err := h.skillsIn(t, hs, "mine").Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bare, err = manifest.StripStoragePtrs(bare); err != nil {
		t.Fatal(err)
	}
	if want := sha256Hex(bare); said["skills/"] != want || landed["skills/"] != want || want == sha256Hex(b) {
		t.Fatalf("said %v, landed %v, the next boot reads %s", said, landed, want)
	}
	if h.state.ChainEntry("skills/").ContentHash != sha256Hex(b) {
		t.Fatal("the watcher sees a drift that is none")
	}
}

func TestErased_WhatIsGoneIsWrittenAnew(t *testing.T) {
	for _, half := range []bool{false, true} {
		h, hs, c := moved(t)
		erase := func() {
			n := 0
			for k := range hs.accounts["mine"] {
				if n++; !half || n%2 == 0 {
					delete(hs.accounts["mine"], k)
				}
			}
		}
		hs.refuse = &dataplane.Refused{Reason: "no_funds"}
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		hs.Forget()
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
			t.Fatal("no error")
		}
		hs.refuse = nil
		erase()
		apply(t, h)
		h.skillsIn(t, hs, "mine")
		if h.persona(t, hs) != "persona 2" || away(t, h) {
			t.Fatal("not whole")
		}

		erase()
		commits := len(c.commits)
		if away(t, h) {
			t.Fatal("asked although it is not time yet; the test proves nothing")
		}
		clock := now
		now = func() time.Time { return clock().Add(lookEvery) }
		if !half && !away(t, h) {
			t.Fatal("nobody looks")
		}
		now = clock
		if half {
			hs.Forget()
		}
		apply(t, h)
		h.skillsIn(t, hs, "mine")
		if away(t, h) || len(c.commits) != commits+1 {
			t.Fatalf("still something to do after %d commits", len(c.commits)-commits)
		}
	}
}

func TestChanged_AFileThatChangesWhileItIsReadIsNamedAsItIs(t *testing.T) {
	h, hs, _ := moved(t)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("X"), "b.md": []byte("b1")})
	h.adapter.entries["skills/"]["a.md"] = []byte("Y")
	apply(t, h)
	if got := h.skillsIn(t, hs, "mine").EntryByPath("a.md"); got.ContentHash != manifest.HashHex([]byte("Y")) || got.Size != 1 {
		t.Fatalf("%+v", got)
	}
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("Y"), "b.md": []byte("b1")})
	if h.state.UpdateCurrentSnapshot("skills/", sha256Hex(h.adapter.evo["skills/"])) {
		t.Fatal("what was saved counts as a change")
	}
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("X"), "b.md": []byte("b1")})
	apply(t, h)
	if got := h.skillsIn(t, hs, "mine").EntryByPath("a.md").ContentHash; got != manifest.HashHex([]byte("X")) {
		t.Fatal("the old words came back as the new ones")
	}
}

func TestUpstream_ARecordThatDoesNotOpenStopsNothing(t *testing.T) {
	h := upstreamOnV1(t)
	rec := h.findRoleOnChain(t, UpstreamRole)
	h.storage.blobs[rec.DataHash] = bytes.Repeat([]byte{7}, 64)
	hs := newHouses(h.storage, "mine")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	for i := range 3 {
		h.stubLeafRole("APPEND_SYSTEM.md", []byte(fmt.Sprintf("persona %d", i)))
		apply(t, h)
	}
	if len(c.commits) != 3 || h.findRoleOnChain(t, UpstreamRole) != rec {
		t.Fatalf("%d commits", len(c.commits))
	}
}

func TestUpstream_ARecordOutOfReachIsTriedAgainBeforeItIsLeftOut(t *testing.T) {
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.mine, hs.served, hs.reads = "mine", map[[32]byte]string{}, true
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	record := h.findRoleOnChain(t, UpstreamRole)
	hs.onRead = func(root [32]byte) {
		hs.readErr = nil
		if root == record.DataHash {
			hs.readErr = errors.New("connection reset")
		}
	}
	for i := range triesForLost - 1 {
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || len(c.commits) != 0 {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	apply(t, h)
	if len(c.commits) != 1 || findChainEntry(h.chain.entries, UpstreamRole) != nil {
		t.Fatalf("%d commits", len(c.commits))
	}
}

func TestUpstream_AMergeThatIsOnChainAlreadyIsNotWrittenAgain(t *testing.T) {
	h, hs, c := moved(t)
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0x" + strings.Repeat("ab", 32), Merge: "m1"}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err != nil {
		t.Fatal(err)
	}
	record := h.findRoleOnChain(t, UpstreamRole)
	uploads := hs.uploads
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err != nil {
		t.Fatal(err)
	}
	if h.findRoleOnChain(t, UpstreamRole) != record || hs.uploads != uploads+1 || len(c.commits) != 2 {
		t.Fatalf("%d uploads, %d commits", hs.uploads-uploads, len(c.commits))
	}
	again := *up
	again.Merge = "m2"
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), &again); err != nil || h.findRoleOnChain(t, UpstreamRole) == record {
		t.Fatalf("the next merge of the same version: %v", err)
	}
}

func TestRead_KeysAndEntriesOfOneVersion(t *testing.T) {
	h, _, _ := moved(t)
	h.up.chain = &movingChain{mockChain: h.chain}
	st, err := h.up.readChain(context.Background())
	if err != nil || st.whole() != nil {
		t.Fatalf("%v", err)
	}
	h.up.chain = &movingChain{mockChain: h.chain, always: true}
	if _, err := h.up.readChain(context.Background()); err == nil {
		t.Fatal("entries without their keys")
	}
}

type movingChain struct {
	*mockChain
	reads  int
	always bool
}

func (c *movingChain) SealedKeysOf(ctx context.Context, id *big.Int) (map[[32]byte][]byte, error) {
	if c.reads++; c.reads == 1 || c.always {
		return map[[32]byte][]byte{}, nil
	}
	return c.mockChain.SealedKeysOf(ctx, id)
}
