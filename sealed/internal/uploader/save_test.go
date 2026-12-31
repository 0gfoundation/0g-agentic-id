package uploader

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"reflect"
	"slices"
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

func TestForeign_AFileNobodyHasHoldsNothingUp(t *testing.T) {
	h, hs, _ := moved(t)
	older := nowOnChain(h)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1"), "c.md": []byte("c1")})
	apply(t, h)
	newest := nowOnChain(h)
	child, err := hashOf(h.skillsIn(t, hs, "mine").EntryByPath("c.md").StoragePtr.RootHash)
	if err != nil {
		t.Fatal(err)
	}
	delete(hs.accounts["mine"], child)
	hs.Forget()
	older.serve(h)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1")})
	h.nextBoot(t, hs, hs)
	newest.serve(h)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
	apply(t, h)
	if n := len(h.skillsIn(t, hs, "mine").Entries); n != 2 || h.persona(t, hs) != "persona 3" {
		t.Fatalf("%d skills, persona %q", n, h.persona(t, hs))
	}
}

func TestForeign_AFileThatIsAwayForNowIsWaitedFor(t *testing.T) {
	h, hs, c := moved(t)
	older := nowOnChain(h)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1"), "c.md": []byte("c1")})
	apply(t, h)
	newest := nowOnChain(h)
	child, err := hashOf(h.skillsIn(t, hs, "mine").EntryByPath("c.md").StoragePtr.RootHash)
	if err != nil {
		t.Fatal(err)
	}
	hs.accounts["source"] = map[[32]byte][]byte{child: hs.accounts["mine"][child]}
	delete(hs.accounts["mine"], child)
	hs.Forget()
	older.serve(h)
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b1")})
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(c)
	newest.serve(h)
	unreadableAt(hs, child)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
	commits := len(c.commits)
	if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || len(c.commits) != commits {
		t.Fatalf("%v, %d commits", err, len(c.commits)-commits)
	}
	unreadableAt(hs)
	apply(t, h)
	if h.findRoleOnChain(t, "skills/") != *findChainEntry(newest.entries, "skills/") || len(h.skillsIn(t, hs, "mine").Entries) != 3 || h.persona(t, hs) != "persona 3" {
		t.Fatal("the other container's version is gone")
	}
}

func TestForeign_ARoleSomebodyDroppedIsSavedAgain(t *testing.T) {
	h, hs, _ := moved(t)
	h.chain.entries = h.chain.entries[:1]
	if !away(t, h) {
		t.Fatal("nobody notices")
	}
	apply(t, h)
	if len(h.skillsIn(t, hs, "mine").Entries) != 2 || away(t, h) {
		t.Fatal("not whole")
	}
}

func TestVersions_NotEveryOneThereEverWas(t *testing.T) {
	h, _, _ := moved(t)
	for i := range 3 * MostVersions {
		h.up.own(outcome{role: "skills/", dataHash: fmt.Sprint(i)})
	}
	if list := h.up.versions["skills/"]; len(list) != MostVersions || list[MostVersions-1].dataHash != fmt.Sprint(3*MostVersions-1) {
		t.Fatalf("%d versions", len(list))
	}
}

func TestLoose_ManyAreToldAFewAtATime(t *testing.T) {
	h, _, c := moved(t)
	for i := range mostLoose + 10 {
		h.up.loose[common.BigToHash(big.NewInt(int64(i+1)))] = 1
	}
	for i, want := range []int{mostLoose, 10, 0} {
		h.stubLeafRole("APPEND_SYSTEM.md", fmt.Appendf(nil, "persona %d", i+2))
		apply(t, h)
		if got := len(c.commits[i].Loose); got != want {
			t.Fatalf("save %d names %d of them, want %d", i, got, want)
		}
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
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		k.fail = unsettled()
		_ = h.up.Apply(context.Background(), h.plaintexts())
		k.next = []error{&Answered{Err: c.over, Over: true}, nil}
		k.fail = nil
		err := h.up.Apply(context.Background(), h.plaintexts())
		if c.saved != (err == nil) || h.up.Unsettled() || errors.Is(err, ErrUnsettled) || !c.saved && !errors.Is(err, c.over) {
			t.Fatalf("%s: err = %v, unsettled %v", c.name, err, h.up.Unsettled())
		}
		if c.saved && (h.persona(t, hs) != "persona 2" || hs.uploads != 1) {
			t.Fatalf("%s: %q on chain after %d uploads", c.name, h.persona(t, hs), hs.uploads)
		}
	}
}

func TestLast_DoesNotWaitBehindACommitThatIsOpen(t *testing.T) {
	for _, landed := range []bool{true, false} {
		h, hs, c := moved(t)
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		c.fail = unsettled()
		_ = h.up.Apply(context.Background(), h.plaintexts())
		open := c.commits[0]
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
		c.fail, c.commits, hs.uploads = nil, nil, 0
		c.askFail = &Answered{Err: &Later{After: 10 * time.Second, Why: "commit_running"}, Over: true}
		var later *Later
		if err := h.up.HandInLast(context.Background(), h.plaintexts); !errors.As(err, &later) || !c.askedLast || len(c.commits) != 0 || hs.uploads != 0 || !h.up.Unsettled() {
			t.Fatalf("while the open one runs: %v, %d commits, %d uploads", err, len(c.commits), hs.uploads)
		}
		if landed {
			if _, err := h.chain.Update(context.Background(), nil, open.Entries, open.SealedKeys, nil); err != nil {
				t.Fatal(err)
			}
		}
		base := h.chain.entries
		c.askFail, c.asked = nil, 0
		if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || h.up.Unsettled() || c.asked != 1 {
			t.Fatalf("landed %v: %v, unsettled %v, %d questions", landed, err, h.up.Unsettled(), c.asked)
		}
		if len(c.commits) != 1 || !c.commits[0].Last || !entriesEqual(c.commits[0].Base, base) || h.persona(t, hs) != "persona 3" {
			t.Fatalf("landed %v: %d commits, on chain %q", landed, len(c.commits), h.persona(t, hs))
		}
	}
}

func TestLast_IsHandedInWhenOnlyAnOpenCommitDiffersFromTheDisk(t *testing.T) {
	h, hs, c := moved(t)
	before := h.chain.entries
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	c.fail = unsettled()
	_ = h.up.Apply(context.Background(), h.plaintexts())
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	c.fail, c.commits, hs.uploads, c.standing.Open = nil, nil, 0, true
	for i := range 2 {
		if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || h.up.Unsettled() {
			t.Fatalf("%v, unsettled %v", err, h.up.Unsettled())
		}
		if len(c.commits) != 1 || !c.commits[0].Last || !entriesEqual(c.commits[0].Base, before) || !entriesEqual(c.commits[0].Entries, before) || hs.uploads != 0 {
			t.Fatalf("try %d: %d commits, %d uploads", i, len(c.commits), hs.uploads)
		}
	}
}

type chainWithFloor struct {
	*mockChain
	floor uint64
}

func (c chainWithFloor) Floor() uint64 { return c.floor }

func TestEarlier_ALastSaveIsHandedInThoughTheChainHasWhatIsOnTheDisk(t *testing.T) {
	h, hs, c := moved(t)
	h.up.EarlierMayBeOpen()
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || len(c.commits) != 0 || h.up.Unsettled() {
		t.Fatalf("nothing is open, and nothing has changed: %v, %d commits", err, len(c.commits))
	}
	h.up.EarlierMayBeOpen()
	c.asked, c.standing.Open, c.fail = 0, true, unsettled()
	if err := h.up.HandInLast(context.Background(), h.plaintexts); !errors.Is(err, ErrUnsettled) || !h.up.Unsettled() {
		t.Fatalf("err = %v", err)
	}
	c.fail = nil
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || h.up.Unsettled() {
		t.Fatalf("err = %v", err)
	}
	if len(c.commits) != 2 || !c.commits[0].Last || !entriesEqual(c.commits[0].Entries, h.chain.entries) || hs.uploads != 0 || c.asked != 1 {
		t.Fatalf("%d commits, %d uploads, asked %d times", len(c.commits), hs.uploads, c.asked)
	}
}

func TestEarlier_IsAskedAboutUntilItIsOver(t *testing.T) {
	h, _, c := moved(t)
	said := false
	h.up.OnOpen(func(open bool) { said = open })
	h.up.EarlierMayBeOpen()
	for _, open := range []taken{{askFail: &Answered{Err: &Later{After: time.Second, Why: "commit_running"}, Over: true}}, {standing: Standing{Open: true}}} {
		c.askFail, c.standing = open.askFail, open.standing
		if !away(t, h) || !h.up.Unsettled() {
			t.Fatal("it is over though the attestor says that one is open")
		}
		if apply(t, h); !said {
			t.Fatal("it says that none may be open")
		}
	}
	c.standing, c.askFail = Standing{}, errors.New("connection refused")
	if why, err := h.up.Behind(context.Background()); err == nil || !h.up.Unsettled() {
		t.Fatalf("%q, %v", why, err)
	}
	c.askFail = nil
	if away(t, h) || h.up.Unsettled() || len(c.commits) != 0 || said {
		t.Fatalf("not over; %d commits, one may be open: %v", len(c.commits), said)
	}
	asked := c.asked
	if away(t, h) || c.asked != asked {
		t.Fatal("asked again")
	}
}

func TestEarlier_ASaveThatLandsEndsIt(t *testing.T) {
	h, _, c := moved(t)
	h.up.EarlierMayBeOpen()
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	if apply(t, h); h.up.Unsettled() || len(c.commits) != 1 {
		t.Fatalf("unsettled %v, %d commits", h.up.Unsettled(), len(c.commits))
	}
}

func hashesOf(entries []chain.IntelligentData) map[string]string {
	hashes := map[string]string{}
	for _, e := range entries {
		hashes[roleOf(e.DataDescription)] = rootHexOf(e)
	}
	return hashes
}

func (h *uploadHarness) onChain(t *testing.T) map[string]string {
	t.Helper()
	entries, err := h.chain.IntelligentDatasOf(context.Background(), h.up.tokenID)
	if err != nil {
		t.Fatal(err)
	}
	return hashesOf(entries)
}

func TestLastWord_SaysUnderWhichHashesTheDiskIsStored(t *testing.T) {
	h, _, c := moved(t)
	h.adapter.defaults["skills/"] = []byte("no skills")
	first := h.onChain(t)
	is := func(what, want string, onChain map[string]string) {
		t.Helper()
		if got := strings.Join(h.up.LastWord(h.plaintexts()).NotIn(onChain), " "); got != want {
			t.Fatalf("%s: %q is not on chain, want %q", what, got, want)
		}
	}
	noSkills := map[string]string{"APPEND_SYSTEM.md": first["APPEND_SYSTEM.md"]}
	is("nothing has changed", "", first)
	is("a role is gone from the chain", "skills/", noSkills)
	is("nothing is on chain", "APPEND_SYSTEM.md skills/", nil)

	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	is("a change", "APPEND_SYSTEM.md", first)
	c.fail = unsettled()
	_ = h.up.Apply(context.Background(), h.plaintexts())
	second := hashesOf(c.commits[0].Entries)
	is("the save that was handed in did not land", "APPEND_SYSTEM.md", first)
	is("it landed, and nobody has heard of it", "", second)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona"))
	is("the change was taken back", "", first)
	is("the change was taken back, and its save landed", "APPEND_SYSTEM.md", second)

	h.adapter.evo["skills/"] = []byte("no skills")
	is("the skills are deleted", "skills/", first)
	is("the skills are deleted, and the chain has none", "", noSkills)

	read := h.plaintexts()
	delete(read, "skills/")
	if got := h.up.LastWord(read).NotIn(noSkills); !reflect.DeepEqual(got, []string{"skills/"}) {
		t.Fatalf("what could not be read is said to be on chain: %v", got)
	}
}

func TestLastWord_OfARoleMadeFromOlderOnes(t *testing.T) {
	h, _, _ := moved(t)
	older := map[string]string{"persona": "0x07", "framework": "0x08"}
	h.up.WasMadeFrom(map[string]MadeFrom{"APPEND_SYSTEM.md": {Content: sha256Hex([]byte("made")), Entries: EntriesNamed(older)}})
	skills := h.onChain(t)["skills/"]
	for _, c := range []struct {
		name, content string
		onChain       map[string]string
		lost          bool
	}{
		{"the older ones are there", "made", map[string]string{"persona": "0x07", "framework": "0x08"}, false},
		{"it has changed since", "changed", map[string]string{"persona": "0x07", "framework": "0x08"}, true},
		{"one of the older ones is gone", "made", map[string]string{"persona": "0x07"}, true},
		{"one of the older ones is another", "made", map[string]string{"persona": "0x07", "framework": "0x09"}, true},
		{"nothing is there", "made", map[string]string{}, true},
	} {
		h.stubLeafRole("APPEND_SYSTEM.md", []byte(c.content))
		c.onChain["skills/"] = skills
		if got := h.up.LastWord(h.plaintexts()).NotIn(c.onChain); (len(got) > 0) != c.lost {
			t.Errorf("%s: %v is not on chain", c.name, got)
		}
	}
}

func TestLastWord_NamesTheNewestHashes(t *testing.T) {
	h, _, _ := moved(t)
	content := sha256Hex([]byte("persona"))
	for i := range 3 * mostNamed {
		h.up.own(outcome{role: "APPEND_SYSTEM.md", contentHash: content, onChain: content, dataHash: fmt.Sprint(i)})
	}
	under := h.up.LastWord(h.plaintexts()).Stored["APPEND_SYSTEM.md"]
	if len(under) != mostNamed || under[0] != fmt.Sprint(3*mostNamed-1) {
		t.Fatalf("%v", under)
	}
}

func TestLastWord_OfAFileOverItsLimit(t *testing.T) {
	h, _, _ := moved(t)
	entry := h.findRoleOnChain(t, "APPEND_SYSTEM.md")
	h.up.own(outcome{role: "APPEND_SYSTEM.md", contentHash: sha256Hex([]byte("with the large file")), onChain: sha256Hex([]byte("persona")), dataHash: rootHexOf(entry)})
	is := func(when string, want map[string]int) {
		t.Helper()
		for content, missing := range want {
			h.stubLeafRole("APPEND_SYSTEM.md", []byte(content))
			if got := h.up.LastWord(h.plaintexts()).NotIn(h.onChain(t)); len(got) != missing {
				t.Fatalf("%s, %s: %v", when, content, got)
			}
		}
	}
	is("the file is too large", map[string]int{"with the large file": 0, "persona": 0, "another": 1})
	h.up.own(outcome{role: "APPEND_SYSTEM.md", contentHash: sha256Hex([]byte("another")), onChain: sha256Hex([]byte("another")), dataHash: "0x02"})
	is("it was within its limit for one save, which did not land", map[string]int{"with the large file": 1, "persona": 0, "another": 1})
	h.up.own(outcome{role: "APPEND_SYSTEM.md", contentHash: sha256Hex([]byte("with the large file")), onChain: sha256Hex([]byte("persona")), dataHash: rootHexOf(entry)})
	is("it is too large again, and the first one is the newest", map[string]int{"with the large file": 0, "persona": 0, "another": 1})
}

func TestOpen_WhetherOneMayBeOpenIsSaidEachTime(t *testing.T) {
	h, _, c := moved(t)
	var said []bool
	h.up.OnOpen(func(open bool) { said = append(said, open) })
	for i, answer := range []error{&Answered{Err: errors.New("no"), Over: true}, unsettled(), nil} {
		c.fail = answer
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		_ = h.up.Apply(context.Background(), h.plaintexts())
		if len(said) == 0 || said[len(said)-1] != (i == 1) {
			t.Fatalf("save %d: %v", i, said)
		}
	}
}

func TestOpen_OneThatIsTakenEndsTheEarlierOne(t *testing.T) {
	h, _, c := moved(t)
	open := false
	h.up.OnOpen(func(now bool) { open = now })
	h.up.EarlierMayBeOpen()
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	for _, step := range []struct {
		answer error
		open   bool
	}{
		{unsettled(), true},
		{fmt.Errorf("%w: %w", ErrUnsettled, ErrTaken), true},
		{&Answered{Err: errors.New("it was given up"), Over: true}, false},
	} {
		c.fail = step.answer
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || open != step.open {
			t.Fatalf("after %v: %v, something may be open: %v", step.answer, err, open)
		}
	}
}

func TestCommit_SaysFromWhichBlockItsBaseWasRead(t *testing.T) {
	h, _, c := moved(t)
	h.up.chain = chainWithFloor{h.chain, 77}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if len(c.commits) != 1 || c.commits[0].Block != 77 {
		t.Fatalf("%+v", c.commits)
	}
}

func TestLast_AnotherTryHandsInTheSameText(t *testing.T) {
	h, hs, c := moved(t)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	c.fail = unsettled()
	if err := h.up.HandInLast(context.Background(), h.plaintexts); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("err = %v", err)
	}
	c.fail, hs.uploads = nil, 0
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || len(c.commits) != 2 || !c.commits[1].Last || !entriesEqual(c.commits[0].Entries, c.commits[1].Entries) || hs.uploads != 0 || c.asked != 1 {
		t.Fatalf("%v, %d commits, %d uploads, asked %d times", err, len(c.commits), hs.uploads, c.asked)
	}
}

func TestRemember_AVersionOfAnEarlierBootIsNotSomebodyElses(t *testing.T) {
	for _, remembered := range []bool{true, false} {
		h, hs, c := moved(t)
		old := nowOnChain(h)
		version := Version{Data: rootHexOf(h.findRoleOnChain(t, "APPEND_SYSTEM.md")), Content: sha256Hex([]byte("persona"))}
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		apply(t, h)
		h.nextBoot(t, hs, hs)
		h.up.SetCommitter(c)
		if remembered {
			h.up.Remember(map[string][]Version{"APPEND_SYSTEM.md": {version}})
		}
		old.serve(h)
		if away(t, h) {
			t.Fatal("something is missing")
		}
		apply(t, h)
		if got := h.persona(t, hs); (got == "persona 2") != remembered {
			t.Fatalf("remembered %v: on chain %q", remembered, got)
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
	landed := map[string]Version{}
	h.up.OnLanded(func(role string, v Version) { landed[role] = v })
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
	want := Version{Data: rootHexOf(h.findRoleOnChain(t, "APPEND_SYSTEM.md")), Content: sha256Hex([]byte("persona 2"))}
	if got := h.state.ChainEntry("APPEND_SYSTEM.md"); got.ContentHash != want.Content || landed["APPEND_SYSTEM.md"] != want {
		t.Fatalf("the chain counts as %v, recorded %v", got, landed)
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
	if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || !c.askedLast {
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

func TestRoom_WhatTheAttestorTookIsNotCountedTwice(t *testing.T) {
	for _, taken := range []bool{true, false} {
		h, _, c := moved(t)
		c.fail = &Answered{Err: errors.New("commit_failed"), Over: true, Taken: taken}
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
			t.Fatal("no error")
		}
		if want := map[bool]int{true: 0, false: 1}[taken]; len(h.up.loose) != want {
			t.Fatalf("taken %v: %d files the attestor is still to be told of, want %d", taken, len(h.up.loose), want)
		}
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

func later(t *testing.T, by time.Duration) {
	t.Helper()
	clock := now
	now = func() time.Time { return clock().Add(by) }
	t.Cleanup(func() { now = clock })
}

func unreadableAt(hs *houses, roots ...[32]byte) {
	hs.onRead = func(root [32]byte) {
		hs.readErr = nil
		if slices.Contains(roots, root) {
			hs.readErr = errors.New("connection reset")
		}
	}
}

func TestLost_AFileOverItsLimitWhoseSavedVersionIsGoneIsLeftOut(t *testing.T) {
	for _, whole := range []bool{true, false} {
		h, hs, c, root := heldOnV1(t, whole)
		hs.gone[root] = true
		apply(t, h)
		if m := h.skillsIn(t, hs, "mine"); len(m.Entries) != 1 || m.EntryByPath("a.md") == nil || len(c.commits) != 1 {
			t.Fatalf("whole %v: %+v", whole, m.Entries)
		}
	}
}

func heldOnV1(t *testing.T, whole bool) (*uploadHarness, *houses, *taken, [32]byte) {
	t.Helper()
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	root := h.findRoleOnChain(t, "skills/").DataHash
	if !whole {
		var err error
		if root, err = hashOf(h.committedManifest(t, "skills/").EntryByPath("b.md").StoragePtr.RootHash); err != nil {
			t.Fatal(err)
		}
	}
	withHeld(t, h, "b.md")
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	return h, hs, c, root
}

func TestLost_AFileOverItsLimitOutOfReachKeepsItsRoleOnV1AndTheRestIsSaved(t *testing.T) {
	for _, whole := range []bool{true, false} {
		h, hs, c, root := heldOnV1(t, whole)
		before := h.findRoleOnChain(t, "skills/")
		unreadableAt(hs, root)
		for i := range 5 {
			h.stubLeafRole("APPEND_SYSTEM.md", []byte(fmt.Sprintf("persona %d", i)))
			var waits *Waiting
			err := h.up.Apply(context.Background(), h.plaintexts())
			if !errors.As(err, &waits) || !strings.Contains(err.Error(), "everything but skills/ is saved") {
				t.Fatalf("whole %v, try %d: %v", whole, i, err)
			}
			if h.persona(t, hs) != fmt.Sprintf("persona %d", i) || h.findRoleOnChain(t, "skills/") != before {
				t.Fatalf("whole %v, try %d: the rest is not saved, or the role moved without its file", whole, i)
			}
			later(t, 4*time.Hour)
		}
		commits := len(c.commits)
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || len(c.commits) != commits || h.up.Unsettled() {
			t.Fatalf("whole %v: nothing else to save: %v, %d commits", whole, err, len(c.commits)-commits)
		}
		if !waitsToMove(t, h) {
			t.Fatal("nobody tries again")
		}
		later(t, heldWait)
		if err := h.up.Apply(context.Background(), h.plaintexts()); err != nil {
			t.Fatalf("whole %v: after a day: %v", whole, err)
		}
		if m := h.skillsIn(t, hs, "mine"); len(m.Entries) != 1 || m.EntryByPath("a.md") == nil {
			t.Fatalf("whole %v: %+v", whole, m.Entries)
		}
	}
}

func waitsToMove(t *testing.T, h *uploadHarness) bool {
	t.Helper()
	why, err := h.up.Behind(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(why, "skills/ is still on the old storage")
}

func TestLost_AFileOverItsLimitComesAlongWhenTheOldStorageIsBack(t *testing.T) {
	for _, whole := range []bool{true, false} {
		h, hs, _, root := heldOnV1(t, whole)
		unreadableAt(hs, root)
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
			t.Fatal("no error")
		}
		unreadableAt(hs)
		apply(t, h)
		if got := h.skillsIn(t, hs, "mine").EntryByPath("b.md"); got == nil || got.ContentHash != manifest.HashHex([]byte("b1")) || away(t, h) {
			t.Fatalf("whole %v: %+v", whole, got)
		}
	}
}

func TestLost_AListInTheOwnAccountOutOfReachIsWaitedForAWhile(t *testing.T) {
	for _, held := range []bool{false, true} {
		h, hs, c := moved(t)
		h.nextBoot(t, hs, hs)
		h.up.SetCommitter(c)
		unreadableAt(hs, h.findRoleOnChain(t, "skills/").DataHash)
		if held {
			withHeld(t, h, "b.md")
		} else {
			h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b2")})
		}
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		var waits *Waiting
		for range 3 {
			if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || errors.As(err, &waits) || len(c.commits) != 0 || hs.uploads != 0 {
				t.Fatalf("held %v: %v, %d commits, %d uploads", held, err, len(c.commits), hs.uploads)
			}
			later(t, readsWait/3)
		}
		err := h.up.HandInLast(context.Background(), h.plaintexts)
		if held {
			if err == nil {
				t.Fatal("a file over its limit is dropped because the storage is away for ten minutes")
			}
			continue
		}
		if err != nil || h.persona(t, hs) != "persona 2" || h.skillsIn(t, hs, "mine").EntryByPath("b.md").ContentHash != manifest.HashHex([]byte("b2")) {
			t.Fatalf("a last save waits, too: %v", err)
		}
	}
}

func TestLost_ALastSaveWaitsForNoList(t *testing.T) {
	for _, changed := range []bool{false, true} {
		h, hs, c := moved(t)
		h.nextBoot(t, hs, hs)
		h.up.SetCommitter(c)
		unreadableAt(hs, h.findRoleOnChain(t, "skills/").DataHash)
		if changed {
			h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": []byte("b2")})
		}
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		if err := h.up.HandInLast(context.Background(), h.plaintexts); err != nil || h.persona(t, hs) != "persona 2" {
			t.Fatalf("changed %v: %v", changed, err)
		}
		h.skillsIn(t, hs, "mine")
	}
}

func TestLost_ASourceThatRefusesHoldsNothingUp(t *testing.T) {
	h, hs, c := ofAnotherAccount(t)
	withHeld(t, h, "b.md")
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	hs.readErr = &dataplane.Refused{Reason: "no_funds", Source: true}
	apply(t, h)
	if m := h.skillsIn(t, hs, "mine"); len(m.Entries) != 1 || m.EntryByPath("a.md") == nil || h.persona(t, hs) != "persona 2" || len(c.commits) != 1 {
		t.Fatalf("%+v, %d commits", m.Entries, len(c.commits))
	}
}

func TestLost_AnOwnAccountThatRefusesReadsIsNoReasonToWriteAnew(t *testing.T) {
	for _, role := range []string{"skills/", "APPEND_SYSTEM.md"} {
		h, hs, c := ofAnotherAccount(t)
		of := h.findRoleOnChain(t, role).DataHash
		hs.onRead = func(root [32]byte) {
			hs.readErr = nil
			if root == of {
				hs.readErr = &dataplane.Refused{Reason: "no_funds"}
			}
		}
		var refused *dataplane.Refused
		if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || hs.uploads != 0 || len(c.commits) != 0 {
			t.Fatalf("%s: %v, %d uploads, %d commits", role, err, hs.uploads, len(c.commits))
		}
	}
}

func TestLost_AnUnchangedListOutOfReachIsNotStoredTwice(t *testing.T) {
	h, hs, c := moved(t)
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(c)
	unreadableAt(hs, h.findRoleOnChain(t, "skills/").DataHash)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || hs.uploads != 0 {
		t.Fatalf("%v, %d uploads", err, hs.uploads)
	}
	unreadableAt(hs)
	apply(t, h)
	if hs.uploads != 1 || h.persona(t, hs) != "persona 2" {
		t.Fatalf("%d uploads", hs.uploads)
	}
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(c)
	unreadableAt(hs, h.findRoleOnChain(t, "skills/").DataHash)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
	_ = h.up.Apply(context.Background(), h.plaintexts())
	later(t, readsWait)
	hs.uploads = 0
	apply(t, h)
	if hs.uploads != 4 || h.persona(t, hs) != "persona 3" {
		t.Fatalf("after ten minutes: %d uploads", hs.uploads)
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
	var said map[string]Version
	landed := map[string]Version{}
	h.up.OnHandIn(func(changes map[string]Version) { said = changes })
	h.up.OnLanded(func(role string, v Version) { landed[role] = v })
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
	if want := sha256Hex(bare); said["skills/"].Content != want || landed["skills/"] != said["skills/"] || want == sha256Hex(b) {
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

func TestErased_WhatAFailedSaveUploadedIsUploadedAgain(t *testing.T) {
	h, hs, _ := moved(t)
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a2"), "b.md": []byte("b1")})
	hs.failAt = hs.uploads + 2
	if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil {
		t.Fatal("no error")
	}
	clear(hs.accounts["mine"])
	hs.failAt = 0
	hs.Forget()
	apply(t, h)
	h.skillsIn(t, hs, "mine")
	if h.persona(t, hs) != "persona 2" {
		t.Fatal("not whole")
	}
}

func TestErased_WhatGoesWhileASaveIsOnItsWayIsNoticed(t *testing.T) {
	h, hs, c := moved(t)
	child, err := hashOf(h.skillsIn(t, hs, "mine").EntryByPath("b.md").StoragePtr.RootHash)
	if err != nil {
		t.Fatal(err)
	}
	noted := "?"
	h.up.OnHome(func(account string) { noted = account })
	c.during = func() {
		delete(hs.accounts["mine"], child)
		hs.Forget()
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if noted != "?" {
		t.Fatalf("it is noted that all is in %q", noted)
	}
	c.during = nil
	if !away(t, h) || noted != "" {
		t.Fatalf("nobody notices, noted %q", noted)
	}
	apply(t, h)
	h.skillsIn(t, hs, "mine")
	if noted != "mine" {
		t.Fatalf("all is there again, noted %q", noted)
	}
}

func TestErased_WhatIsOnlyNotedIsLookedAt(t *testing.T) {
	for _, saves := range []bool{false, true} {
		h, hs, c := moved(t)
		child, err := hashOf(h.skillsIn(t, hs, "mine").EntryByPath("b.md").StoragePtr.RootHash)
		if err != nil {
			t.Fatal(err)
		}
		delete(hs.accounts["mine"], child)
		hs.served = map[[32]byte]string{}
		h.nextBoot(t, hs, hs)
		h.up.SetCommitter(c)
		h.up.EverythingWasIn("mine")
		if saves {
			h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
			apply(t, h)
		}
		if !away(t, h) {
			t.Fatalf("after a save %v: nobody notices", saves)
		}
	}
}

func TestHeld_WhatIsSureIsNotReadAgain(t *testing.T) {
	h, hs, _ := moved(t)
	if away(t, h) {
		t.Fatal("it is all there")
	}
	h.up.manifests, h.up.lists, hs.readErr = map[[32]byte]*manifest.Manifest{}, nil, errors.New("the storage is away")
	if away(t, h) {
		t.Fatal("it reads again what it is sure of")
	}
}

func TestLists_OnlyThoseOfTheVersionOnChainAreKept(t *testing.T) {
	h, _, _ := moved(t)
	var kept []byte
	h.up.KeepListsIn(func() ([]byte, error) { return nil, fs.ErrNotExist }, func(b []byte) error { kept = b; return nil })
	for _, a := range []string{"a2", "a3"} {
		h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte(a)})
		apply(t, h)
		var lists map[string][]manifest.StoragePtr
		err := json.Unmarshal(kept, &lists)
		if now := h.findRoleOnChain(t, "skills/"); err != nil || len(lists) != 1 || len(lists[rootHexOf(now)]) != 1 {
			t.Fatalf("%v, %v", err, lists)
		}
	}
}

func TestErased_AFileThatWentWhileItSleptIsNoticedAtTheFirstLook(t *testing.T) {
	h, hs, c := moved(t)
	child, err := hashOf(h.skillsIn(t, hs, "mine").EntryByPath("b.md").StoragePtr.RootHash)
	if err != nil {
		t.Fatal(err)
	}
	delete(hs.accounts["mine"], child)
	hs.served, hs.asked = map[[32]byte]string{}, 0
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(c)
	if !away(t, h) {
		t.Fatal("nobody notices")
	}
	apply(t, h)
	h.skillsIn(t, hs, "mine")
	asked := hs.asked
	if away(t, h) || hs.asked != asked {
		t.Fatalf("%d more looks", hs.asked-asked)
	}
}

func TestEmptied_OneRoleStaysOnChainAndHoldsNothing(t *testing.T) {
	h, hs, c := moved(t)
	h.adapter.evo["APPEND_SYSTEM.md"] = h.adapter.Defaults("APPEND_SYSTEM.md")
	h.adapter.evo["skills/"] = h.adapter.Defaults("skills/")
	for boot := range 3 {
		apply(t, h)
		apply(t, h)
		if len(h.chain.entries) != 1 || len(h.skillsIn(t, hs, "mine").Entries) != 0 {
			t.Fatalf("boot %d: %d entries on chain", boot, len(h.chain.entries))
		}
		if away(t, h) || len(c.commits) != 1 || hs.uploads != 1 {
			t.Fatalf("boot %d: %d commits, %d uploads: it is saved again", boot, len(c.commits), hs.uploads)
		}
		h.nextBoot(t, hs, hs)
		h.up.SetCommitter(c)
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	apply(t, h)
	if len(h.chain.entries) != 1 || h.persona(t, hs) != "persona 2" {
		t.Fatalf("%d entries on chain", len(h.chain.entries))
	}
}

func TestEmptied_ARoleThatHeldNothingAndIsGoneIsNoticedOnce(t *testing.T) {
	h, _, c := moved(t)
	nothing := h.adapter.Defaults("skills/")
	h.adapter.evo["skills/"] = nothing
	h.state.SeedChainSnapshot("skills/", sha256Hex(nothing), h.state.ChainEntry("skills/").DataHash)
	h.chain.entries = h.chain.entries[:1]
	if !away(t, h) {
		t.Fatal("nobody notices")
	}
	apply(t, h)
	if away(t, h) || len(c.commits) != 0 {
		t.Fatalf("still behind; %d commits", len(c.commits))
	}
}

func TestEmptied_AnOldRoleAloneOnChainMakesRoom(t *testing.T) {
	h, hs, c := moved(t)
	h.chain.entries = h.chain.entries[:1]
	h.chain.entries[0].DataDescription = strings.Replace(h.chain.entries[0].DataDescription, `"APPEND_SYSTEM.md"`, `"persona"`, 1)
	h.adapter.evo["APPEND_SYSTEM.md"] = h.adapter.Defaults("APPEND_SYSTEM.md")
	h.adapter.evo["skills/"] = h.adapter.Defaults("skills/")
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(c)
	h.state.SeedChainSnapshot("APPEND_SYSTEM.md", "", "")
	h.state.SeedChainSnapshot("skills/", sha256Hex(h.adapter.Defaults("skills/")), "")
	unread := h.plaintexts()
	delete(unread, "skills/")
	if err := h.up.Apply(context.Background(), unread); err == nil || !strings.Contains(err.Error(), "the chain takes no empty list") || len(c.commits) != 0 {
		t.Fatalf("err = %v, %d commits", err, len(c.commits))
	}
	apply(t, h)
	if len(h.chain.entries) != 1 || len(h.skillsIn(t, hs, "mine").Entries) != 0 || h.state.ChainEntry("APPEND_SYSTEM.md").ContentHash != sha256Hex(h.adapter.Defaults("APPEND_SYSTEM.md")) {
		t.Fatalf("%d entries on chain", len(h.chain.entries))
	}
}

func TestUpstream_ACopyOnTheDiskOutlivesTheStorage(t *testing.T) {
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "mine")
	var disk []byte
	boot := func() *taken {
		h.nextBoot(t, hs, hs)
		h.up.KeepUpstreamIn(func() ([]byte, error) {
			if disk == nil {
				return nil, errors.New("no such file")
			}
			return disk, nil
		}, func(b []byte) error { disk = b; return nil })
		c := &taken{chain: h.chain}
		h.up.SetCommitter(c)
		return c
	}
	boot()
	apply(t, h)
	written := disk
	disk = nil
	boot()
	if away(t, h) || !bytes.Equal(disk, written) || written == nil {
		t.Fatalf("a container that did not merge itself has the copy %q, the one that wrote it %q", disk, written)
	}
	was := description(t, h.findRoleOnChain(t, UpstreamRole).DataDescription).Upstream
	for range 2 {
		hs.accounts["mine"], hs.served = map[[32]byte][]byte{}, map[[32]byte]string{}
		c := boot()
		if !away(t, h) {
			t.Fatal("nobody notices")
		}
		apply(t, h)
		record := h.findRoleOnChain(t, UpstreamRole)
		if got := decryptIn(t, h, hs, record); string(got) != `{"v":1}` || *description(t, record.DataDescription).Upstream != *was || len(c.commits) != 1 || away(t, h) {
			t.Fatalf("the record holds %q after %d commits", got, len(c.commits))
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
	for i := range 4 {
		if err := h.up.Apply(context.Background(), h.plaintexts()); err == nil || len(c.commits) != 0 {
			t.Fatalf("try %d: %v", i, err)
		}
		later(t, recordWait/5)
	}
	later(t, recordWait/5)
	apply(t, h)
	if len(c.commits) != 1 || findChainEntry(h.chain.entries, UpstreamRole) != nil {
		t.Fatalf("%d commits", len(c.commits))
	}
}

func TestUpstream_ARecordThatDoesNotAnswerTakesNotTheWholeTime(t *testing.T) {
	limit := recordTimeout
	recordTimeout = 50 * time.Millisecond
	t.Cleanup(func() { recordTimeout = limit })
	h := upstreamOnV1(t)
	hs := newHouses(h.storage, "source", "mine")
	h.nextBoot(t, hs, hs)
	apply(t, h)
	hs.mine, hs.served, hs.reads = "mine", map[[32]byte]string{}, true
	h.nextBoot(t, hs, hs)
	h.up.SetCommitter(&taken{chain: h.chain})
	hs.silent = map[[32]byte]bool{h.findRoleOnChain(t, UpstreamRole).DataHash: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.up.Apply(ctx, h.plaintexts()); err == nil || ctx.Err() != nil {
		t.Fatalf("%v; %v", err, ctx.Err())
	}
	later(t, recordWait)
	if err := h.up.Apply(ctx, h.plaintexts()); err != nil || findChainEntry(h.chain.entries, UpstreamRole) != nil {
		t.Fatalf("the save waits for it for ever: %v", err)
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

func TestUpstream_AMergeThatIsOnChainIsNoLongerCarried(t *testing.T) {
	h, _, _ := moved(t)
	var kept []byte
	h.up.CarryUpstreamIn(func() ([]byte, error) { return nil, fs.ErrNotExist }, func(b []byte) error { kept = b; return nil })
	up := &UpstreamCommit{Plaintext: []byte(`{"v":1}`), Source: "7", Digest: "0x" + strings.Repeat("ab", 32), Merge: "m1"}
	if err := h.up.ApplyWith(context.Background(), h.plaintexts(), up); err != nil || kept == nil {
		t.Fatalf("%v, kept %s", err, kept)
	}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	if apply(t, h); kept != nil {
		t.Fatalf("still kept: %s", kept)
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
