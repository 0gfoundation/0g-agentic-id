package uploader

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"seal-verify/internal/dataplane"
)

func withACard(t *testing.T, why string) (*uploadHarness, *houses, *taken) {
	t.Helper()
	h := onV1(t)
	hs := newHouses(h.storage, "mine")
	hs.noPut = &dataplane.Refused{Reason: why}
	h.nextBoot(t, hs, hs)
	c := &taken{chain: h.chain}
	h.up.SetCommitter(c)
	return h, hs, c
}

func (h *uploadHarness) personaOnV1(t *testing.T) string {
	t.Helper()
	for _, e := range h.chain.entries {
		if pointerOf(e.DataDescription).V2() {
			t.Fatalf("%s is on v2", roleOf(e.DataDescription))
		}
	}
	e := h.findRoleOnChain(t, "APPEND_SYSTEM.md")
	key, err := dataplane.UnsealDataKey(h.chain.keys[e.DataHash], h.up.agentSealPriv)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := dataplane.Decrypt(h.storage.blobs[e.DataHash], key)
	if err != nil {
		t.Fatalf("the persona is not on v1: %v", err)
	}
	return string(pt)
}

func TestFormer_ACardThatDoesNotPayStopsNoSave(t *testing.T) {
	for _, why := range []string{"runway", "no_funds", "sponsor_cap", "sponsor_ending"} {
		h, hs, c := withACard(t, why)
		homes := []string{}
		h.up.OnHome(func(account string) { homes = append(homes, account) })
		for i := range 3 {
			h.stubLeafRole("APPEND_SYSTEM.md", []byte(fmt.Sprintf("persona %d", i+2)))
			h.stubManifestRole(t, "skills/", map[string][]byte{"a.md": []byte("a1"), "b.md": bytes.Repeat([]byte("b"), i+2)})
			apply(t, h)
			if got := h.personaOnV1(t); got != fmt.Sprintf("persona %d", i+2) || h.up.Stays() != "storage refused: "+why {
				t.Fatalf("%s: %q on chain, stays %q", why, got, h.up.Stays())
			}
			if len(c.commits) != i+1 || len(c.commits[i].Files)+len(c.commits[i].Loose) != 0 {
				t.Fatalf("%s: %d commits, the last with %+v", why, len(c.commits), c.commits[len(c.commits)-1].Files)
			}
		}
		if hs.uploads != 0 || len(homes) != 0 || !away(t, h) {
			t.Fatalf("%s: %d uploads, homes %q", why, hs.uploads, homes)
		}
		hs.noPut = nil
		apply(t, h)
		if h.up.Stays() != "" || h.persona(t, hs) != "persona 4" || away(t, h) || len(homes) == 0 {
			t.Fatalf("%s: stays %q, homes %q", why, h.up.Stays(), homes)
		}
		h.skillsIn(t, hs, "mine")
	}
}

func TestFormer_NothingNewIsNoCommit(t *testing.T) {
	h, _, c := withACard(t, "runway")
	uploads := h.storage.uploadCount
	for range 3 {
		apply(t, h)
	}
	if len(c.commits) != 0 || h.storage.uploadCount != uploads || h.up.Stays() == "" {
		t.Fatalf("%d commits, %d uploads", len(c.commits), h.storage.uploadCount-uploads)
	}
}

func TestFormer_AnAgentThatHasMovedDoesNotGoBack(t *testing.T) {
	h, hs, c := moved(t)
	commits, uploads := len(c.commits), h.storage.uploadCount
	h.up.former.storage = h.storage
	hs.noPut = &dataplane.Refused{Reason: "runway"}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	var refused *dataplane.Refused
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || len(c.commits) != commits || h.storage.uploadCount != uploads || h.up.Stays() != "" {
		t.Fatalf("err = %v, %d commits, %d uploads to v1", err, len(c.commits)-commits, h.storage.uploadCount-uploads)
	}
}

func TestFormer_TheLastSaveDoesNotGoBack(t *testing.T) {
	h, _, c := withACard(t, "runway")
	uploads := h.storage.uploadCount
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	var refused *dataplane.Refused
	if err := h.up.HandInLast(context.Background(), h.plaintexts); !errors.As(err, &refused) || len(c.commits) != 0 || h.storage.uploadCount != uploads {
		t.Fatalf("err = %v, %d commits, %d uploads to v1", err, len(c.commits), h.storage.uploadCount-uploads)
	}
}

func TestFormer_WhatWasTakenBeforeTheRefusalIsNotMixedIn(t *testing.T) {
	for at := 2; at <= 3; at++ {
		h, hs, c := withACard(t, "sponsor_cap")
		hs.failAt = at
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
		apply(t, h)
		if h.personaOnV1(t) != "persona 2" || hs.uploads != at-1 || len(c.commits[0].Files)+len(c.commits[0].Loose) != 0 {
			t.Fatalf("%d uploads, %+v", hs.uploads, c.commits[0])
		}
		hs.noPut, hs.failAt = nil, 0
		h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 3"))
		apply(t, h)
		last, named := c.commits[len(c.commits)-1], int64(0)
		for _, f := range append(last.Files, last.Loose...) {
			named += int64(f.Size)
		}
		if h.persona(t, hs) != "persona 3" || named != storedIn(hs, "mine") {
			t.Fatalf("the account holds %d bytes, the commit names %d", storedIn(hs, "mine"), named)
		}
	}
}

func TestFormer_WhenItFailsThereTooTheCardIsTheReason(t *testing.T) {
	h, _, c := withACard(t, "no_funds")
	h.up.former.storage = broke{h.storage}
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	err := h.up.Apply(context.Background(), h.plaintexts())
	var refused *dataplane.Refused
	if !errors.As(err, &refused) || refused.Error() != "storage refused: no_funds" || len(c.commits) != 0 {
		t.Fatalf("err = %v", err)
	}
}

type broke struct{ *mockStorage }

func (broke) Upload(context.Context, []byte) ([32]byte, error) {
	return [32]byte{}, errors.New("insufficient funds for gas")
}

func TestFormer_WhatTheAttestorSaysOfTheCommitCounts(t *testing.T) {
	h, hs, c := withACard(t, "runway")
	homes := []string{}
	h.up.OnHome(func(account string) { homes = append(homes, account) })
	h.stubLeafRole("APPEND_SYSTEM.md", []byte("persona 2"))
	c.next = []error{&Later{After: 1, Why: "commit_pace"}}
	var later *Later
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &later) {
		t.Fatalf("err = %v", err)
	}
	c.next = []error{ErrUnsettled}
	if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.Is(err, ErrUnsettled) || !h.up.Unsettled() {
		t.Fatalf("err = %v", err)
	}
	apply(t, h)
	if h.personaOnV1(t) != "persona 2" || h.up.Unsettled() || len(homes) != 0 || h.up.Stays() == "" {
		t.Fatalf("homes %q, stays %q", homes, h.up.Stays())
	}
	hs.noPut = nil
	apply(t, h)
	if h.persona(t, hs) != "persona 2" || h.up.Stays() != "" {
		t.Fatalf("stays %q", h.up.Stays())
	}
}

func TestFormer_AClonesFilesAreNotReadAgainForEveryRefusal(t *testing.T) {
	h, hs, _ := ofAnotherAccount(t)
	hs.noPut = &dataplane.Refused{Reason: "runway"}
	reads := 0
	hs.onRead = func([32]byte) { reads++ }
	var refused *dataplane.Refused
	for range 10 {
		if err := h.up.Apply(context.Background(), h.plaintexts()); !errors.As(err, &refused) || h.storage.uploadCount != 0 && h.up.Stays() != "" {
			t.Fatalf("err = %v", err)
		}
	}
	first := reads
	hs.noPut = nil
	apply(t, h)
	if first > 3 {
		t.Fatalf("%d reads for ten refusals", first)
	}
	h.skillsIn(t, hs, "mine")
}
