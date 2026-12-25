package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"seal-verify/internal/framework"
	"seal-verify/internal/state"
)

func TestKeepsUncommitted(t *testing.T) {
	const (
		seal  = "0x5ea1"
		owner = "0x00000000000000000000000000000000000000C1"
		role  = "APPEND_SYSTEM.md"
		chain = "c0ffee"
		disk  = "d15c"
	)
	rec := syncedRecord{SealID: seal, Owner: owner, Roles: map[string]string{role: chain}}
	handed := syncedRecord{SealID: seal, Owner: owner, Roles: map[string]string{role: "0ld"}, Handed: map[string][]string{role: {"first", chain, "last"}}}
	cases := []struct {
		name  string
		rec   syncedRecord
		ok    bool
		owner string
		chain string
		disk  string
		want  bool
	}{
		{"edited after the last commit, chain unchanged", rec, true, owner, chain, disk, true},
		{"owner address in another case", rec, true, "0x00000000000000000000000000000000000000c1", chain, disk, true},
		{"disk as on chain", rec, true, owner, chain, chain, false},
		{"chain moved since", rec, true, owner, "beef", disk, false},
		{"no record", syncedRecord{}, false, owner, chain, disk, false},
		{"record of another agent", syncedRecord{SealID: "0x0bad", Owner: owner, Roles: rec.Roles}, true, owner, chain, disk, false},
		{"record from before a transfer", rec, true, "0x00000000000000000000000000000000000000D2", chain, disk, false},
		{"owner unknown", rec, true, "", chain, disk, false},
		{"role not in the record", syncedRecord{SealID: seal, Owner: owner, Roles: map[string]string{}}, true, owner, chain, disk, false},
		{"disk unreadable", rec, true, owner, chain, "", false},
		{"edited after a commit that landed unseen", handed, true, owner, chain, disk, true},
		{"the first of several handed in", handed, true, owner, "first", disk, true},
		{"the last of several handed in", handed, true, owner, "last", disk, true},
		{"the commit handed in did not land", handed, true, owner, "0ld", disk, true},
		{"handed in, and the chain is elsewhere", handed, true, owner, "beef", disk, false},
		{"handed in before a transfer", handed, true, "0x00000000000000000000000000000000000000D2", chain, disk, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := keepsUncommitted(c.rec, c.ok, seal, c.owner, role, c.chain, c.disk); got != c.want {
				t.Fatalf("keepsUncommitted = %v, want %v", got, c.want)
			}
		})
	}
}

func TestSyncedRecordRoundTrip(t *testing.T) {
	old := framework.StateDir
	framework.StateDir = t.TempDir()
	defer func() { framework.StateDir = old }()

	if _, ok := loadSynced(); ok {
		t.Fatal("loadSynced found a record in an empty state dir")
	}
	block := uint64(7)
	s := newSyncedStore("0x5ea1", "0xC1", func() uint64 { return block })
	s.setAll(map[string]string{"framework": "f1", "APPEND_SYSTEM.md": "p1"})
	block = 9
	s.set("APPEND_SYSTEM.md", "p2")

	rec, ok := loadSynced()
	if !ok {
		t.Fatal("loadSynced found no record after a write")
	}
	if rec.SealID != "0x5ea1" || rec.Owner != "0xC1" || rec.Block != 9 {
		t.Fatalf("record names %q / %q, block %d", rec.SealID, rec.Owner, rec.Block)
	}
	for seal, want := range map[string]uint64{"0x5EA1": 9, "0x0bad": 0} {
		if got := lastSeenBlock(seal); got != want {
			t.Fatalf("lastSeenBlock(%s) = %d, want %d", seal, got, want)
		}
	}
	if rec.Roles["framework"] != "f1" || rec.Roles["APPEND_SYSTEM.md"] != "p2" {
		t.Fatalf("record roles %v, want framework=f1 APPEND_SYSTEM.md=p2", rec.Roles)
	}
}

func TestSyncedRecordRemembersWhatWasHandedIn(t *testing.T) {
	old := framework.StateDir
	framework.StateDir = t.TempDir()
	defer func() { framework.StateDir = old }()

	s := newSyncedStore("0x5ea1", "0xC1", nil)
	s.setAll(map[string]string{"a": "a1", "b": "b1"})
	want := func(what string, roles map[string]string, handed map[string][]string) {
		t.Helper()
		if rec, _ := loadSynced(); !reflect.DeepEqual(rec.Roles, roles) || len(rec.Handed)+len(handed) > 0 && !reflect.DeepEqual(rec.Handed, handed) {
			t.Fatalf("%s: record %+v", what, rec)
		}
	}
	s.handIn(map[string]string{"a": "a2", "b": "b2"})
	want("handed in", map[string]string{"a": "a1", "b": "b1"}, map[string][]string{"a": {"a2"}, "b": {"b2"}})
	s.handIn(map[string]string{"a": "a3"})
	undo := s.handIn(map[string]string{"a": "a1"})
	want("three open", map[string]string{"a": "a1", "b": "b1"}, map[string][]string{"a": {"a2", "a3", "a1"}, "b": {"b2"}})
	undo()
	want("the third refused", map[string]string{"a": "a1", "b": "b1"}, map[string][]string{"a": {"a2", "a3"}, "b": {"b2"}})
	undo = s.handIn(map[string]string{"a": "a3"})
	undo()
	want("the second again, refused, and still open from before", map[string]string{"a": "a1", "b": "b1"}, map[string][]string{"a": {"a2", "a3"}, "b": {"b2"}})
	s.set("a", "a2")
	want("the first is on chain, the second may still come", map[string]string{"a": "a2", "b": "b1"}, map[string][]string{"a": {"a3"}, "b": {"b2"}})
	s.set("a", "a9")
	want("another one is on chain", map[string]string{"a": "a9", "b": "b1"}, map[string][]string{"a": {"a3"}, "b": {"b2"}})
	s.set("a", "a3")
	want("the second too", map[string]string{"a": "a3", "b": "b1"}, map[string][]string{"b": {"b2"}})

	rec, _ := loadSynced()
	next := newSyncedStore("0x5ea1", "0xC1", nil)
	next.stillHanded(rec, []string{"b"})
	next.setAll(map[string]string{"a": "a3", "b": "b1"})
	want("the next boot kept b", map[string]string{"a": "a3", "b": "b1"}, map[string][]string{"b": {"b2"}})
	next = newSyncedStore("0x5ea1", "0xC1", nil)
	next.stillHanded(rec, []string{"a"})
	next.setAll(map[string]string{"a": "a3", "b": "b2"})
	want("the next boot restored b", map[string]string{"a": "a3", "b": "b2"}, nil)

	forgetSynced(rec, []string{"b"})
	want("before a restore", map[string]string{"a": "a3"}, nil)
	for i := range 3 * mostHanded {
		s.handIn(map[string]string{"a": fmt.Sprint(i)})
	}
	if rec, _ = loadSynced(); len(rec.Handed["a"]) != mostHanded || rec.Handed["a"][mostHanded-1] != fmt.Sprint(3*mostHanded-1) {
		t.Fatalf("%d versions kept", len(rec.Handed["a"]))
	}
}

func TestSyncedRecordUnparseableKeepsNothing(t *testing.T) {
	old := framework.StateDir
	framework.StateDir = t.TempDir()
	defer func() { framework.StateDir = old }()

	if err := framework.WriteState(syncedStateFile, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadSynced(); ok {
		t.Fatal("an unparseable record was accepted")
	}
}

// A confirmed commit moves the record to the committed content (the hook
// state.RecordChainUpload calls).
func TestSyncedRecordFollowsCommits(t *testing.T) {
	old := framework.StateDir
	framework.StateDir = t.TempDir()
	defer func() { framework.StateDir = old }()

	agent := state.New()
	agent.SeedChainSnapshot("APPEND_SYSTEM.md", "p1", "0xroot1")
	s := newSyncedStore("0x5ea1", "0xC1", nil)
	s.setAll(map[string]string{"APPEND_SYSTEM.md": agent.ChainEntry("APPEND_SYSTEM.md").ContentHash})
	agent.SetChainUploadHook(s.set)

	agent.RecordChainUpload("APPEND_SYSTEM.md", "p2", "0xroot2")
	rec, ok := loadSynced()
	if !ok || rec.Roles["APPEND_SYSTEM.md"] != "p2" {
		t.Fatalf("record after a commit = %v (ok=%v), want APPEND_SYSTEM.md=p2", rec.Roles, ok)
	}
}

// evoFake answers EvolutionFor for diskContentHash.
type evoFake struct {
	framework.Framework
	b   []byte
	err error
}

func (f evoFake) EvolutionFor(context.Context, string) ([]byte, error) { return f.b, f.err }

func TestDiskContentHash(t *testing.T) {
	if got, want := diskContentHash(context.Background(), evoFake{b: []byte("persona")}, "APPEND_SYSTEM.md"), sha256Hex([]byte("persona")); got != want {
		t.Fatalf("diskContentHash = %q, want %q", got, want)
	}
	if got := diskContentHash(context.Background(), evoFake{err: errors.New("busy")}, "APPEND_SYSTEM.md"); got != "" {
		t.Fatalf("diskContentHash on a read error = %q, want \"\"", got)
	}
}

// A role a boot restores from chain leaves the record before the restore
// begins: a boot that dies part-way keeps nothing of it.
func TestForgetSyncedDropsTheRolesRestored(t *testing.T) {
	old := framework.StateDir
	framework.StateDir = t.TempDir()
	defer func() { framework.StateDir = old }()

	s := newSyncedStore("0xseal", "0xowner", nil)
	s.setAll(map[string]string{"APPEND_SYSTEM.md": "aaaa", "skills/": "bbbb"})
	rec, ok := loadSynced()
	if !ok {
		t.Fatal("no record")
	}
	forgetSynced(rec, []string{"skills/"})
	rec, ok = loadSynced()
	if !ok || rec.Roles["APPEND_SYSTEM.md"] != "aaaa" {
		t.Fatalf("record %+v", rec)
	}
	if _, has := rec.Roles["skills/"]; has {
		t.Fatalf("restored role still recorded: %+v", rec)
	}
	// So the next boot does not keep a partial skills/ copy.
	if keepsUncommitted(rec, ok, "0xseal", "0xowner", "skills/", "bbbb", "partial") {
		t.Fatal("a role being restored would be kept")
	}
}
