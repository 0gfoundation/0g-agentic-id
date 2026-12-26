package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"seal-verify/internal/framework"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
)

func inTempState(t *testing.T) {
	t.Helper()
	old := framework.StateDir
	framework.StateDir = t.TempDir()
	t.Cleanup(func() { framework.StateDir = old })
}

func version(n string) uploader.Version { return uploader.Version{Data: "0x" + n, Content: n} }

func TestOwnRecord(t *testing.T) {
	inTempState(t)
	const owner = "0x00000000000000000000000000000000000000C1"
	if _, ok := ownRecord("5ea1", owner); ok {
		t.Fatal("a record in an empty state dir")
	}
	newSyncedStore("5ea1", owner, syncedRecord{}, nil).allInSync(map[string]uploader.Version{"APPEND_SYSTEM.md": version("p1")})
	for _, c := range []struct {
		name, seal, owner string
		want              bool
	}{
		{"this agent's", "5ea1", owner, true},
		{"the same in other letters", "5EA1", strings.ToLower(owner), true},
		{"another agent's", "0bad", owner, false},
		{"from before a transfer", "5ea1", "0x00000000000000000000000000000000000000D2", false},
		{"the owner is not known", "5ea1", "", false},
	} {
		if _, ok := ownRecord(c.seal, c.owner); ok != c.want {
			t.Errorf("%s: %v, want %v", c.name, ok, c.want)
		}
	}
}

func TestSyncedRecordRoundTrip(t *testing.T) {
	inTempState(t)
	if _, ok := loadSynced(); ok {
		t.Fatal("loadSynced found a record in an empty state dir")
	}
	block := uint64(7)
	s := newSyncedStore("0x5ea1", "0xC1", syncedRecord{}, func() uint64 { return block })
	s.allInSync(map[string]uploader.Version{"framework": version("f1"), "APPEND_SYSTEM.md": version("p1")})
	block = 9
	s.inSync("APPEND_SYSTEM.md", version("p2"))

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

func TestSyncedRecordKnowsEveryVersionTheDiskHasTakenIn(t *testing.T) {
	inTempState(t)
	s := newSyncedStore("0x5ea1", "0xC1", syncedRecord{}, nil)
	s.allInSync(map[string]uploader.Version{"a": version("a1"), "b": version("b1")})
	want := func(what string, inSync map[string]string, known map[string][]string) {
		t.Helper()
		rec, _ := loadSynced()
		got := map[string][]string{}
		for role, list := range rec.Versions {
			for _, v := range list {
				if v.Data != "0x"+v.Content {
					t.Fatalf("%s: %+v", what, v)
				}
				got[role] = append(got[role], v.Content)
			}
		}
		if !reflect.DeepEqual(rec.Roles, inSync) || !reflect.DeepEqual(got, known) {
			t.Fatalf("%s: in sync %v, known %v", what, rec.Roles, got)
		}
	}
	want("read from the chain", map[string]string{"a": "a1", "b": "b1"}, map[string][]string{"a": {"a1"}, "b": {"b1"}})
	s.handIn(uploader.HandedIn{Changes: map[string]uploader.Version{"a": version("a2"), "b": {Content: "empty"}}})
	want("handed in", map[string]string{"a": "a1", "b": "b1"}, map[string][]string{"a": {"a1", "a2"}, "b": {"b1"}})
	s.handIn(uploader.HandedIn{Changes: map[string]uploader.Version{"a": version("a3")}})
	s.inSync("a", version("a2"))
	want("the first is on chain, the second may still come", map[string]string{"a": "a2", "b": "b1"}, map[string][]string{"a": {"a1", "a3", "a2"}, "b": {"b1"}})
	s.inSync("b", uploader.Version{Content: "empty"})
	want("a role leaves the chain", map[string]string{"a": "a2", "b": "empty"}, map[string][]string{"a": {"a1", "a3", "a2"}, "b": {"b1"}})

	rec, _ := loadSynced()
	forgetSynced(rec, []string{"b"})
	want("before a restore", map[string]string{"a": "a2"}, map[string][]string{"a": {"a1", "a3", "a2"}})
	next := newSyncedStore("0x5ea1", "0xC1", rec, nil)
	next.allInSync(map[string]uploader.Version{"a": version("a2"), "b": version("b2")})
	want("the next boot", map[string]string{"a": "a2", "b": "b2"}, map[string][]string{"a": {"a1", "a3", "a2"}, "b": {"b2"}})
	if len(rec.Versions["b"]) != 0 || len(rec.Versions["a"]) != 3 {
		t.Fatalf("the record handed over has changed: %v", rec.Versions)
	}

	for i := range 3 * uploader.MostVersions {
		s.handIn(uploader.HandedIn{Changes: map[string]uploader.Version{"a": version(fmt.Sprint(i))}})
	}
	if rec, _ = loadSynced(); len(rec.Versions["a"]) != uploader.MostVersions || rec.Versions["a"][uploader.MostVersions-1] != version(fmt.Sprint(3*uploader.MostVersions-1)) {
		t.Fatalf("%d versions kept", len(rec.Versions["a"]))
	}
	if content, ok := rec.contentOf("a", version(fmt.Sprint(3*uploader.MostVersions-2)).Data); !ok || content != fmt.Sprint(3*uploader.MostVersions-2) {
		t.Fatalf("content %q, %v", content, ok)
	}
	if _, ok := rec.contentOf("b", "0xa1"); ok {
		t.Fatal("a version of another role is known")
	}
}

func TestSyncedRecordOnAFullDisk(t *testing.T) {
	inTempState(t)
	full := errors.New("no space left on device")
	write := writeState
	t.Cleanup(func() { writeState = write })
	s := newSyncedStore("0x5ea1", "0xC1", syncedRecord{}, nil)
	writeState = func(string, []byte) error { return full }
	s.allInSync(map[string]uploader.Version{"a": version("a1")})
	if _, ok := loadSynced(); ok || !errors.Is(s.trouble(), full) {
		t.Fatalf("no file to write over: %v", s.trouble())
	}
	writeState = write
	if err := s.trouble(); err != nil {
		t.Fatalf("not written again when there is room: %v", err)
	}
	if rec, ok := loadSynced(); !ok || rec.Roles["a"] != "a1" {
		t.Fatalf("record %+v", rec)
	}
	size := func() int64 {
		st, err := os.Stat(framework.StatePath(syncedStateFile))
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	before := size()
	writeState = func(string, []byte) error { return full }
	for i := range uploader.MostVersions {
		s.handIn(uploader.HandedIn{Changes: map[string]uploader.Version{"a": {Data: "0x" + strings.Repeat("ab", 32), Content: strings.Repeat("cd", 32)}, "b": {Data: fmt.Sprintf("0x%064x", i), Content: strings.Repeat("ef", 32)}}})
	}
	rec, ok := loadSynced()
	if err := s.trouble(); err != nil || !ok || len(rec.Versions["b"]) != uploader.MostVersions || size() != before {
		t.Fatalf("on a full disk: %v, %d versions, %d bytes, before %d", err, len(rec.Versions["b"]), size(), before)
	}
	s.inSync("a", version("a1"))
	if rec, ok = loadSynced(); !ok || rec.Roles["a"] != "a1" {
		t.Fatalf("a shorter record over a longer one: %+v, %v", rec.Roles, ok)
	}
	forgetSynced(rec, []string{"b"})
	if rec, ok = loadSynced(); !ok || len(rec.Versions["b"]) != 0 {
		t.Fatal("a role being restored is still known")
	}
}

func TestSyncedRecordUnparseableKeepsNothing(t *testing.T) {
	inTempState(t)
	if err := framework.WriteState(syncedStateFile, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadSynced(); ok {
		t.Fatal("an unparseable record was accepted")
	}
}

func TestStartRecord(t *testing.T) {
	inTempState(t)
	agent := state.New()
	agent.SeedChainSnapshot("APPEND_SYSTEM.md", "p2", "0xroot2")
	agent.SeedChainSnapshot("memory/", "empty", "")
	known := syncedRecord{Versions: map[string][]uploader.Version{"APPEND_SYSTEM.md": {{Data: "0xroot1", Content: "p1"}}}}
	s := startRecord("0x5ea1", "0xC1", agent, []framework.RoleSpec{{Name: "APPEND_SYSTEM.md"}, {Name: "memory/"}}, known, nil)
	rec, ok := loadSynced()
	want := map[string][]uploader.Version{"APPEND_SYSTEM.md": {{Data: "0xroot1", Content: "p1"}, {Data: "0xroot2", Content: "p2"}}}
	if !ok || !reflect.DeepEqual(rec.Versions, want) || !reflect.DeepEqual(rec.Roles, map[string]string{"APPEND_SYSTEM.md": "p2", "memory/": "empty"}) {
		t.Fatalf("record %+v", rec)
	}
	versions := s.versions()
	if !reflect.DeepEqual(versions, want) {
		t.Fatalf("versions %v", versions)
	}
	versions["APPEND_SYSTEM.md"][0].Content = "changed"
	if s.versions()["APPEND_SYSTEM.md"][0].Content != "p1" {
		t.Fatal("whoever asks for the versions can change them")
	}
}

// evoFake answers EvolutionFor for diskContent.
type evoFake struct {
	framework.Framework
	b   []byte
	err error
}

func (f evoFake) EvolutionFor(context.Context, string) ([]byte, error) { return f.b, f.err }

func TestDiskContent(t *testing.T) {
	b, got, err := diskContent(context.Background(), evoFake{b: []byte("persona")}, "APPEND_SYSTEM.md")
	if want := sha256Hex([]byte("persona")); got != want || string(b) != "persona" || err != nil {
		t.Fatalf("diskContent = %q, %q, %v", b, got, err)
	}
	if _, got, err := diskContent(context.Background(), evoFake{err: errors.New("busy")}, "APPEND_SYSTEM.md"); got != "" || err == nil {
		t.Fatalf("diskContent on a read error = %q, %v", got, err)
	}
}

// A role a boot restores from chain leaves the record before the restore
// begins: a boot that dies part-way keeps nothing of it.
func TestForgetSyncedDropsTheRolesRestored(t *testing.T) {
	inTempState(t)
	s := newSyncedStore("0xseal", "0xowner", syncedRecord{}, nil)
	s.allInSync(map[string]uploader.Version{"APPEND_SYSTEM.md": version("aaaa"), "skills/": version("bbbb")})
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
	if _, known := rec.contentOf("skills/", "0xbbbb"); known {
		t.Fatal("a role being restored would be kept")
	}
}

func TestSyncedRecordSaysWhetherASaveMayBeOpen(t *testing.T) {
	was := framework.StateDir
	framework.StateDir = t.TempDir()
	t.Cleanup(func() { framework.StateDir = was })
	is := func(s *syncedStore, open bool, content string) bool {
		rec, ok := loadSynced()
		if !ok {
			t.Fatal("no record")
		}
		isOpen, may := s.isOpen()
		says := func(may []uploader.HandedIn) string {
			said := ""
			for _, h := range may {
				said += h.Version + h.Changes["skills/"].Content
			}
			return said
		}
		return isOpen == open && rec.Open == open && says(may) == content && says(rec.HandedIn) == content
	}
	one := func(content string) uploader.HandedIn {
		return uploader.HandedIn{Version: "v", Changes: map[string]uploader.Version{"skills/": {Data: "0x" + content, Content: content}}}
	}
	s := newSyncedStore("0x5ea1", "0xC1", syncedRecord{}, nil)
	s.handIn(one("c"))
	if !is(s, true, "vc") {
		t.Fatal("a save that is handed in is not open")
	}
	rec, _ := loadSynced()
	next := newSyncedStore("0x5ea1", "0xC1", rec, nil)
	next.allInSync(map[string]uploader.Version{"skills/": {Data: "0x00", Content: "b"}})
	if !is(next, true, "vc") {
		t.Fatal("the next boot does not know of it")
	}
	next.handIn(one("d"))
	if !is(next, true, "vcvd") {
		t.Fatal("either of them may be open")
	}
	next.setOpen(true, []uploader.HandedIn{one("c")})
	if !is(next, true, "vc") {
		t.Fatal("it names one that nobody took")
	}
	next.setOpen(false, nil)
	if !is(next, false, "") {
		t.Fatal("open for ever")
	}
	for n := range 3 * mostHandedIn {
		next.handIn(one(strconv.Itoa(n % 10)))
	}
	if _, may := next.isOpen(); len(may) != mostHandedIn || may[mostHandedIn-1].Changes["skills/"].Content != strconv.Itoa((3*mostHandedIn-1)%10) {
		t.Fatalf("%d are kept: %v", len(may), may)
	}
}
