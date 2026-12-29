package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/datahash"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/commit"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/manifest"
	"seal-verify/internal/settings"
	"seal-verify/internal/state"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

func (w *modelWorld) startAgain(t *testing.T) {
	t.Helper()
	w.died("by the test")
	if w.boot(0, false); w.proc == nil {
		t.Fatalf("it does not start:\n  %s", strings.Join(w.log, "\n  "))
	}
}

func (w *modelWorld) resets(t *testing.T) map[string]string {
	t.Helper()
	w.died("by the test")
	w.newBox()
	if w.boot(0, false); w.proc == nil {
		t.Fatalf("the new container does not start:\n  %s", strings.Join(w.log, "\n  "))
	}
	return w.disk.files()
}

func TestStart_WithNothingChangedLeavesTheDiskAloneAndReadsNothing(t *testing.T) {
	w := savedWorld(t, false)
	w.writes("skills/s0.md", "#!/bin/sh")
	w.writes("memory/m1.md", "")
	script := filepath.Join(w.disk.dir, "skills/s0.md")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := w.save(w.proc, true); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(script)
	if err != nil {
		t.Fatal(err)
	}
	w.rel.requests = 0
	w.startAgain(t)
	after, err := os.Stat(script)
	if err != nil || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) || w.rel.requests != 0 {
		t.Fatalf("%v, mode %v, was %v; the storage was asked %d times", err, after.Mode(), before.Mode(), w.rel.requests)
	}
	if err := w.save(w.proc, true); err != nil || len(w.att.rows) != 1 {
		t.Fatalf("%v, %d saves", err, len(w.att.rows))
	}
}

func TestStart_TheOwnerIsReadPatientlyOrNotAtAll(t *testing.T) {
	w := savedWorld(t, false)
	w.writes("APPEND_SYSTEM.md", "edited after the last save")
	w.chain.fails = map[string]int{"ownerOf": 5}
	w.startAgain(t)
	if got := w.disk.files()["APPEND_SYSTEM.md"]; got != "edited after the last save" {
		t.Fatalf("the persona is %q", got)
	}
	rec, _ := loadSynced()
	if rec.Owner == "" {
		t.Fatal("the record names no owner")
	}
	w.died("by the test")
	w.chain.fails = map[string]int{"ownerOf": 1 << 20}
	within := openWithin
	openWithin = 50 * time.Millisecond
	t.Cleanup(func() { openWithin = within })
	_, err := chainBootstrap(w.servers[len(w.servers)-3].URL, modelContract, w.sealID, w.seal, nil, "http://indexer", 0, nil)
	if err == nil || !isTransient(err) || !strings.Contains(err.Error(), "ownerOf(42)") {
		t.Fatalf("err = %v", err)
	}
}

func TestStart_EverythingWasErasedWhileItSlept(t *testing.T) {
	w := savedWorld(t, false)
	w.writes("memory/m2.md", "the only copy is on the disk now")
	if err := w.save(w.proc, false); err != nil {
		t.Fatal(err)
	}
	want := w.disk.files()
	w.died("by the test")
	w.rel.files["mine"] = map[common.Hash][]byte{}
	w.startAgain(t)
	if err := w.save(w.proc, true); err != nil {
		t.Fatal(err)
	}
	if got := w.onChain(); fmt.Sprint(got) != fmt.Sprint(want) || fmt.Sprint(w.disk.files()) != fmt.Sprint(want) {
		t.Fatalf("on chain %v, want %v", got, want)
	}
	if got := w.resets(t); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("a new container has %v, want %v", got, want)
	}
}

func oldRecord(t *testing.T) {
	t.Helper()
	b, err := framework.ReadState(syncedStateFile)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	delete(rec, "versions")
	delete(rec, "block")
	if b, err = json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
	if err := framework.WriteState(syncedStateFile, b); err != nil {
		t.Fatal(err)
	}
}

func TestStart_ARecordFromBeforeStorageV2(t *testing.T) {
	for _, erased := range []bool{false, true} {
		w := savedWorld(t, false)
		w.writes("APPEND_SYSTEM.md", "edited after the last save")
		w.died("by the test")
		oldRecord(t)
		w.settled = false
		if erased {
			w.rel.files["mine"] = map[common.Hash][]byte{}
		}
		if w.boot(0, false); w.proc == nil {
			t.Fatalf("erased %v: no start:\n  %s", erased, strings.Join(w.log, "\n  "))
		}
		want := w.disk.files()
		if want["APPEND_SYSTEM.md"] != "edited after the last save" || want["memory/m0.md"] != "m0.md 0" {
			t.Fatalf("erased %v: the disk has %v", erased, want)
		}
		if err := w.save(w.proc, true); err != nil {
			t.Fatal(err)
		}
		if got := w.onChain(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("erased %v: on chain %v, want %v", erased, got, want)
		}
		w.settled = true
		w.startAgain(t)
	}
}

func TestStart_SomebodyElsesDiskIsNotKept(t *testing.T) {
	w := savedWorld(t, false)
	w.writes("APPEND_SYSTEM.md", "the former owner's words")
	w.died("by the test")
	rec, ok := loadSynced()
	if !ok {
		t.Fatal("no record")
	}
	rec.Owner = "0x00000000000000000000000000000000000000D2"
	if err := writeRecord(rec); err != nil {
		t.Fatal(err)
	}
	w.settled = false
	w.boot(0, false)
	if got := w.disk.files()["APPEND_SYSTEM.md"]; got != "persona 0" {
		t.Fatalf("the persona is %q", got)
	}
}

func TestStart_ANewerVersionOfAnotherContainerIsTaken(t *testing.T) {
	w := savedWorld(t, false)
	here, there := w.disk, w.stateDir
	w.resets(t)
	w.writes("APPEND_SYSTEM.md", "written in another container")
	w.writes("memory/m0.md", "changed in another container")
	if err := w.save(w.proc, false); err != nil {
		t.Fatal(err)
	}
	w.died("by the test")
	w.disk, w.stateDir, w.settled = here, there, false
	w.disk.write("memory/m1.md", "an edit made here")
	w.note("memory/m1.md", "an edit made here")
	w.rel.refuse = "no_funds"
	before := fmt.Sprint(w.disk.files())
	if w.boot(0, false); w.proc != nil || fmt.Sprint(w.disk.files()) != before {
		t.Fatal("it starts from its own older disk because the storage does not answer")
	}
	w.rel.refuse = ""
	if w.boot(0, false); w.proc == nil {
		t.Fatal("no start")
	}
	got := w.disk.files()
	if got["APPEND_SYSTEM.md"] != "written in another container" || got["memory/m0.md"] != "changed in another container" {
		t.Fatalf("the disk has %v", got)
	}
}

func TestStart_ADiskThatIsWhatTheChainHasStaysWithoutARecordToo(t *testing.T) {
	w := savedWorld(t, false)
	w.died("by the test")
	persona, then := filepath.Join(w.disk.dir, "APPEND_SYSTEM.md"), time.Now().Add(-time.Hour)
	if err := errors.Join(os.Chtimes(persona, then, then), os.Remove(filepath.Join(w.stateDir, syncedStateFile))); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(persona)
	if err != nil {
		t.Fatal(err)
	}
	w.settled = false
	if w.boot(0, false); w.proc == nil {
		t.Fatal("no start")
	}
	if after, err := os.Stat(persona); err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("written again: %v", err)
	}
}

func TestStart_ARestoreThatDiesHalfWayIsDoneAgain(t *testing.T) {
	half := 0
	for request := 1; request < 40; request++ {
		w := savedWorld(t, false)
		for i := range 4 {
			w.writes(fmt.Sprintf("memory/m%d.md", i), fmt.Sprintf("memory %d", i))
		}
		if err := w.save(w.proc, false); err != nil {
			t.Fatal(err)
		}
		want := w.disk.files()
		w.died("by the test")
		w.settled = false
		if err := os.RemoveAll(filepath.Join(w.disk.dir, "memory")); err != nil {
			t.Fatal(err)
		}
		w.disk.illegible = "memory/"
		if w.boot(request, true); w.proc != nil {
			break
		}
		left := len(want) - len(w.disk.files())
		if left == 0 || left == 4 {
			continue
		}
		half++
		w.disk.illegible, w.settled = "", false
		if w.boot(0, false); w.proc == nil {
			t.Fatal("no start")
		}
		if got := w.disk.files(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("cut off at request %d: the disk has %v, want %v", request, got, want)
		}
	}
	if half == 0 {
		t.Fatal("it never died half way; the test proves nothing")
	}
}

func startedWhileASaveIsOpen(t *testing.T) *modelWorld {
	t.Helper()
	w := savedWorld(t, false)
	w.att.stuck, w.patient = true, false
	w.proc.saving.once.Do(func() { close(w.proc.saving.hurry) })
	w.writes("APPEND_SYSTEM.md", "handed in before the restart")
	if err := w.save(w.proc, false); !errors.Is(err, uploader.ErrUnsettled) {
		t.Fatalf("err = %v", err)
	}
	w.rnd = staysOpen()
	w.startAgain(t)
	if len(w.att.opens()) != 1 {
		t.Fatal("the save is not open any more; the test proves nothing")
	}
	return w
}

func TestStart_ASaveOfTheBootBeforeThatLandsLaterIsItsOwn(t *testing.T) {
	w := startedWhileASaveIsOpen(t)
	if !w.proc.saving.upload.Unsettled() {
		t.Fatal("it does not know that one may be open")
	}
	w.att.stuck = false
	w.att.carryOutAll()
	if err := w.save(w.proc, true); err != nil || len(w.att.rows) != 1 || w.proc.saving.upload.Unsettled() {
		t.Fatalf("%v, %d saves", err, len(w.att.rows))
	}
}

func TestStart_WhatWasTakenBackAfterARestartStaysTakenBack(t *testing.T) {
	w := startedWhileASaveIsOpen(t)
	w.writes("APPEND_SYSTEM.md", "persona 0")
	if err := w.save(w.proc, true); err != nil || !w.proc.saving.upload.Unsettled() {
		t.Fatalf("%v; the chain has the same as the disk, and a save is open", err)
	}
	if err := w.proc.saving.upload.HandInLast(w.ctx, func() map[string][]byte { return w.proc.saving.watch.Read(w.ctx) }); !errors.Is(err, uploader.ErrUnsettled) || len(w.att.rows) != 2 {
		t.Fatalf("%v, %d saves", err, len(w.att.rows))
	}
	w.att.stuck = false
	w.att.carryOutAll()
	if got := w.resets(t)["APPEND_SYSTEM.md"]; got != "persona 0" {
		t.Fatalf("the new container has %q", got)
	}
}

func manyFiles(w *modelWorld, n int) {
	priv, _ := crypto.ToECDSA(w.seal)
	dk, _ := dataplane.NewDataKey()
	sk, _ := dataplane.SealDataKey(dk, crypto.CompressPubkey(&priv.PublicKey))
	files := []uploader.File{}
	put := func(plain []byte) (common.Hash, int) {
		ct, _ := dataplane.Encrypt(plain, dk)
		sum, _ := datahash.Compute(bytes.NewReader(ct), int64(len(ct)), modelChunk)
		h := common.Hash(sum.DataHash)
		w.rel.files["mine"][h] = ct
		w.att.told["0x"+hex.EncodeToString(h[:])] = int64(len(ct))
		files = append(files, uploader.File{Account: "mine", Hash: "0x" + hex.EncodeToString(h[:]), Size: len(ct)})
		return h, len(ct)
	}
	m := manifest.New()
	for i := range n {
		content := []byte(fmt.Sprintf("memory number %d", i))
		h, size := put(content)
		m.Entries = append(m.Entries, manifest.Entry{Path: fmt.Sprintf("n%05d.md", i), Kind: manifest.EntryFile, ContentHash: manifest.HashHex(content), Size: len(content),
			StoragePtr: manifest.StoragePtr{RootHash: "0x" + hex.EncodeToString(h[:]), Size: size}})
	}
	pt, _ := m.Marshal()
	h, size := put(pt)
	entries := []chain.IntelligentData{{DataHash: h, DataDescription: fmt.Sprintf(`{"role":"memory/","storage_ptr":{"root_hash":"0x%x","indexer":"https://relayer","size":%d,"storage":"0g-storage-v2"},"encryption":"AES-GCM-256"}`, h, size)}}
	w.chain.versions = []modelVersion{{block: 90, entries: entries, keys: [][]byte{sk}}}
	w.att.lists = map[string][]uploader.File{commit.Digest(entries): files}
	w.att.max = 1 << 30
}

func worldOfManyFiles(t *testing.T, n int) *modelWorld {
	t.Helper()
	w := newModelWorld(t, 7, rand.New(rand.NewSource(7)), false, false)
	w.history = map[string][]string{}
	manyFiles(w, n)
	t.Cleanup(w.close)
	return w
}

func (w *modelWorld) memories() []string {
	list, _ := os.ReadDir(w.disk.path("memory/", ""))
	names := []string{}
	for _, e := range list {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

func TestStart_ReadsSeveralFilesAtOnce(t *testing.T) {
	inAHurry(t)
	const n = 200
	w := worldOfManyFiles(t, n)
	w.rel.delay = 10 * time.Millisecond
	began := time.Now()
	if w.boot(0, false); w.proc == nil {
		t.Fatal("no start")
	}
	if len(w.memories()) != n || w.rel.most < 2 || w.rel.most > filesAtOnceV2 {
		t.Fatalf("%d files, %d requests at once at most", len(w.memories()), w.rel.most)
	}
	if took, oneByOne := time.Since(began), time.Duration(w.rel.requests)*w.rel.delay; took > oneByOne/2 {
		t.Fatalf("%d requests of %s take %s", w.rel.requests, w.rel.delay, took)
	}
	w.rel.requests = 0
	w.settled = true
	w.startAgain(t)
	if w.rel.requests != 0 {
		t.Fatalf("%d requests although nothing has changed", w.rel.requests)
	}
	w.rel.most = 0
	w.disk.write("memory/n00000.md", "changed")
	if err := w.save(w.proc, false); err != nil {
		t.Fatal(err)
	}
	if w.rel.requests < n || w.rel.most < 2 || w.rel.most > filesAtOnce {
		t.Fatalf("the first save asks %d times, %d at once", w.rel.requests, w.rel.most)
	}
	w.rel.requests = 0
	w.disk.write("memory/n00000.md", "changed again")
	if err := w.save(w.proc, false); err != nil || w.rel.requests > 20 {
		t.Fatalf("the next one asks %d times, %v", w.rel.requests, err)
	}
}

func TestStart_GoesOnWhereTheOneBeforeWasCutOff(t *testing.T) {
	inAHurry(t)
	const n = 120
	w := worldOfManyFiles(t, n)
	starts, had := 0, 0
	for ; w.proc == nil; starts++ {
		if starts > 10 {
			t.Fatalf("%d starts, %d files", starts, len(w.memories()))
		}
		w.boot(100, false)
		now := len(w.memories())
		if w.proc == nil && now <= had {
			t.Fatalf("start %d has %d files, the one before it had %d", starts+1, now, had)
		}
		had = now
	}
	if starts < 2 || had != n {
		t.Fatalf("%d starts, %d files", starts, had)
	}
	for _, name := range w.memories() {
		var i int
		if _, err := fmt.Sscanf(name, "n%d.md", &i); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(w.disk.path("memory/", name)); string(got) != fmt.Sprintf("memory number %d", i) {
			t.Fatalf("%s holds %q", name, got)
		}
	}
}

func TestStart_EndsWhenNothingComesAndNotBefore(t *testing.T) {
	inAHurry(t)
	idle := restoreIdle
	restoreIdle = 150 * time.Millisecond
	t.Cleanup(func() { restoreIdle = idle })
	w := worldOfManyFiles(t, 160)
	w.rel.delay = 20 * time.Millisecond
	began := time.Now()
	if w.boot(0, false); w.proc == nil || time.Since(began) < 2*restoreIdle {
		t.Fatalf("a start that takes longer than %s in all: %v after %s", restoreIdle, w.proc != nil, time.Since(began))
	}
	w = worldOfManyFiles(t, 3)
	w.rel.delay = time.Hour
	var err error
	framework.StateDir = w.stateDir
	gate := &modelGate{frozen: make(chan struct{}), over: w.over}
	srv := w.serve(gate)
	dataplane.UseV2(w.storage(srv[2].URL))
	res, err := chainBootstrap(srv[0].URL, modelContract, w.sealID, w.seal, nil, "http://indexer", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		_, _, err := restoreRoles(context.Background(), w.disk, w.disk, state.New(), res, w.sealID)
		ended <- err
	}()
	select {
	case err := <-ended:
		if !isTransient(err) || !strings.Contains(err.Error(), "nothing has come from the storage for 150ms") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waits for ever")
	}
}

type seedDisk struct {
	*modelDisk
	seeds []string
}

func (d *seedDisk) SeededSettings() (settings.Doc, bool) { return settings.Doc{}, false }

func (d *seedDisk) SeedFromLegacy(role string, read func() ([]byte, error)) error {
	b, err := read()
	if err == nil {
		d.seeds = append(d.seeds, role+"="+string(b))
	}
	return err
}

func TestLegacyRoles_AreTakenInOnce(t *testing.T) {
	ctx := context.Background()
	entries := []decryptedEntry{{Role: "persona", Plaintext: []byte("the mint's")}, {Role: "APPEND_SYSTEM.md"}, {Role: uploader.UpstreamRole}}
	declared := map[string]bool{"APPEND_SYSTEM.md": true}
	for _, c := range []struct {
		name           string
		own, haveModel bool
		persona        string
		seeds          []string
	}{
		{"a new container", false, false, "the mint's", nil},
		{"a start of the same one", true, true, "the agent's", nil},
		{"a start of the same one without settings", true, false, "the agent's", []string{"persona=the mint's"}},
	} {
		d := &seedDisk{modelDisk: &modelDisk{dir: t.TempDir()}}
		d.write("APPEND_SYSTEM.md", "the agent's")
		if _, err := takeInLegacyRoles(ctx, d, d, state.New(), entries, declared, c.own, c.haveModel, "0xseal", "0xowner"); err != nil {
			t.Fatal(err)
		}
		if got := d.files()["APPEND_SYSTEM.md"]; got != c.persona || !slices.Equal(d.seeds, c.seeds) {
			t.Fatalf("%s: persona %q, settings from %v", c.name, got, d.seeds)
		}
	}
}

func TestLegacyRoles_WhatTheyFilledIsNotOnChainYet(t *testing.T) {
	was := framework.StateDir
	framework.StateDir = t.TempDir()
	t.Cleanup(func() { framework.StateDir = was })
	d := &modelDisk{dir: t.TempDir()}
	for _, c := range []struct {
		persona string
		own     bool
	}{{"the mint's", false}, {"", true}, {"the agent's", true}} {
		if c.own {
			d.write("APPEND_SYSTEM.md", c.persona)
		}
		entries := []decryptedEntry{{Role: "persona", DataHash: [32]byte{7}, Plaintext: []byte("the mint's")}}
		agent := state.New()
		known, own, err := restoreRoles(context.Background(), d, d, agent, &chainBootstrapResult{entries: entries, owner: "0xowner"}, "0xseal")
		if err != nil || own != c.own {
			t.Fatalf("own %v, %v", own, err)
		}
		made, err := takeInLegacyRoles(context.Background(), d, d, agent, entries, map[string]bool{}, own, true, "0xseal", "0xowner")
		if err != nil || (made == nil) != own {
			t.Fatalf("made %v, %v", made, err)
		}
		if !own {
			known.MadeFrom = made
		}
		from := uploader.MadeFrom{Content: sha256Hex([]byte("the mint's")), Entries: fmt.Sprintf("persona=0x%x", entries[0].DataHash)}
		if got := startRecord("0xseal", "0xowner", agent, d.Roles(), known, nil).madeFrom(); len(got) != 1 || got["APPEND_SYSTEM.md"] != from {
			t.Fatalf("own %v: made from %v, want %v", own, got, from)
		}
		if got := d.files()["APPEND_SYSTEM.md"]; got != c.persona {
			t.Fatalf("persona %q, want %q", got, c.persona)
		}
		w := watcher.New(d, agent, watcher.Config{})
		if w.Read(context.Background()); !agent.HasChanges() || agent.ChainEntry("memory/").ContentHash != sha256Hex(d.Defaults("memory/")) {
			t.Fatalf("persona %q: nothing to save", c.persona)
		}
	}
}

func TestFetch_SaysWhatIsGoneAndWhatIsOnlyAway(t *testing.T) {
	w := savedWorld(t, false)
	dk, _ := dataplane.NewDataKey()
	at := dataplane.Location{V2: true}
	_, err := fetch(context.Background(), "persona", common.Hash{1}.Hex(), dk, at)
	if !isTransient(err) || !dataplane.NotThere(err) || !strings.Contains(err.Error(), "persona is gone from the storage") {
		t.Fatalf("err = %v", err)
	}
	w.rel.refuse = "no_funds"
	var refused *dataplane.Refused
	if _, err = fetch(context.Background(), "persona", common.Hash{1}.Hex(), dk, at); !errors.As(err, &refused) || storageOr(err, "") != "storage refused: no_funds" {
		t.Fatalf("err = %v", err)
	}
	w.rel.refuse = ""
	for h := range w.rel.files["mine"] {
		if _, err = fetch(context.Background(), "persona", h.Hex(), dk, at); err == nil || isTransient(err) || !strings.Contains(err.Error(), "decrypt persona") {
			t.Fatalf("err = %v", err)
		}
		break
	}
}
