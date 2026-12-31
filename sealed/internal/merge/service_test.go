package merge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/manifest"
	"seal-verify/internal/uploader"
)

const (
	cloneID  = 6
	sourceID = 5
	testIdx  = "https://indexer.test"
)

// ── the world: a source, its clone, the chain, storage and the attestor ──

type agentState struct {
	entries []chain.IntelligentData
	keys    [][]byte
}

// index is the position of role's entry.
func (a agentState) index(t *testing.T, role string) int {
	t.Helper()
	for i, e := range a.entries {
		if r, _ := descriptionOf(e.DataDescription, ""); r == role {
			return i
		}
	}
	t.Fatalf("no %s entry", role)
	return -1
}

// contents is one version of the tracked roles (and the framework role).
type contents struct {
	fw      string
	persona string
	roles   map[string]map[string][]byte // manifest role → path → content
}

type world struct {
	t  *testing.T
	mu sync.Mutex

	blobs    map[[32]byte][]byte
	roleKeys map[string][]byte

	clonePriv *ecdsa.PrivateKey
	clonePub  []byte
	sourcePub []byte

	clone, cloneAtMint, source agentState

	allowed        bool
	sourceAnswered int64
	checkErr       error
	gate           common.Address
	head, mint     uint64
	historyErr     error
	keysCalls      int
	// past: the source as the attestor finds it at the record's block
	// (LEGACY(ecies-data-key)); nil: it cannot read that block.
	past *pastSource
	// kem: the clone's ML-KEM key; with it the attestor's keys are hybrid.
	kem *hybridkem.Key
	// allRoleKeys: the attestor hands out every role's key, as one from
	// before it handed out the tracked roles' only.
	allRoleKeys bool

	files *fakeFiles
	tasks *fakeTasks

	commits   []*uploader.UpstreamCommit
	commitErr error
	// landOnError: a failing commit's transaction lands anyway (an error
	// after it was sent, "wait mined").
	landOnError bool
	// readErrAfterCommit: once a commit failed, reading the clone's iData
	// fails with this.
	readErrAfterCommit error
	cloneReadErr       error
	commitN            int
	atCommit           map[string]string // the clone's files when the commit ran
	exclusive          int
	// pendingReads: how many HasPendingTx reads still answer pending;
	// pendingForever: every read does.
	pendingReads   int
	pendingForever bool
	// chainDown: the pending-transaction read fails.
	chainDown bool
	// sourceOwner, cloneOwner: the agents' owners (OwnerOf).
	sourceOwner, cloneOwner common.Address
	v2                      bool
	onV2                    map[[32]byte]bool
	from                    *dataplane.V2
	noneAt                  map[[32]byte]bool
}

func newWorld(t *testing.T, base, theirs, ours contents) *world {
	t.Helper()
	prevState, prevRoot, prevPoll, prevRetries := framework.StateDir, PendingRoot, pollEvery, commitRetries
	prevWait, prevPendingPoll, prevPause := pendingWait, pendingPoll, recoverPause
	framework.StateDir = t.TempDir()
	PendingRoot = filepath.Join(t.TempDir(), "seal-merge")
	pollEvery, commitRetries = time.Millisecond, []time.Duration{time.Millisecond}
	pendingWait, pendingPoll, recoverPause = 50*time.Millisecond, time.Millisecond, time.Millisecond
	t.Cleanup(func() {
		framework.StateDir, PendingRoot, pollEvery, commitRetries = prevState, prevRoot, prevPoll, prevRetries
		pendingWait, pendingPoll, recoverPause = prevWait, prevPendingPoll, prevPause
	})

	cp, _ := crypto.GenerateKey()
	sp, _ := crypto.GenerateKey()
	w := &world{
		t:              t,
		blobs:          map[[32]byte][]byte{},
		roleKeys:       map[string][]byte{},
		onV2:           map[[32]byte]bool{},
		noneAt:         map[[32]byte]bool{},
		clonePriv:      cp,
		clonePub:       crypto.CompressPubkey(&cp.PublicKey),
		sourcePub:      crypto.CompressPubkey(&sp.PublicKey),
		allowed:        true,
		sourceAnswered: sourceID,
		gate:           common.HexToAddress("0x00000000000000000000000000000000000000c1"),
		head:           1000,
		mint:           400,
		// One owner on both sides (an owner-mode clone): an upstream memory
		// keeps its trust (inheritTrust; TestMerge_UpstreamMemoryTrust).
		sourceOwner: common.HexToAddress("0x50000000000000000000000000000000000000aa"),
		cloneOwner:  common.HexToAddress("0x50000000000000000000000000000000000000aa"),
		files:       newFakeFiles(ours),
		tasks:       &fakeTasks{home: t.TempDir(), state: framework.TaskState{State: "done", Summary: "merged it"}},
	}
	w.cloneAtMint = w.version(base, w.clonePub)
	w.clone = w.cloneAtMint
	w.source = w.version(theirs, w.sourcePub)
	return w
}

func (w *world) key(role string) []byte {
	if k, ok := w.roleKeys[role]; ok {
		return k
	}
	k, _ := dataplane.NewDataKey()
	w.roleKeys[role] = k
	return k
}

func (w *world) put(role string, pt []byte) [32]byte {
	ct, err := dataplane.Encrypt(pt, w.key(role))
	if err != nil {
		w.t.Fatal(err)
	}
	root := sha256.Sum256(ct)
	w.blobs[root], w.onV2[root] = ct, w.v2
	return root
}

func desc(role string, root [32]byte) string { return descRef(role, root, nil) }

func (w *world) describe(role string, root [32]byte, up *uploader.UpstreamCommit) string {
	s := descRef(role, root, up)
	if w.onV2[root] {
		s = strings.Replace(s, `"size":1`, `"size":1,"storage":"`+dataplane.StorageV2+`"`, 1)
	}
	return s
}

// descRef is desc with the upstream record's source and digest, as the
// uploader writes it.
func descRef(role string, root [32]byte, up *uploader.UpstreamCommit) string {
	d := map[string]any{"role": role, "storage_ptr": map[string]any{"root_hash": hashHex(root), "indexer": testIdx, "size": 1}, "encryption": "AES-GCM-256"}
	if up != nil {
		ref := map[string]any{"source": up.Source, "digest": up.Digest}
		if up.Merge != "" {
			ref["merge"] = up.Merge
		}
		if up.Deferred > 0 {
			ref["deferred"] = up.Deferred
		}
		d["upstream"] = ref
	}
	b, _ := json.Marshal(d)
	return string(b)
}

// version commits c as an agent's iData, its data keys sealed to pub. The
// clone and its source share each role's data key, as a clone does.
func (w *world) version(c contents, pub []byte) agentState {
	var s agentState
	add := func(role string, root [32]byte) {
		s.entries = append(s.entries, chain.IntelligentData{DataDescription: w.describe(role, root, nil), DataHash: root})
		sk, err := dataplane.SealDataKey(w.key(role), pub)
		if err != nil {
			w.t.Fatal(err)
		}
		s.keys = append(s.keys, sk)
	}
	fw := c.fw
	if fw == "" {
		fw = "fw"
	}
	add("framework", w.put("framework", []byte(fw)))
	if c.persona != "" {
		add(leafRole, w.put(leafRole, []byte(c.persona)))
	}
	for _, role := range TrackedRoles[1:] {
		entries, ok := c.roles[role]
		if !ok {
			continue
		}
		m := manifest.New()
		for path, content := range entries {
			kind := manifest.EntryFile
			if isDirUnit(path) {
				kind = manifest.EntryDir
			}
			root := w.put(role, content)
			m.Entries = append(m.Entries, manifest.Entry{Path: path, Kind: kind, ContentHash: manifest.HashHex(content), Size: len(content),
				StoragePtr: manifest.StoragePtr{RootHash: hashHex(root), Size: 1}})
		}
		pt, _ := m.Marshal()
		add(role, w.put(role, pt))
	}
	return s
}

func (w *world) deps() Deps {
	return Deps{
		Chain:    fakeChain{w},
		Attestor: fakeAttestor{w},
		Blobs: func(_ context.Context, root [32]byte, at dataplane.Location) ([]byte, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if at.V2 != w.onV2[root] || !at.V2 && at.Indexer != testIdx || at.V2 && at.Indexer != "" {
				return nil, fmt.Errorf("%s asked for at %+v", hashHex(root), at)
			}
			if at.V2 && !w.isOwnRecord(root) && at.From != w.from {
				return nil, fmt.Errorf("%s asked for from %+v", hashHex(root), at.From)
			}
			if w.noneAt[root] {
				return nil, fmt.Errorf("no such file %s", hashHex(root))
			}
			b, ok := w.blobs[root]
			if !ok {
				return nil, fmt.Errorf("no blob %s", hashHex(root))
			}
			return b, nil
		},
		CloneID:         big.NewInt(cloneID),
		SealPriv:        crypto.FromECDSA(w.clonePriv),
		AgentKEM:        w.kem,
		FallbackIndexer: testIdx,
		Committed:       w.files,
		Files:           w.files,
		Tasks:           w.tasks,
		Exclusive: func(f func()) {
			w.mu.Lock()
			w.exclusive++
			w.mu.Unlock()
			f()
		},
		Commit: func(_ context.Context, up *uploader.UpstreamCommit) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.commitN++
			// The clone's chain carries the record once the update lands.
			land := func() {
				root := w.put(uploader.UpstreamRole, up.Plaintext)
				sk, _ := dataplane.SealDataKey(w.key(uploader.UpstreamRole), w.clonePub)
				w.clone = agentState{entries: []chain.IntelligentData{{DataDescription: w.describe(uploader.UpstreamRole, root, up), DataHash: root}}, keys: [][]byte{sk}}
			}
			if w.commitErr != nil {
				if w.landOnError {
					land()
				}
				if w.readErrAfterCommit != nil {
					w.cloneReadErr = w.readErrAfterCommit
				}
				return w.commitErr
			}
			w.commits = append(w.commits, up)
			w.atCommit = w.files.snapshot()
			land()
			return nil
		},
	}
}

func (w *world) isOwnRecord(root [32]byte) bool {
	for _, e := range w.clone.entries {
		if role, _ := descriptionOf(e.DataDescription, ""); role == uploader.UpstreamRole && e.DataHash == root {
			return true
		}
	}
	return false
}

// run starts a merge on a new service and waits for its end.
func (w *world) run() Status {
	w.t.Helper()
	return w.runWith(w.deps())
}

// runWith is run with deps adjusted by the test.
func (w *world) runWith(deps Deps) Status {
	w.t.Helper()
	svc := New(deps)
	if _, err := svc.Start(); err != nil {
		w.t.Fatal(err)
	}
	return waitEnd(w.t, svc)
}

func waitEnd(t *testing.T, svc *Service) Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := svc.Last(); st.State.Terminal() {
			return st
		}
		time.Sleep(2 * time.Millisecond)
	}
	st, _ := svc.Last()
	t.Fatalf("merge did not end: %+v", st)
	return st
}

type fakeChain struct{ w *world }

func (c fakeChain) MergeAllowed(_ context.Context, gate common.Address, id *big.Int) (*big.Int, bool, error) {
	if gate != c.w.gate || id.Int64() != cloneID {
		return nil, false, fmt.Errorf("asked %s about %s", gate.Hex(), id)
	}
	if c.w.checkErr != nil {
		return nil, false, c.w.checkErr
	}
	return big.NewInt(c.w.sourceAnswered), c.w.allowed, nil
}

func (c fakeChain) state(id *big.Int, block *big.Int) agentState {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	switch {
	case id.Int64() == sourceID:
		return c.w.source
	case block != nil && block.Uint64() < c.w.head:
		if block.Uint64() != c.w.mint {
			c.w.t.Errorf("clone read at block %d, the mint is %d", block, c.w.mint)
		}
		return c.w.cloneAtMint
	}
	return c.w.clone
}

func (c fakeChain) IntelligentDatasOf(_ context.Context, id *big.Int) ([]chain.IntelligentData, error) {
	c.w.mu.Lock()
	err := c.w.cloneReadErr
	c.w.mu.Unlock()
	if err != nil && id.Int64() == cloneID {
		return nil, err
	}
	return c.state(id, nil).entries, nil
}

func (c fakeChain) SealedKeysOf(_ context.Context, id *big.Int) (map[[32]byte][]byte, error) {
	s := c.state(id, nil)
	out := map[[32]byte][]byte{}
	for i, e := range s.entries {
		out[e.DataHash] = s.keys[i]
	}
	return out, nil
}

func (c fakeChain) BlockNumber(context.Context) (uint64, error) { return c.w.head, nil }

func (c fakeChain) OwnerOf(_ context.Context, id *big.Int) (common.Address, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	switch id.Int64() {
	case sourceID:
		return c.w.sourceOwner, nil
	case cloneID:
		return c.w.cloneOwner, nil
	}
	return common.Address{}, fmt.Errorf("ownerOf(%s)", id)
}

func (c fakeChain) HasPendingTx(_ context.Context, addr common.Address) (bool, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if want := crypto.PubkeyToAddress(c.w.clonePriv.PublicKey); addr != want {
		return false, fmt.Errorf("asked about %s, not the seal wallet %s", addr.Hex(), want.Hex())
	}
	if c.w.chainDown {
		return false, errors.New("rpc down")
	}
	if c.w.pendingForever {
		return true, nil
	}
	if c.w.pendingReads > 0 {
		c.w.pendingReads--
		return true, nil
	}
	return false, nil
}

func (c fakeChain) TokenExistsAt(_ context.Context, id *big.Int, block uint64) (bool, error) {
	if c.w.historyErr != nil {
		return false, c.w.historyErr
	}
	return block >= c.w.mint, nil
}

func (c fakeChain) IntelligentDatasOfAt(_ context.Context, id, block *big.Int) ([]chain.IntelligentData, error) {
	return c.state(id, block).entries, nil
}

func (c fakeChain) SealedKeysListAt(_ context.Context, id, block *big.Int) ([][]byte, error) {
	return c.state(id, block).keys, nil
}

type fakeAttestor struct{ w *world }

func (a fakeAttestor) CloneGate(context.Context) (common.Address, error) { return a.w.gate, nil }

// MergeKeys re-seals the source's keys to the clone, as the attestor does:
// the tracked roles' only (every role's with allRoleKeys).
func (a fakeAttestor) MergeKeys(_ context.Context, block uint64) (*KeysAnswer, error) {
	w := a.w
	w.mu.Lock()
	defer w.mu.Unlock()
	if block != 0 {
		return w.past.answer(w, block)
	}
	w.keysCalls++
	ans := &KeysAnswer{Source: big.NewInt(sourceID), Storage: w.from}
	for _, e := range w.source.entries {
		role, _ := descriptionOf(e.DataDescription, "")
		if !isTracked(role) && !w.allRoleKeys {
			continue
		}
		sk, err := w.toClone(w.key(role))
		if err != nil {
			return nil, err
		}
		ans.Entries = append(ans.Entries, KeyEntry{Description: e.DataDescription, DataHash: e.DataHash, SealedKey: sk})
	}
	return ans, nil
}

// fakeFiles is the clone's tracked roles in memory, as the adapter reads
// and writes them.
type fakeFiles struct {
	framework.Framework // only the methods below are used
	mu                  sync.Mutex
	persona             []byte
	roles               map[string]map[string][]byte
}

func newFakeFiles(c contents) *fakeFiles {
	f := &fakeFiles{persona: []byte(c.persona), roles: map[string]map[string][]byte{}}
	for _, role := range TrackedRoles[1:] {
		f.roles[role] = map[string][]byte{}
		for p, v := range c.roles[role] {
			f.roles[role][p] = v
		}
	}
	return f
}

func (f *fakeFiles) Roles() []framework.RoleSpec {
	return []framework.RoleSpec{{Name: "framework"}, {Name: leafRole}, {Name: "skills/", Shape: framework.DirectoryManifest},
		{Name: "memory/", Shape: framework.DirectoryManifest}, {Name: "memory-public/", Shape: framework.DirectoryManifest}}
}

func (f *fakeFiles) EvolutionFor(_ context.Context, role string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch role {
	case "framework":
		return []byte("fw"), nil
	case leafRole:
		if len(f.persona) == 0 {
			return nil, nil
		}
		return append([]byte(nil), f.persona...), nil
	}
	m := manifest.New()
	for p, c := range f.roles[role] {
		kind := manifest.EntryFile
		if isDirUnit(p) {
			kind = manifest.EntryDir
		}
		if string(c) == heldContent {
			m.Entries = append(m.Entries, manifest.Held(p, kind))
			continue
		}
		m.Entries = append(m.Entries, manifest.Entry{Path: p, Kind: kind, ContentHash: manifest.HashHex(c), Size: len(c)})
	}
	return m.Marshal()
}

// heldContent stands for a file over its size limit (manifest.Held).
const heldContent = "<held>"

func (f *fakeFiles) LoadEntry(_ context.Context, role, path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.roles[role][path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), c...), nil
}

func (f *fakeFiles) Restore(_ context.Context, role string, pt []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if role != leafRole {
		return fmt.Errorf("Restore(%s)", role)
	}
	f.persona = append([]byte(nil), pt...)
	return nil
}

func (f *fakeFiles) RestoreEntry(_ context.Context, role, path string, pt []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.roles[role][path] = append([]byte(nil), pt...)
	return nil
}

func (f *fakeFiles) RemoveEntry(_ context.Context, role, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if role == leafRole {
		f.persona = nil
		return nil
	}
	delete(f.roles[role], path)
	return nil
}

func (f *fakeFiles) set(role, path, content string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if role == leafRole {
		f.persona = []byte(content)
		return
	}
	f.roles[role][path] = []byte(content)
}

// snapshot is every unit as role/path → content.
func (f *fakeFiles) snapshot() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	if len(f.persona) > 0 {
		out[leafRole] = string(f.persona)
	}
	for role, m := range f.roles {
		for p, c := range m {
			out[role+p] = string(c)
		}
	}
	return out
}

type fakeTasks struct {
	mu        sync.Mutex
	home      string
	created   []framework.TaskSpec
	agent     func(framework.TaskSpec) // the agent's work, at the first read
	ran       bool
	state     framework.TaskState
	release   chan struct{} // when set, the task is working until closed
	archived  []string
	createErr error
	readErr   error // every Task read fails with it
}

func (k *fakeTasks) TaskHome() string { return k.home }

func (k *fakeTasks) CreateTask(_ context.Context, spec framework.TaskSpec) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.createErr != nil {
		return k.createErr
	}
	k.created = append(k.created, spec)
	return nil
}

func (k *fakeTasks) Task(_ context.Context, id string) (framework.TaskState, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.readErr != nil {
		return framework.TaskState{}, k.readErr
	}
	if k.release != nil {
		select {
		case <-k.release:
		default:
			return framework.TaskState{State: "working"}, nil
		}
	}
	if !k.ran {
		k.ran = true
		if k.agent != nil {
			k.agent(k.created[len(k.created)-1])
		}
	}
	return k.state, nil
}

func (k *fakeTasks) ArchiveTask(_ context.Context, id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.archived = append(k.archived, id)
	return nil
}

// skillDir packs a skill directory as the manifest packs it.
func skillDir(t *testing.T, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := manifest.PackDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ── scenario ──

// scenario: the clone was minted with base; since then the source changed
// the persona, a skill, a memory, added a skill and public memory; the
// clone changed the same skill and a memory of its own and added a skill.
func scenario(t *testing.T) (base, theirs, ours contents) {
	d0 := skillDir(t, map[string]string{"SKILL.md": "# d\n"})
	base = contents{persona: "P0", roles: map[string]map[string][]byte{
		"skills/": {"a.md": []byte("A0"), "d/": d0},
		"memory/": {"m.md": []byte("M0"), "keep.md": []byte("K0")},
	}}
	theirs = contents{persona: "P1", roles: map[string]map[string][]byte{
		"skills/":        {"a.md": []byte("A1"), "d/": d0, "n.md": []byte("N1")},
		"memory/":        {"m.md": []byte("M1"), "keep.md": []byte("K0")},
		"memory-public/": {"pub.md": []byte("U1")},
	}}
	ours = contents{persona: "P0", roles: map[string]map[string][]byte{
		"skills/": {"a.md": []byte("A-ours"), "d/": d0, "o.md": []byte("O")},
		"memory/": {"m.md": []byte("M0"), "keep.md": []byte("K-ours")},
	}}
	return
}

// The full path: auto-takes and a conflict staged, the agent merges the
// conflict, the result is written and committed with the record in one
// commit; the next merge finds nothing new.
func TestMerge_FirstMergeFromTheMintBlock(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	var staged []string
	w.tasks.agent = func(spec framework.TaskSpec) {
		id := spec.Metadata["merge_id"]
		l := newLayout(id, w.tasks.home)
		if spec.ID != "task-merge-"+id || spec.Workspace != l.workspace || spec.Metadata["kind"] != "upstream-merge" ||
			spec.Instructions != taskInstructions || len(spec.OutcomeTools) != 2 || !spec.NoMemoryWrites {
			t.Errorf("task spec %+v", spec)
		}
		changes, err := os.ReadFile(l.changes())
		if err != nil {
			t.Errorf("CHANGES.md: %v", err)
		}
		staged = append(staged, string(changes))
		// The three copies of the conflict, and the auto-take's result.
		for p, want := range map[string]string{
			l.side(sideBase, "skills/", "a.md"):            "A0",
			l.side(sideTheirs, "skills/", "a.md"):          "A1",
			l.side(sideOurs, "skills/", "a.md"):            "A-ours",
			l.result("skills/", "a.md"):                    "A-ours",
			l.result("memory/", "m.md"):                    "M1",
			l.result(leafRole, ""):                         "P1",
			l.side(sideTheirs, "memory-public/", "pub.md"): "U1",
		} {
			if b, err := os.ReadFile(p); err != nil || string(b) != want {
				t.Errorf("%s = %q, %v; want %q", p, b, err, want)
			}
		}
		// No base copy for a unit absent at base.
		if _, err := os.Lstat(l.side(sideBase, "skills/", "n.md")); !os.IsNotExist(err) {
			t.Errorf("base copy of a new unit: %v", err)
		}
		checkReadOnly(t, l.pending)
		// The agent merges the conflict.
		if err := os.WriteFile(l.result("skills/", "a.md"), []byte("A-merged"), 0o644); err != nil {
			t.Error(err)
		}
	}

	st := w.run()
	if st.State != StateCommitted || st.SourceAgentID != "5" || !strings.HasPrefix(st.Summary, "merged it") || st.TaskID == "" {
		t.Fatalf("status %+v", st)
	}
	if !strings.Contains(st.Summary, "persona takes effect when the agent's runtime next starts") {
		t.Errorf("summary %q: the persona changed with no harness restart wired; want it said", st.Summary)
	}
	if st.Units == nil || st.Units.Auto != 4 || st.Units.Agent != 1 {
		t.Fatalf("units %+v", st.Units)
	}
	if len(staged) != 1 {
		t.Fatal("the task never ran")
	}
	for _, want := range []string{"skills/a.md (conflict)", ". APPEND_SYSTEM.md (auto-take)", "skills/n.md (auto-take)", "memory/m.md (auto-take)", "memory-public/pub.md (auto-take)"} {
		if !strings.Contains(staged[0], want) {
			t.Errorf("CHANGES.md lacks %q:\n%s", want, staged[0])
		}
	}
	if strings.Contains(staged[0], "keep.md") || strings.Contains(staged[0], "skills/o.md") || strings.Contains(staged[0], "skills/d") {
		t.Errorf("CHANGES.md lists a unit that needs nothing:\n%s", staged[0])
	}

	want := map[string]string{
		leafRole: "P1", "skills/a.md": "A-merged", "skills/n.md": "N1", "skills/o.md": "O", "skills/d/": string(base.roles["skills/"]["d/"]),
		"memory/m.md": "M1", "memory/keep.md": "K-ours", "memory-public/pub.md": "U1",
	}
	if got := w.files.snapshot(); !equalMaps(got, want) {
		t.Fatalf("files after the merge:\n%v\nwant\n%v", got, want)
	}
	if w.commitN != 1 || w.exclusive != 1 || !equalMaps(w.atCommit, want) {
		t.Fatalf("commits %d, exclusive %d, files at commit %v", w.commitN, w.exclusive, w.atCommit)
	}
	up := w.commits[0]
	rec, err := DecodeRecord(up.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	var hashes [][32]byte // the tracked roles' (Digest)
	for _, e := range w.source.entries {
		if role, _ := descriptionOf(e.DataDescription, ""); isTracked(role) {
			hashes = append(hashes, e.DataHash)
		}
	}
	if rec.SourceAgentID != "5" || rec.Block != w.head || len(rec.Merged) != len(w.source.entries) ||
		up.Source != "5" || up.Digest != DigestHex(hashes) || rec.Merged[0].Role != "framework" {
		t.Fatalf("record %+v, commit source %s digest %s", rec, up.Source, up.Digest)
	}
	// The pending area and the workspace are gone.
	if _, err := os.Lstat(filepath.Join(PendingRoot, st.MergeID)); !os.IsNotExist(err) {
		t.Fatalf("pending area left: %v", err)
	}
	if _, err := os.Lstat(newLayout(st.MergeID, w.tasks.home).workspace); !os.IsNotExist(err) {
		t.Fatalf("workspace left: %v", err)
	}

	// Again, the source unchanged: nothing new, nothing committed.
	st = w.run()
	if st.State != StateNothingNew || w.commitN != 1 || len(w.tasks.created) != 1 {
		t.Fatalf("second merge: %+v (commits %d, tasks %d)", st, w.commitN, len(w.tasks.created))
	}
	// The source changed only a role a merge does not take (its framework):
	// nothing new either.
	w.source.entries[w.source.index(t, "framework")].DataHash[0] ^= 0xff
	st = w.run()
	if st.State != StateNothingNew || w.commitN != 1 || len(w.tasks.created) != 1 {
		t.Fatalf("framework-only change: %+v (commits %d, tasks %d)", st, w.commitN, len(w.tasks.created))
	}
}

// A later merge's base is the record: the persona the clone took is not a
// conflict, and a role the upstream dropped is left for the agent.
func TestMerge_BaseFromTheRecordAndARemovedRole(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	if st := w.run(); st.State != StateCommitted {
		t.Fatalf("first merge: %+v", st)
	}
	// The source changes its persona again and drops public memory.
	theirs.persona = "P2"
	delete(theirs.roles, "memory-public/")
	w.source = w.version(theirs, w.sourcePub)
	w.tasks.ran = false
	var changes string
	w.tasks.agent = func(spec framework.TaskSpec) {
		b, _ := os.ReadFile(newLayout(spec.Metadata["merge_id"], w.tasks.home).changes())
		changes = string(b)
	}
	st := w.run()
	if st.State != StateCommitted || st.Units == nil || st.Units.Auto != 1 || st.Units.Agent != 1 {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
	if !strings.Contains(changes, "memory-public/pub.md (upstream-removed-role)") || !strings.Contains(changes, ". APPEND_SYSTEM.md (auto-take)") {
		t.Fatalf("CHANGES.md:\n%s", changes)
	}
	if !strings.Contains(st.Note, "no longer has memory-public/") {
		t.Fatalf("note %q", st.Note)
	}
	got := w.files.snapshot()
	if got[leafRole] != "P2" || got["memory-public/pub.md"] != "U1" || got["skills/a.md"] != "A-ours" {
		t.Fatalf("files %v", got)
	}
	if w.commitN != 2 {
		t.Fatalf("commits %d", w.commitN)
	}
}

// Without the clone's data at its mint there is no base: every differing
// unit goes to the agent, the note says so, and results left as the
// clone's are not written.
func TestMerge_NoBaseWhenHistoryIsUnreadable(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.historyErr = errors.New("missing trie node")
	var prompt string
	w.tasks.agent = func(spec framework.TaskSpec) { prompt = spec.Prompt }
	before := w.files.snapshot()
	st := w.run()
	if st.State != StateCommitted || st.Units.Auto != 0 || st.Units.Agent == 0 {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
	if !strings.Contains(st.Note, "missing trie node") || !strings.Contains(prompt, "no base") {
		t.Fatalf("note %q, prompt %q", st.Note, prompt)
	}
	if got := w.files.snapshot(); !equalMaps(got, before) {
		t.Fatalf("files changed: %v", got)
	}
	if w.commitN != 1 {
		t.Fatalf("commits %d: the record still moves", w.commitN)
	}
}

// Check refusals stop before anything is pulled or decrypted.
func TestMerge_RefusedAtTheCheck(t *testing.T) {
	for name, set := range map[string]func(*world){
		"not allowed": func(w *world) { w.allowed = false },
		"no source":   func(w *world) { w.sourceAnswered = 0 },
		"read fails":  func(w *world) { w.checkErr = errors.New("rpc down") },
	} {
		t.Run(name, func(t *testing.T) {
			base, theirs, ours := scenario(t)
			w := newWorld(t, base, theirs, ours)
			set(w)
			st := w.run()
			if st.State != StateFailed || st.Reason == "" {
				t.Fatalf("status %+v", st)
			}
			if w.keysCalls != 0 || w.commitN != 0 || len(w.tasks.created) != 0 {
				t.Fatalf("keys %d, commits %d, tasks %d", w.keysCalls, w.commitN, len(w.tasks.created))
			}
		})
	}
}

// A unit the clone changed while the agent merged refuses the merge before
// anything is written.
func TestMerge_ChangedDuringTheMergeWritesNothing(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.tasks.agent = func(framework.TaskSpec) { w.files.set("memory/", "m.md", "M-live") }
	st := w.run()
	if st.State != StateFailed || !strings.HasPrefix(st.Reason, errChanged.Error()) || !strings.Contains(st.Reason, "memory/m.md") {
		t.Fatalf("status %+v; want the changed unit named", st)
	}
	got := w.files.snapshot()
	if got[leafRole] != "P0" || got["skills/n.md"] != "" || w.commitN != 0 {
		t.Fatalf("files %v, commits %d", got, w.commitN)
	}
}

// A commit that keeps failing, with the chain showing no new record, puts
// the written units back.
func TestMerge_FailedCommitPutsTheFilesBack(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("chain.Update: wait mined: context deadline exceeded")
	before := w.files.snapshot()
	st := w.run()
	if st.State != StateFailed || !strings.Contains(st.Reason, "wait mined") || !strings.Contains(st.Reason, "put back") {
		t.Fatalf("status %+v", st)
	}
	if w.commitN != 1+len(commitRetries) {
		t.Fatalf("commit tried %d times", w.commitN)
	}
	if got := w.files.snapshot(); !equalMaps(got, before) {
		t.Fatalf("files not put back:\n%v\nwant\n%v", got, before)
	}
}

// A seal wallet short of gas is not retried (each retry would pay for the
// storage uploads again): one attempt, the files put back, and the reason
// says what the wallet holds and needs.
func TestMerge_ShortWalletIsNotRetried(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		funds *uploader.WalletFunds
		want  []string
	}{
		{"the node's answer to the update", errors.New("uploader.Apply: chain.Update: send tx: insufficient funds for gas * price + value: have 1415032742203586654 want 2589146000009062011"), nil,
			[]string{"has 1.42 OG", "about 2.59 OG", "top it up", "put back"}},
		{"a storage submit the wallet cannot pay", errors.New("uploader.Apply: upload skills/: 0g-storage upload: execution reverted"),
			&uploader.WalletFunds{Address: common.HexToAddress("0x00000000000000000000000000000000000000a1"), Balance: big.NewInt(1e17), Need: big.NewInt(9e17)},
			[]string{"0x00000000000000000000000000000000000000A1 has 0.10 OG", "about 0.90 OG", "put back"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, theirs, ours := scenario(t)
			w := newWorld(t, base, theirs, ours)
			w.commitErr = tc.err
			before := w.files.snapshot()
			deps := w.deps()
			if tc.funds != nil {
				deps.Funds = func(context.Context, error) (uploader.WalletFunds, error) { return *tc.funds, nil }
			}
			st := w.runWith(deps)
			if st.State != StateFailed || w.commitN != 1 {
				t.Fatalf("status %+v, commits %d", st, w.commitN)
			}
			for _, want := range tc.want {
				if !strings.Contains(st.Reason, want) {
					t.Fatalf("reason %q lacks %q", st.Reason, want)
				}
			}
			if got := w.files.snapshot(); !equalMaps(got, before) {
				t.Fatalf("files not put back:\n%v\nwant\n%v", got, before)
			}
		})
	}
}

// A wallet that holds enough is retried as any other failure.
func TestMerge_FundedWalletIsRetried(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("uploader.Apply: upload skills/: 0g-storage upload: execution reverted")
	deps := w.deps()
	deps.Funds = func(context.Context, error) (uploader.WalletFunds, error) {
		return uploader.WalletFunds{Balance: big.NewInt(9e18), Need: big.NewInt(9e17)}, nil
	}
	st := w.runWith(deps)
	if st.State != StateFailed || w.commitN != 1+len(commitRetries) || strings.Contains(st.Reason, "top it up") {
		t.Fatalf("status %+v, commits %d", st, w.commitN)
	}
}

// An upstream change outside the tracked roles needs no task: only the
// record moves.
func TestMerge_NothingToMergeMovesTheRecord(t *testing.T) {
	base, _, _ := scenario(t)
	theirs := base
	theirs.fw = "fw-2"
	w := newWorld(t, base, theirs, base)
	st := w.run()
	if st.State != StateCommitted || len(w.tasks.created) != 0 || w.commitN != 1 || !strings.Contains(st.Summary, "nothing") {
		t.Fatalf("status %+v, tasks %d, commits %d", st, len(w.tasks.created), w.commitN)
	}
}

func TestMerge_TaskThatDoesNotFinish(t *testing.T) {
	for _, tc := range []struct {
		state framework.TaskState
		want  string
	}{
		{framework.TaskState{State: "failed", Reason: "interrupted"}, "failed (interrupted)"},
		{framework.TaskState{State: "archived"}, "archived"},
	} {
		base, theirs, ours := scenario(t)
		w := newWorld(t, base, theirs, ours)
		w.tasks.state = tc.state
		st := w.run()
		if st.State != StateFailed || !strings.Contains(st.Reason, tc.want) || w.commitN != 0 {
			t.Fatalf("%s: status %+v, commits %d", tc.state.State, st, w.commitN)
		}
	}
}

// One merge at a time; a merge running when sealed restarts is failed at
// the next start, its task archived and its files removed.
func TestMerge_BusyAndInterrupted(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.tasks.release = make(chan struct{})
	svc := New(w.deps())
	first, err := svc.Start()
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the task.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, _ := svc.Last(); st.State == StateMerging {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never reached merging")
		}
		time.Sleep(time.Millisecond)
	}
	st, err := svc.Start()
	if !errors.Is(err, ErrBusy) || st.MergeID != first.MergeID {
		t.Fatalf("second start: %+v, %v", st, err)
	}
	l := newLayout(first.MergeID, w.tasks.home)
	if _, err := os.Stat(l.pending); err != nil {
		t.Fatalf("pending area: %v", err)
	}

	// sealed restarts: a new service over the same state directory.
	again := New(w.deps())
	last, ok := again.Last()
	if !ok || last.State != StateFailed || !strings.Contains(last.Reason, "interrupted") || last.MergeID != first.MergeID {
		t.Fatalf("after a restart: %+v", last)
	}
	for _, p := range []string{l.pending, l.workspace} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s left (%v)", p, err)
		}
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		w.tasks.mu.Lock()
		n := len(w.tasks.archived)
		w.tasks.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the interrupted task was not archived")
		}
		time.Sleep(time.Millisecond)
	}
	// The first service's task ends; its files are gone, so it fails.
	w.tasks.mu.Lock()
	w.tasks.state = framework.TaskState{State: "archived"}
	w.tasks.mu.Unlock()
	close(w.tasks.release)
	if st := waitEnd(t, svc); st.State != StateFailed {
		t.Fatalf("the first merge ended %+v", st)
	}
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// A unit whose clone copy is over its size limit is left out of the merge,
// and the note says so.
func TestMerge_HeldUnitIsNotMerged(t *testing.T) {
	base, theirs, ours := scenario(t)
	ours.roles["memory/"]["m.md"] = []byte(heldContent)
	w := newWorld(t, base, theirs, ours)
	var changes string
	w.tasks.agent = func(spec framework.TaskSpec) {
		b, _ := os.ReadFile(newLayout(spec.Metadata["merge_id"], w.tasks.home).changes())
		changes = string(b)
	}
	st := w.run()
	if st.State != StateCommitted || !strings.Contains(st.Note, "memory/m.md") {
		t.Fatalf("status %+v", st)
	}
	if strings.Contains(changes, "memory/m.md (") || !strings.Contains(changes, "## Not merged") {
		t.Fatalf("CHANGES.md:\n%s", changes)
	}
	if got := w.files.snapshot()["memory/m.md"]; got != heldContent {
		t.Fatalf("held unit written: %q", got)
	}
}

// A commit error after the transaction was sent, whose transaction landed:
// the chain's upstream entry names the new record, so the merge is
// committed, nothing is retried and the merged files stay.
func TestMerge_CommitErrorButTheRecordLanded(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("chain.Update: wait mined: context deadline exceeded")
	w.landOnError = true
	st := w.run()
	if st.State != StateCommitted || st.Reason != "" {
		t.Fatalf("status %+v", st)
	}
	if w.commitN != 1 {
		t.Fatalf("commit tried %d times, want once", w.commitN)
	}
	got := w.files.snapshot()
	if got[leafRole] != "P1" || got["memory/m.md"] != "M1" || got["skills/n.md"] != "N1" || got["memory-public/pub.md"] != "U1" {
		t.Fatalf("merged files not kept: %v", got)
	}
	// The record the chain holds is this merge's: the next merge finds
	// nothing new.
	w.commitErr, w.landOnError = nil, false
	if st := w.run(); st.State != StateNothingNew {
		t.Fatalf("next merge: %+v", st)
	}
}

// A commit error with a chain that cannot be read: whether it landed is
// unknown, so nothing is put back or retried, and the merge is failed
// saying so.
func TestMerge_CommitErrorWithTheChainUnreadableKeepsTheFiles(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.commitErr = errors.New("chain.Update: wait mined: connection reset")
	w.readErrAfterCommit = errors.New("rpc down")
	// The commits after it carry the new record (Deps.Carry), so the
	// watcher's commit of the merged files never names the one before.
	var carried *uploader.UpstreamCommit
	deps := w.deps()
	deps.Carry = func(up *uploader.UpstreamCommit) { carried = up }
	st := w.runWith(deps)
	if st.State != StateFailed || !strings.Contains(st.Reason, "could not be read") || !strings.Contains(st.Reason, "stay on disk") || !strings.Contains(st.Reason, "carries the new upstream record") {
		t.Fatalf("status %+v", st)
	}
	if w.commitN != 1 {
		t.Fatalf("commit tried %d times, want once", w.commitN)
	}
	if got := w.files.snapshot(); got[leafRole] != "P1" || got["memory/m.md"] != "M1" {
		t.Fatalf("files were put back: %v", got)
	}
	if carried == nil || carried.Merge != st.MergeID || carried.Source != "5" {
		t.Fatalf("carried %+v", carried)
	}
}

// The attestor's answer is paired with the chain by role and dataHash: the
// tracked roles' keys alone (this attestor), or every role's (an older
// one); a tracked role without its key, or an entry the chain does not hold
// as named, is a source that moved between the reads.
func TestKeysFor(t *testing.T) {
	desc := func(role string) string { return `{"role":"` + role + `"}` }
	h := func(b byte) (x [32]byte) { x[0] = b; return }
	live := []chain.IntelligentData{
		{DataDescription: desc("framework"), DataHash: h(1)},
		{DataDescription: desc(leafRole), DataHash: h(2)},
		{DataDescription: desc("memory/"), DataHash: h(3)},
		{DataDescription: desc(uploader.UpstreamRole), DataHash: h(4)},
	}
	k := func(role string, hash [32]byte, key string) KeyEntry {
		return KeyEntry{Description: desc(role), DataHash: hash, SealedKey: []byte(key)}
	}
	for _, c := range []struct {
		name string
		ans  []KeyEntry
		want map[int]string // nil: not paired
	}{
		{"tracked roles only", []KeyEntry{k(leafRole, h(2), "p"), k("memory/", h(3), "m")}, map[int]string{1: "p", 2: "m"}},
		{"every role", []KeyEntry{k("framework", h(1), "f"), k(leafRole, h(2), "p"), k("memory/", h(3), "m"), k(uploader.UpstreamRole, h(4), "u")}, map[int]string{0: "f", 1: "p", 2: "m", 3: "u"}},
		{"another order", []KeyEntry{k("memory/", h(3), "m"), k(leafRole, h(2), "p")}, map[int]string{1: "p", 2: "m"}},
		{"a tracked role without its key", []KeyEntry{k(leafRole, h(2), "p")}, nil},
		{"another dataHash", []KeyEntry{k(leafRole, h(9), "p"), k("memory/", h(3), "m")}, nil},
		{"a role the chain does not hold", []KeyEntry{k(leafRole, h(2), "p"), k("memory/", h(3), "m"), k("skills/", h(5), "s")}, nil},
	} {
		got, missing, ok := keysFor(c.ans, live)
		if ok != (c.want != nil) {
			t.Errorf("%s: ok %v", c.name, ok)
			continue
		}
		if wantMissing := map[string]string{"a tracked role without its key": "memory/"}[c.name]; missing != wantMissing {
			t.Errorf("%s: missing %q, want %q", c.name, missing, wantMissing)
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: keys %v, want %v", c.name, got, c.want)
		}
		for i, key := range c.want {
			if string(got[i]) != key {
				t.Errorf("%s: key %d = %q, want %q", c.name, i, got[i], key)
			}
		}
	}
}

// An older attestor's answer, every role's key, still merges.
func TestMerge_AnswerWithEveryRolesKey(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.allRoleKeys = true
	st := w.run()
	if st.State != StateCommitted || w.commitN != 1 || w.keysCalls != 1 {
		t.Fatalf("status %+v, commits %d, key reads %d", st, w.commitN, w.keysCalls)
	}
}

// A unit whose own name ends in parentheses is named in DEFERRED as it is;
// the case label CHANGES.md adds after it is taken off as well.
func TestMerge_DeferredNamesEndingInParentheses(t *testing.T) {
	for _, line := range []string{"memory/plan (v2)", "memory/plan (v2) (conflict)"} {
		base, theirs, ours := scenario(t)
		base.roles["memory/"]["plan (v2)"] = []byte("PL0")
		theirs.roles["memory/"]["plan (v2)"] = []byte("PL1")
		ours.roles["memory/"]["plan (v2)"] = []byte("PL-ours")
		w := newWorld(t, base, theirs, ours)
		w.tasks.agent = func(spec framework.TaskSpec) {
			l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
			if err := os.WriteFile(l.result("memory/", "plan (v2)"), []byte("PL-merged"), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(l.deferred(), []byte(line+"\n"), 0o644); err != nil {
				t.Error(err)
			}
		}
		st := w.run()
		if st.State != StateCommitted || len(st.Deferred) != 1 || st.Deferred[0] != "memory/plan (v2)" {
			t.Fatalf("%q: status %+v", line, st)
		}
		if got := w.files.snapshot()["memory/plan (v2)"]; got != "PL-ours" {
			t.Fatalf("%q: file %q; want the clone's own version kept", line, got)
		}
	}
}

// A unit the agent names in DEFERRED keeps the clone's version whatever
// result/ holds, the rest is applied, and the record keeps the unit with its
// base; the next merge, the source unchanged, brings it back against that
// base, and once merged nothing is left.
func TestMerge_ALeftUnitComesBack(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.tasks.agent = func(spec framework.TaskSpec) {
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		// Written, then left for the owner: not applied.
		if err := os.WriteFile(l.result("skills/", "a.md"), []byte("A-undecided"), 0o644); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(l.deferred(), []byte("# for the owner\nskills/a.md (conflict)\n"), 0o644); err != nil {
			t.Error(err)
		}
	}
	st := w.run()
	if st.State != StateCommitted || len(st.Deferred) != 1 || st.Deferred[0] != "skills/a.md" {
		t.Fatalf("status %+v", st)
	}
	for _, want := range []string{"Left for you", "skills/a.md"} {
		if !strings.Contains(st.Summary, want) {
			t.Errorf("summary %q lacks %q", st.Summary, want)
		}
	}
	got := w.files.snapshot()
	if got["skills/a.md"] != "A-ours" || got["memory/m.md"] != "M1" || got[leafRole] != "P1" {
		t.Fatalf("files after the merge: %v", got)
	}
	up := w.commits[0]
	rec, err := DecodeRecord(up.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	baseSkills := hashHex(w.cloneAtMint.entries[w.cloneAtMint.index(t, "skills/")].DataHash)
	if up.Merge != st.MergeID || rec.MergeID != st.MergeID || up.Deferred != 1 || len(rec.Deferred) != 1 ||
		rec.Deferred[0] != (DeferredUnit{Role: "skills/", Path: "a.md", Base: baseSkills}) {
		t.Fatalf("record %+v, commit merge %q deferred %d", rec, up.Merge, up.Deferred)
	}

	// The source unchanged: the left unit comes back, against its old base.
	w.tasks.ran = false
	var changes string
	w.tasks.agent = func(spec framework.TaskSpec) {
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		b, _ := os.ReadFile(l.changes())
		changes = string(b)
		for p, want := range map[string]string{
			l.side(sideBase, "skills/", "a.md"):   "A0",
			l.side(sideTheirs, "skills/", "a.md"): "A1",
			l.side(sideOurs, "skills/", "a.md"):   "A-ours",
		} {
			if b, err := os.ReadFile(p); err != nil || string(b) != want {
				t.Errorf("%s = %q, %v; want %q", p, b, err, want)
			}
		}
		if err := os.WriteFile(l.result("skills/", "a.md"), []byte("A-merged"), 0o644); err != nil {
			t.Error(err)
		}
	}
	st = w.run()
	if st.State != StateCommitted || len(st.Deferred) != 0 || st.Units == nil || st.Units.Agent != 1 || st.Units.Auto != 0 {
		t.Fatalf("second merge: %+v", st)
	}
	if !strings.Contains(changes, "skills/a.md (conflict, left for your owner by the last merge)") {
		t.Errorf("CHANGES.md:\n%s", changes)
	}
	if got := w.files.snapshot(); got["skills/a.md"] != "A-merged" {
		t.Fatalf("files after the second merge: %v", got)
	}
	rec, err = DecodeRecord(w.commits[1].Plaintext)
	if err != nil || len(rec.Deferred) != 0 || w.commits[1].Deferred != 0 {
		t.Fatalf("second record %+v, %v", rec, err)
	}
	// Nothing left, nothing new.
	if st = w.run(); st.State != StateNothingNew {
		t.Fatalf("third merge: %+v", st)
	}
}

// A report with work not done and no DEFERRED leaves every unit for the
// agent it did not change, and the next merge brings them back.
func TestMerge_NotDoneLeavesTheUnchangedUnits(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.tasks.state = framework.TaskState{State: "done", Summary: "blocked", NotDone: []string{"skills/a.md: waiting for the owner"}}
	st := w.run()
	if st.State != StateCommitted || len(st.Deferred) != 1 || st.Deferred[0] != "skills/a.md" ||
		!strings.Contains(st.Summary, "DEFERRED names nothing") {
		t.Fatalf("status %+v", st)
	}
	if got := w.files.snapshot(); got["skills/a.md"] != "A-ours" || got["memory/m.md"] != "M1" {
		t.Fatalf("files: %v", got)
	}
	w.tasks.ran = false
	w.tasks.state = framework.TaskState{State: "done", Summary: "kept mine"}
	st = w.run()
	if st.State != StateCommitted || st.Units == nil || st.Units.Agent != 1 || len(st.Deferred) != 0 {
		t.Fatalf("second merge: %+v", st)
	}
}

// scrubbedFiles is the committed view of fakeFiles (scrub.Wrap): every
// "SECRET" a file holds is a stand-in there.
type scrubbedFiles struct{ *fakeFiles }

func scrubbed(b []byte) []byte { return bytes.ReplaceAll(b, []byte("SECRET"), []byte("[redacted]")) }

func (f scrubbedFiles) EvolutionFor(ctx context.Context, role string) ([]byte, error) {
	if role == leafRole || role == "framework" {
		b, err := f.fakeFiles.EvolutionFor(ctx, role)
		return scrubbed(b), err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m := manifest.New()
	for p, c := range f.roles[role] {
		kind := manifest.EntryFile
		if isDirUnit(p) {
			kind = manifest.EntryDir
		}
		m.Entries = append(m.Entries, manifest.Entry{Path: p, Kind: kind, ContentHash: manifest.HashHex(scrubbed(c)), Size: len(scrubbed(c))})
	}
	return m.Marshal()
}

func (f scrubbedFiles) LoadEntry(ctx context.Context, role, path string) ([]byte, error) {
	b, err := f.fakeFiles.LoadEntry(ctx, role, path)
	return scrubbed(b), err
}

// A unit for the agent starts from the file as it is, not its committed
// copy: a secret the clone's file holds (a stand-in in the commit) stays in
// the file when the agent merges around it, and a unit the agent left as it
// was is not written at all.
func TestMerge_AMergedUnitKeepsTheSecretItsFileHolds(t *testing.T) {
	for _, edit := range []bool{true, false} {
		base, theirs, ours := scenario(t)
		ours.roles["skills/"]["a.md"] = []byte("A-ours SECRET")
		w := newWorld(t, base, theirs, ours)
		var prefilled string
		w.tasks.agent = func(spec framework.TaskSpec) {
			l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
			b, err := os.ReadFile(l.result("skills/", "a.md"))
			if err != nil {
				t.Error(err)
			}
			prefilled = string(b)
			if edit {
				if err := os.WriteFile(l.result("skills/", "a.md"), append(b, []byte(" +A1")...), 0o644); err != nil {
					t.Error(err)
				}
			}
		}
		deps := w.deps()
		deps.Committed = scrubbedFiles{w.files}
		st := w.runWith(deps)
		if st.State != StateCommitted {
			t.Fatalf("edit=%v: status %+v", edit, st)
		}
		want := map[bool]string{true: "A-ours SECRET +A1", false: "A-ours SECRET"}[edit]
		if prefilled != "A-ours SECRET" || w.files.snapshot()["skills/a.md"] != want {
			t.Fatalf("edit=%v: prefilled %q, file %q; want %q", edit, prefilled, w.files.snapshot()["skills/a.md"], want)
		}
	}
}

// A clone that never merged, whose source still holds what the clone was
// minted with (the same dataHashes), has nothing new: no task, no commit.
func TestMerge_NeverMergedAndTheSourceUnchanged(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.source.entries = append([]chain.IntelligentData(nil), w.cloneAtMint.entries...)
	st := w.run()
	if st.State != StateNothingNew || w.commitN != 0 || len(w.tasks.created) != 0 {
		t.Fatalf("status %+v (commits %d, tasks %d)", st, w.commitN, len(w.tasks.created))
	}
}

// The not-done fallback knows a unit holding a secret, left as the agent
// found it (the file as it is, not its committed copy), as the clone's own:
// it is left for the owner, not taken as decided.
func TestMerge_NotDoneLeavesAnUntouchedUnitHoldingASecret(t *testing.T) {
	base, theirs, ours := scenario(t)
	ours.roles["skills/"]["a.md"] = []byte("A-ours SECRET")
	w := newWorld(t, base, theirs, ours)
	w.tasks.state = framework.TaskState{State: "done", Summary: "undecided", NotDone: []string{"skills/a.md: waiting for the owner"}}
	deps := w.deps()
	deps.Committed = scrubbedFiles{w.files}
	st := w.runWith(deps)
	if st.State != StateCommitted || len(st.Deferred) != 1 || st.Deferred[0] != "skills/a.md" {
		t.Fatalf("status %+v; want skills/a.md left for the owner", st)
	}
	if got := w.files.snapshot()["skills/a.md"]; got != "A-ours SECRET" {
		t.Fatalf("file %q", got)
	}
}

// The source's policy is asked again before anything is written: a grant
// revoked while the task waited for the owner stops the merge.
func TestMerge_ARevokedGrantStopsTheMergeBeforeItWrites(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	w.tasks.agent = func(framework.TaskSpec) { w.allowed = false }
	st := w.run()
	if st.State != StateFailed || !strings.Contains(st.Reason, "not allowed any more") {
		t.Fatalf("status %+v", st)
	}
	if w.commitN != 0 || !equalMaps(w.files.snapshot(), before) {
		t.Fatalf("%d commits, files %v", w.commitN, w.files.snapshot())
	}
}

// A commit refused because the agent changed hands is not retried: the
// files go back at once.
func TestMerge_AnOwnerChangeIsNotRetried(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	calls := 0
	deps := w.deps()
	deps.Commit = func(context.Context, *uploader.UpstreamCommit) error {
		calls++
		return ErrOwnerChanged
	}
	st := w.runWith(deps)
	if st.State != StateFailed || !strings.Contains(st.Reason, "another owner") || calls != 1 {
		t.Fatalf("status %+v, %d commit calls", st, calls)
	}
	if !equalMaps(w.files.snapshot(), before) {
		t.Fatalf("files not put back: %v", w.files.snapshot())
	}
}

// A task that cannot be read for pollGiveUp ends the merge, and is archived
// so it does not go on beside a next merge once its workspace is removed.
func TestMerge_AnUnreadableTaskIsArchived(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	before := w.files.snapshot()
	prev := pollGiveUp
	pollGiveUp = 5 * time.Millisecond
	t.Cleanup(func() { pollGiveUp = prev })
	w.tasks.readErr = errors.New("connection refused")
	st := w.run()
	if st.State != StateFailed || !strings.Contains(st.Reason, "could not be read") {
		t.Fatalf("status %+v", st)
	}
	if len(w.tasks.archived) != 1 || w.tasks.archived[0] != st.TaskID || w.commitN != 0 || !equalMaps(w.files.snapshot(), before) {
		t.Fatalf("archived %v, %d commits", w.tasks.archived, w.commitN)
	}
}

// Auto-take units the agent put back to the clone's own version, with work
// reported not done and nothing named in DEFERRED, are left for the owner
// too (seen live: a model reverted every auto-take "for the owner's
// consent" and the changes were lost); the auto-takes it kept go in.
func TestMerge_NotDoneLeavesRevertedAutoTakes(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.tasks.agent = func(spec framework.TaskSpec) {
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		for _, f := range []struct{ path, content string }{
			{l.result(leafRole, ""), "P0"},
			{l.result("memory/", "m.md"), "M0"},
		} {
			if err := os.WriteFile(f.path, []byte(f.content), 0o644); err != nil {
				t.Error(err)
			}
		}
	}
	w.tasks.state = framework.TaskState{State: "done", Summary: "kept mine", NotDone: []string{"the persona and m.md need my owner's consent"}}
	st := w.run()
	sort.Strings(st.Deferred)
	if st.State != StateCommitted || strings.Join(st.Deferred, ",") != "APPEND_SYSTEM.md,memory/m.md,skills/a.md" {
		t.Fatalf("status %+v; want the persona, m.md and the conflict left", st)
	}
	got := w.files.snapshot()
	if got[leafRole] != "P0" || got["memory/m.md"] != "M0" || got["skills/a.md"] != "A-ours" || got["skills/n.md"] != "N1" || got["memory-public/pub.md"] != "U1" {
		t.Fatalf("files %v; want the left units as the clone had them, the other auto-takes taken", got)
	}
}

// A commit of the clone's version again (to take up the units left last
// time) is told from the last one by its merge id.
func TestRecordOnChain_TellsMergesApart(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	svc := New(w.deps())
	up := &uploader.UpstreamCommit{Plaintext: []byte("{}"), Source: "5", Digest: "0x01", Merge: "m1"}
	root := w.put(uploader.UpstreamRole, up.Plaintext)
	w.clone = agentState{entries: []chain.IntelligentData{{DataDescription: w.describe(uploader.UpstreamRole, root, up), DataHash: root}}}
	for _, c := range []struct {
		merge string
		want  bool
	}{{"m1", true}, {"m2", false}, {"", true}} {
		got, err := svc.recordOnChain(context.Background(), &uploader.UpstreamCommit{Source: "5", Digest: "0x01", Merge: c.merge})
		if err != nil || got != c.want {
			t.Errorf("merge %q: %v, %v; want %v", c.merge, got, err, c.want)
		}
	}
	// An entry from before merge ids matches on source and digest.
	old := &uploader.UpstreamCommit{Source: "5", Digest: "0x01"}
	w.clone = agentState{entries: []chain.IntelligentData{{DataDescription: descRef(uploader.UpstreamRole, root, old), DataHash: root}}}
	if got, _ := svc.recordOnChain(context.Background(), &uploader.UpstreamCommit{Source: "5", Digest: "0x01", Merge: "m2"}); !got {
		t.Error("an entry without a merge id did not match")
	}
}
