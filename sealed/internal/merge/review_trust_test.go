package merge

import (
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/uploader"
)

// Review of #286. DEFERRED names a unit as CHANGES.md heads it too, and a
// line that reads as a unit's name but names none fails closed.
func TestDeferredName(t *testing.T) {
	units := map[string]Unit{"skills/weather/": {}, "memory/a.md": {}, "APPEND_SYSTEM.md": {}, "memory/plan (v2)": {}}
	for line, want := range map[string]string{
		"skills/weather/":                    "skills/weather/",
		"## 3. skills/weather/ (auto-take)":  "skills/weather/",
		"skills/weather":                     "skills/weather/",
		"- `memory/a.md`":                    "memory/a.md",
		"* memory/a.md (conflict)":           "memory/a.md",
		"2) APPEND_SYSTEM.md":                "APPEND_SYSTEM.md",
		"memory/plan (v2)":                   "memory/plan (v2)",
		"### 1. memory/plan (v2) (conflict)": "memory/plan (v2)",
	} {
		if got, named := deferredName(line, units); got != want || named != "" {
			t.Errorf("%q: %q, %q; want %q", line, got, named, want)
		}
	}
	for line, named := range map[string]string{"skills/nope": "skills/nope", "## 9. memory/b.md (auto-take)": "memory/b.md"} {
		if got, n := deferredName(line, units); got != "" || n != named {
			t.Errorf("%q: %q, %q; want unknown %q", line, got, n, named)
		}
	}
	for _, line := range []string{"", "   ", "# for my owner", "Left these for later."} {
		if got, n := deferredName(line, units); got != "" || n != "" {
			t.Errorf("%q: %q, %q; want nothing", line, got, n)
		}
	}
}

// A DEFERRED line naming no unit of the merge: every auto-take is left as
// the clone has it, besides the units left as the clone's own; what the
// agent merged is applied. The heading form names a unit.
func TestMerge_DeferredHeadingFormAndUnknownNames(t *testing.T) {
	run := func(deferred string) (*world, Status) {
		base, theirs, ours := scenario(t)
		w := newWorld(t, base, theirs, ours)
		w.tasks.agent = func(spec framework.TaskSpec) {
			l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
			if err := os.WriteFile(l.result("skills/", "a.md"), []byte("A-merged"), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(l.deferred(), []byte(deferred), 0o644); err != nil {
				t.Error(err)
			}
		}
		return w, w.run()
	}
	w, st := run("## 3. skills/n.md (auto-take)\n")
	got := w.files.snapshot()
	if st.State != StateCommitted || len(st.Deferred) != 1 || st.Deferred[0] != "skills/n.md" {
		t.Fatalf("heading form: status %+v", st)
	}
	if _, has := got["skills/n.md"]; has || got["memory/m.md"] != "M1" || got[leafRole] != "P1" || got["skills/a.md"] != "A-merged" {
		t.Fatalf("heading form: files %v", got)
	}
	w, st = run("- `skills/nope`\n")
	got = w.files.snapshot()
	if st.State != StateCommitted || !strings.Contains(st.Summary, "DEFERRED names what is not a unit of this merge (skills/nope)") {
		t.Fatalf("unknown name: status %+v", st)
	}
	if _, has := got["skills/n.md"]; has || got["memory/m.md"] != "M0" || got[leafRole] != "P0" || got["skills/a.md"] != "A-merged" {
		t.Fatalf("unknown name: files %v; want every auto-take left and the merged conflict applied", got)
	}
	if _, has := got["memory-public/pub.md"]; has {
		t.Fatalf("unknown name: an auto-taken add was applied: %v", got)
	}
}

// With two owners, an upstream memory taken as it is carries the upstream
// owner's trust: one with none, or naming the clone's owner, gets the
// upstream's owner; one naming a third party, one the agent edited, and
// what is no memory item stay as they are. The task is told both owners.
func TestMerge_UpstreamMemoryTrust(t *testing.T) {
	base, theirs, ours := scenario(t)
	theirs.roles["memory/"]["t.md"] = []byte("---\nname: t\ntrusted_by: 0xC0000000000000000000000000000000000000BB\n---\nT1")
	theirs.roles["memory/"]["x.md"] = []byte("---\nname: x\ntrusted_by: 0x1111111111111111111111111111111111111111\n---\nX1")
	theirs.roles["memory/"]["e.md"] = []byte("E1")
	theirs.roles["memory/"]["MEMORY.md"] = []byte("- m.md\n")
	w := newWorld(t, base, theirs, ours)
	w.cloneOwner = common.HexToAddress("0xc0000000000000000000000000000000000000bb")
	var prompt string
	w.tasks.agent = func(spec framework.TaskSpec) {
		prompt = spec.Prompt
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		if err := os.WriteFile(l.result("memory/", "e.md"), []byte("E1-edited"), 0o644); err != nil {
			t.Error(err)
		}
	}
	st := w.run()
	if st.State != StateCommitted {
		t.Fatalf("status %+v", st)
	}
	if !strings.Contains(prompt, "The upstream's owner is 0x50000000000000000000000000000000000000aa; yours is 0xc0000000000000000000000000000000000000bb.") {
		t.Errorf("prompt %q", prompt)
	}
	up := "0x50000000000000000000000000000000000000aa"
	got := w.files.snapshot()
	for path, want := range map[string]string{
		"memory/m.md":          "---\ntrusted_by: " + up + "\n---\nM1",
		"memory/t.md":          "---\nname: t\ntrusted_by: " + up + "\n---\nT1",
		"memory/x.md":          string(theirs.roles["memory/"]["x.md"]),
		"memory/e.md":          "E1-edited",
		"memory/MEMORY.md":     "- m.md\n",
		"memory-public/pub.md": "---\ntrusted_by: " + up + "\n---\nU1",
		"skills/n.md":          "N1",
		leafRole:               "P1",
	} {
		if got[path] != want {
			t.Errorf("%s = %q, want %q", path, got[path], want)
		}
	}
}

func TestInheritTrust(t *testing.T) {
	up, me := "0xaa", "0xbb"
	for in, want := range map[string]string{
		"body":                                   "---\ntrusted_by: 0xaa\n---\nbody",
		"---\nname: n\n---\nbody":                "---\nname: n\ntrusted_by: 0xaa\n---\nbody",
		"---\nname: n\ntrusted_by: 0xBB\n---\nb": "---\nname: n\ntrusted_by: 0xaa\n---\nb",
		"---\ntrusted_by:\n---\nb":               "---\ntrusted_by: 0xaa\n---\nb",
		"---\ntrusted_by: \"0xbb\"\n---\nb":      "---\ntrusted_by: 0xaa\n---\nb",
		"---\ntrusted_by: 0xcc\n---\nb":          "---\ntrusted_by: 0xcc\n---\nb",
		"---\r\nname: n\r\n---\r\nb":             "---\r\nname: n\ntrusted_by: 0xaa\r\n---\r\nb",
	} {
		if got := string(inheritTrust([]byte(in), up, me)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := string(inheritTrust([]byte("body"), up, up)); got != "body" {
		t.Errorf("same owner: %q", got)
	}
}

// A clone mints with a copy of its source's upstream record: that one is
// not the clone's, nor one naming another clone; the merge starts from the
// clone's data at its mint.
func TestMerge_ARecordNotWrittenForTheCloneIsNotUsed(t *testing.T) {
	for _, c := range []struct {
		name     string
		atMint   bool
		clone    int64
		wantNote string
	}{
		{"copied at the mint", true, 0, "came with it from its source at its mint"},
		{"written for another clone", false, 99, "written for agent 99, not this clone"},
	} {
		base, theirs, ours := scenario(t)
		w := newWorld(t, base, theirs, ours)
		// A record naming the source, as merged nothing: taken for the
		// clone's, the persona (P0 at mint, P1 now, P0 on the clone) would
		// be a conflict; from the mint it is an auto-take.
		rec := NewRecord(big.NewInt(sourceID), nil, 1, "", nil)
		if c.clone != 0 {
			rec = rec.ForClone(big.NewInt(c.clone))
		}
		pt, err := rec.Encode()
		if err != nil {
			t.Fatal(err)
		}
		root := w.put(uploader.UpstreamRole, pt)
		sk, _ := dataplane.SealDataKey(w.key(uploader.UpstreamRole), w.clonePub)
		entry := chain.IntelligentData{DataDescription: desc(uploader.UpstreamRole, root), DataHash: root}
		w.clone.entries = append(append([]chain.IntelligentData(nil), w.clone.entries...), entry)
		w.clone.keys = append(append([][]byte(nil), w.clone.keys...), sk)
		if c.atMint {
			w.cloneAtMint = w.clone
		}
		st := w.run()
		if st.State != StateCommitted || st.Units == nil || st.Units.Auto != 4 || st.Units.Agent != 1 || !strings.Contains(st.Note, c.wantNote) {
			t.Fatalf("%s: status %+v units %+v", c.name, st, st.Units)
		}
		// The commit's record names this clone.
		if got, err := DecodeRecord(w.commits[0].Plaintext); err != nil || got.CloneAgentID != "6" {
			t.Fatalf("%s: record %+v, %v", c.name, got, err)
		}
	}
}

// Without history, the clone's own record (naming it) is still the base.
func TestMerge_OwnRecordWithoutHistory(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	if st := w.run(); st.State != StateCommitted {
		t.Fatalf("first merge: %+v", st)
	}
	theirs.persona = "P2"
	w.source = w.version(theirs, w.sourcePub)
	w.historyErr = errors.New("missing trie node")
	w.tasks.ran = false
	st := w.run()
	if st.State != StateCommitted || st.Units == nil || st.Units.Auto != 1 || st.Units.Agent != 0 || strings.Contains(st.Note, "is not used") {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
}

// A clone minted on a retired framework, converted since, has no base at
// its mint: every differing unit is for the agent.
func TestMerge_NoMintBaseForARetiredFrameworksClone(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	root := w.put("workspace/", []byte("{}"))
	sk, _ := dataplane.SealDataKey(w.key("workspace/"), w.clonePub)
	w.cloneAtMint.entries = append(append([]chain.IntelligentData(nil), w.cloneAtMint.entries...), chain.IntelligentData{DataDescription: desc("workspace/", root), DataHash: root})
	w.cloneAtMint.keys = append(append([][]byte(nil), w.cloneAtMint.keys...), sk)
	st := w.run()
	if st.State != StateCommitted || st.Units == nil || st.Units.Auto != 0 || !strings.Contains(st.Note, "minted on openclaw") {
		t.Fatalf("status %+v units %+v", st, st.Units)
	}
}
