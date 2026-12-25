package merge

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"strings"
	"testing"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
)

// pastSource is the source at one block, with the data keys it had then.
type pastSource struct {
	block uint64
	state agentState
	keys  map[string][]byte
	calls int
}

func (p *pastSource) answer(w *world, block uint64) (*KeysAnswer, error) {
	if p == nil {
		return nil, errors.New("HTTP 503: no state at that block")
	}
	p.calls++
	if block != p.block {
		return nil, fmt.Errorf("asked for block %d, the record's is %d", block, p.block)
	}
	ans := &KeysAnswer{Source: big.NewInt(sourceID)}
	for _, e := range p.state.entries {
		role, _ := descriptionOf(e.DataDescription, "")
		if !isTracked(role) {
			continue
		}
		// An ECIES key stays one, as the attestor re-seals it.
		sk, err := dataplane.SealDataKey(p.keys[role], w.clonePub)
		if err != nil {
			return nil, err
		}
		ans.Entries = append(ans.Entries, KeyEntry{Description: e.DataDescription, DataHash: e.DataHash, SealedKey: sk})
	}
	return ans, nil
}

// toClone seals a source key to the clone: hybrid once the source moved.
func (w *world) toClone(key []byte) ([]byte, error) {
	if w.kem == nil {
		return dataplane.SealDataKey(key, w.clonePub)
	}
	return hybridkem.Seal(w.clonePub, w.kem.Public(), hybridkem.ContextDataKey, key)
}

// moveSource commits theirs as the source's version under new data keys, and
// returns the source as it was.
func (w *world) moveSource(theirs contents) *pastSource {
	w.t.Helper()
	kem, err := hybridkem.Generate()
	if err != nil {
		w.t.Fatal(err)
	}
	past := &pastSource{block: w.head, state: w.source, keys: maps.Clone(w.roleKeys)}
	for _, role := range TrackedRoles {
		delete(w.roleKeys, role)
	}
	w.kem = kem
	w.source = w.version(theirs, w.sourcePub)
	return past
}

// The source moved to new data keys after the clone's last merge: the base
// opens with the keys the source had then, so what the clone did not touch is
// taken without the agent. An attestor that cannot tell them leaves every
// differing unit to the agent, and the merge after that has a base again.
func TestMerge_TheSourceMovedToNewDataKeys(t *testing.T) {
	for _, known := range []bool{true, false} {
		t.Run(fmt.Sprintf("old keys known %v", known), func(t *testing.T) {
			base, theirs, ours := scenario(t)
			w := newWorld(t, base, theirs, ours)
			if st := w.run(); st.State != StateCommitted {
				t.Fatalf("first merge: %+v", st)
			}
			theirs.persona = "P2"
			past := w.moveSource(theirs)
			if known {
				w.past = past
			}
			w.tasks.ran = false
			w.tasks.agent = nil
			st := w.run()
			if st.State != StateCommitted || st.Units == nil {
				t.Fatalf("status %+v", st)
			}
			if known {
				if st.Units.Auto != 1 || st.Units.Agent != 0 || strings.Contains(st.Note, "no base") {
					t.Fatalf("units %+v, note %q", st.Units, st.Note)
				}
				if got := w.files.snapshot(); got[leafRole] != "P2" || got["skills/a.md"] != "A-ours" {
					t.Fatalf("files %v", got)
				}
				if past.calls != 1 {
					t.Fatalf("asked for the old keys %d times", past.calls)
				}
			} else if st.Units.Agent < 2 || !strings.Contains(st.Note, "no base") {
				t.Fatalf("units %+v, note %q", st.Units, st.Note)
			}

			// The record now names a version under the new keys.
			theirs.persona = "P3"
			w.past = &pastSource{block: w.head, state: w.source, keys: maps.Clone(w.roleKeys)}
			w.source = w.version(theirs, w.sourcePub)
			w.tasks.ran = false
			if st = w.run(); st.State != StateCommitted || st.Units.Auto+st.Units.Agent != 1 || strings.Contains(st.Note, "no base") {
				t.Fatalf("the merge after: %+v units %+v", st, st.Units)
			}
		})
	}
}

// A unit the last merge left for the owner keeps its base through the move.
func TestMerge_ALeftUnitKeepsItsBaseWhenTheSourceMoves(t *testing.T) {
	base, theirs, ours := scenario(t)
	w := newWorld(t, base, theirs, ours)
	w.tasks.agent = func(spec framework.TaskSpec) {
		l := newLayout(spec.Metadata["merge_id"], w.tasks.home)
		if err := os.WriteFile(l.deferred(), []byte("skills/a.md\n"), 0o644); err != nil {
			t.Error(err)
		}
	}
	if st := w.run(); st.State != StateCommitted || len(st.Deferred) != 1 {
		t.Fatalf("first merge: %+v", st)
	}
	w.past = w.moveSource(theirs)
	w.tasks.ran = false
	var got []byte
	w.tasks.agent = func(spec framework.TaskSpec) {
		got, _ = os.ReadFile(newLayout(spec.Metadata["merge_id"], w.tasks.home).side(sideBase, "skills/", "a.md"))
	}
	st := w.run()
	if st.State != StateCommitted || st.Units.Agent != 1 || !bytes.Equal(got, []byte("A0")) {
		t.Fatalf("status %+v units %+v base %q", st, st.Units, got)
	}
}
