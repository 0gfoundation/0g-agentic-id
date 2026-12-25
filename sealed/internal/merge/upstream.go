// Package merge runs an upstream merge (docs/clone-merge.md): a clone takes
// in its source's later iData versions without losing its own changes.
//
// The steps, each a Status.State:
//
//	checking   CloneGate.mergeAllowed(clone) on chain (the gate's address
//	           from the attestor's GET /config); no source, not allowed or
//	           unreadable → failed, nothing decrypted
//	pulling    theirs = the source's current iData, keys re-sealed to this
//	           clone by the attestor (POST /merge/keys) and checked against
//	           the chain; base = what the clone's upstream record says it
//	           merged last, or the clone's own iData at its mint block;
//	           ours = the clone's files as the watcher would commit them.
//	           Same digest as the record → nothing-new
//	merging    a three-way plan per unit (plan.go), the units written to a
//	           read-only pending area and a result tree the agent edits
//	           (pending.go), and a 0g-harness task that reviews and merges
//	           them (instructions.go)
//	applying   the task done: the result units written to the live role
//	           directories, then one update transaction with the merged
//	           content and the new upstream record, never beside a watcher
//	           commit
//	committed  / nothing-new / failed
package merge

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/uploader"
)

// recordVersion is the upstream record's "v".
const recordVersion = 1

// MergedItem is one entry of the merged source version: its role and
// dataHash, in the source's intelligentDatasOf order.
type MergedItem struct {
	Role     string `json:"role"`
	DataHash string `json:"data_hash"` // 0x + 64 hex
	Storage  string `json:"storage,omitempty"`
}

// Record is the plaintext of the clone's `upstream` iData item
// (uploader.UpstreamRole):
//
//	{"v":1,"source_agent_id":"<decimal>","merged":[{"role","data_hash"},…],"block":<uint>,
//	 "merge_id":"<id>","deferred":[{"role","path","base","no_base"},…]}
//
// Merged is the source's full iData list of the version last merged, and
// Block the chain block that version was read at (0: read as the latest
// state of a node that could not serve that block). MergeID names the merge
// that wrote it. Deferred lists the units that merge left for the owner:
// the clone kept its own version of each, and the next merge plans each
// against the base it had then, so it comes back. merge_id and deferred
// are left out when empty; a record without them defers nothing.
// clone_agent_id names the clone whose merge wrote it: a clone mints with a
// copy of its source's entries, a record included, and one naming another
// agent is not this clone's (records written before it have none).
type Record struct {
	V             int            `json:"v"`
	SourceAgentID string         `json:"source_agent_id"`
	Merged        []MergedItem   `json:"merged"`
	Block         uint64         `json:"block"`
	MergeID       string         `json:"merge_id,omitempty"`
	Deferred      []DeferredUnit `json:"deferred,omitempty"`
	CloneAgentID  string         `json:"clone_agent_id,omitempty"`
}

// DeferredUnit is a unit a merge left for the owner, with where its base
// is: the dataHash of the role blob holding it (Base; the unit absent from
// that blob was absent at base), the role absent at base (Base empty), or
// no base at all (NoBase).
type DeferredUnit struct {
	Role    string `json:"role"`
	Path    string `json:"path"`
	Base    string `json:"base,omitempty"` // 0x + 64 hex
	NoBase  bool   `json:"no_base,omitempty"`
	Storage string `json:"storage,omitempty"`
}

// NewRecord is the record of merging source's version merged, read at block,
// by merge mergeID, which left deferred for the owner.
func NewRecord(source *big.Int, merged []MergedItem, block uint64, mergeID string, deferred []DeferredUnit) Record {
	return Record{V: recordVersion, SourceAgentID: source.String(), Merged: merged, Block: block, MergeID: mergeID, Deferred: deferred}
}

// ForClone is the record written by a merge of clone.
func (r Record) ForClone(clone *big.Int) Record {
	r.CloneAgentID = clone.String()
	return r
}

// Encode returns the record's plaintext.
func (r Record) Encode() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.Merged == nil {
		r.Merged = []MergedItem{}
	}
	return json.Marshal(r)
}

// DecodeRecord parses and checks a record's plaintext.
func DecodeRecord(b []byte) (Record, error) {
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, fmt.Errorf("upstream record: %w", err)
	}
	if err := r.validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

func (r Record) validate() error {
	if r.V != recordVersion {
		return fmt.Errorf("upstream record: unsupported version %d", r.V)
	}
	if n, ok := new(big.Int).SetString(r.SourceAgentID, 10); !ok || n.Sign() <= 0 || n.String() != r.SourceAgentID {
		return fmt.Errorf("upstream record: source_agent_id %q is not a decimal agentId", r.SourceAgentID)
	}
	if r.CloneAgentID != "" {
		if n, ok := new(big.Int).SetString(r.CloneAgentID, 10); !ok || n.Sign() <= 0 || n.String() != r.CloneAgentID {
			return fmt.Errorf("upstream record: clone_agent_id %q is not a decimal agentId", r.CloneAgentID)
		}
	}
	for i, m := range r.Merged {
		if m.Role == "" {
			return fmt.Errorf("upstream record: merged[%d] has no role", i)
		}
		if _, err := parseHash(m.DataHash); err != nil {
			return fmt.Errorf("upstream record: merged[%d]: %w", i, err)
		}
	}
	for i, d := range r.Deferred {
		if !isTracked(d.Role) {
			return fmt.Errorf("upstream record: deferred[%d]: %q is not a merged role", i, d.Role)
		}
		if (d.Role == leafRole) != (d.Path == "") {
			return fmt.Errorf("upstream record: deferred[%d]: path %q does not fit role %s", i, d.Path, d.Role)
		}
		if d.Base != "" {
			if d.NoBase {
				return fmt.Errorf("upstream record: deferred[%d]: a base and no base", i)
			}
			if _, err := parseHash(d.Base); err != nil {
				return fmt.Errorf("upstream record: deferred[%d]: %w", i, err)
			}
		}
	}
	return nil
}

// Hashes returns the merged dataHashes of the tracked roles, in order (what
// Digest is taken over).
func (r Record) Hashes() ([][32]byte, error) {
	out := make([][32]byte, 0, len(r.Merged))
	for _, m := range r.Merged {
		if !isTracked(m.Role) {
			continue
		}
		h, err := parseHash(m.DataHash)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// Commit is the record as the uploader commits it: the plaintext, and the
// source and digest its dataDescription names.
func (r Record) Commit() (*uploader.UpstreamCommit, error) {
	b, err := r.Encode()
	if err != nil {
		return nil, err
	}
	hashes, err := r.Hashes()
	if err != nil {
		return nil, err
	}
	return &uploader.UpstreamCommit{Plaintext: b, Source: r.SourceAgentID, Digest: DigestHex(hashes), Merge: r.MergeID, Deferred: len(r.Deferred)}, nil
}

// Digest is keccak256 of the dataHashes concatenated in order — of the
// tracked roles' entries only (TrackedRoles), in intelligentDatasOf order:
// what the upstream entry's dataDescription names, so an app compares it
// with the source's live iData to see whether the source moved on in what a
// merge takes. A source that changed only other roles (its framework, its
// own upstream record) has nothing new.
func Digest(hashes [][32]byte) [32]byte {
	buf := make([]byte, 0, 32*len(hashes))
	for _, h := range hashes {
		buf = append(buf, h[:]...)
	}
	var out [32]byte
	copy(out[:], crypto.Keccak256(buf))
	return out
}

// DigestHex is Digest as 0x-prefixed lowercase hex.
func DigestHex(hashes [][32]byte) string {
	d := Digest(hashes)
	return "0x" + hex.EncodeToString(d[:])
}

// hashHex is a 32-byte hash as 0x-prefixed lowercase hex.
func hashHex(h [32]byte) string { return "0x" + hex.EncodeToString(h[:]) }

// parseHash parses 0x-prefixed 32-byte hex.
func parseHash(s string) ([32]byte, error) {
	var h [32]byte
	if !strings.HasPrefix(s, "0x") {
		return h, errors.New("hash " + quote(s) + " is not 0x-prefixed")
	}
	b, err := hex.DecodeString(s[2:])
	if err != nil || len(b) != 32 {
		return h, errors.New("hash " + quote(s) + " is not 32 bytes of hex")
	}
	copy(h[:], b)
	return h, nil
}

func quote(s string) string {
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return fmt.Sprintf("%q", s)
}
