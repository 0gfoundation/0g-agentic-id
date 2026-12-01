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
}

// Record is the plaintext of the clone's `upstream` iData item
// (uploader.UpstreamRole):
//
//	{"v":1,"source_agent_id":"<decimal>","merged":[{"role","data_hash"},…],"block":<uint>}
//
// Merged is the source's full iData list of the version last merged, and
// Block the chain block that version was read at.
type Record struct {
	V             int          `json:"v"`
	SourceAgentID string       `json:"source_agent_id"`
	Merged        []MergedItem `json:"merged"`
	Block         uint64       `json:"block"`
}

// NewRecord is the record of merging source's version merged, read at block.
func NewRecord(source *big.Int, merged []MergedItem, block uint64) Record {
	return Record{V: recordVersion, SourceAgentID: source.String(), Merged: merged, Block: block}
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
	for i, m := range r.Merged {
		if m.Role == "" {
			return fmt.Errorf("upstream record: merged[%d] has no role", i)
		}
		if _, err := parseHash(m.DataHash); err != nil {
			return fmt.Errorf("upstream record: merged[%d]: %w", i, err)
		}
	}
	return nil
}

// Hashes returns the merged dataHashes, in order.
func (r Record) Hashes() ([][32]byte, error) {
	out := make([][32]byte, 0, len(r.Merged))
	for _, m := range r.Merged {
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
	return &uploader.UpstreamCommit{Plaintext: b, Source: r.SourceAgentID, Digest: DigestHex(hashes)}, nil
}

// Digest is keccak256 of the dataHashes concatenated in order: what the
// upstream entry's dataDescription names, so an app compares it with the
// source's live intelligentDatasOf to see whether the source moved on.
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
