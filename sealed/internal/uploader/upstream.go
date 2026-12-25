package uploader

import (
	"encoding/json"

	"seal-verify/internal/chain"
)

// UpstreamRole is the iData role of a clone's upstream record
// (docs/clone-merge.md): the version of its source the clone last merged.
// sealed owns it, for every framework: no adapter declares it, bootstrap
// hands it to no adapter, and Apply carries it through every commit as it is
// on chain. Only an upstream merge (internal/merge) writes a new one, in the
// same update as the merged content (ApplyWith).
const UpstreamRole = "upstream"

// UpstreamCommit is a new upstream record for ApplyWith: the record's
// plaintext (merge.Record) and the facts its dataDescription names, so an
// app can tell from the chain alone whether the source moved on and whether
// anything waits for the owner.
type UpstreamCommit struct {
	Plaintext []byte
	// Source is the source agentId, in decimal.
	Source string
	// Digest is the 0x-prefixed keccak256 of the merged version's
	// dataHashes, concatenated in order (merge.Digest).
	Digest string
	// Merge is the merge's id: it tells this commit from an earlier one of
	// the same version.
	Merge string
	// Deferred counts the units the merge left for the owner (the clone
	// kept its own version; the next merge asks again).
	Deferred int
}

// upstreamRef is the dataDescription field of an upstream entry, next to the
// fields every leaf entry has:
//
//	"upstream": {"source": "<decimal agentId>", "digest": "0x<keccak256>", "merge": "<id>", "deferred": <n>}
//
// merge and deferred are left out when empty or 0.
type upstreamRef struct {
	Source   string `json:"source"`
	Digest   string `json:"digest"`
	Merge    string `json:"merge,omitempty"`
	Deferred int    `json:"deferred,omitempty"`
}

// CarryUpstream has every commit without a record of its own carry up until
// the chain names it (its merge id and digest): a merge whose commit's
// outcome is unknown (its transaction still pending) leaves its merged files
// on disk, and a drift commit made from them must not name the record before
// the merge. A commit with a record of its own (the next merge) drops it.
func (u *Uploader) CarryUpstream(up *UpstreamCommit) {
	u.carryMu.Lock()
	defer u.carryMu.Unlock()
	u.carry = up
}

// carried is the record CarryUpstream set, nil once the chain's upstream
// entry names it (which drops it).
func (u *Uploader) carried(onChain *chain.IntelligentData) *UpstreamCommit {
	u.carryMu.Lock()
	defer u.carryMu.Unlock()
	if u.carry == nil {
		return nil
	}
	if onChain != nil {
		var d struct {
			Upstream *upstreamRef `json:"upstream"`
		}
		if json.Unmarshal([]byte(onChain.DataDescription), &d) == nil && d.Upstream != nil &&
			d.Upstream.Merge == u.carry.Merge && d.Upstream.Digest == u.carry.Digest {
			u.carry = nil
			return nil
		}
	}
	return u.carry
}

func names(onChain *chain.IntelligentData, up *UpstreamCommit) bool {
	if onChain == nil || up.Merge == "" {
		return false
	}
	var d onChainDescription
	return json.Unmarshal([]byte(onChain.DataDescription), &d) == nil && d.Upstream != nil &&
		d.Upstream.Merge == up.Merge && d.Upstream.Digest == up.Digest
}
