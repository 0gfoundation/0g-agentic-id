package uploader

import (
	"context"
	"encoding/json"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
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

type keptRecord struct {
	Data      string       `json:"data"`
	Plaintext []byte       `json:"plaintext"`
	Upstream  *upstreamRef `json:"upstream"`
}

func recordOf(entry chain.IntelligentData, up *UpstreamCommit) *keptRecord {
	return &keptRecord{Data: rootHexOf(entry), Plaintext: up.Plaintext,
		Upstream: &upstreamRef{Source: up.Source, Digest: up.Digest, Merge: up.Merge, Deferred: up.Deferred}}
}

func (u *Uploader) KeepUpstreamIn(load func() ([]byte, error), save func([]byte) error) {
	u.saveRecord = save
	b, err := load()
	if err != nil {
		return
	}
	var r keptRecord
	if json.Unmarshal(b, &r) == nil && r.Upstream != nil && len(r.Plaintext) > 0 {
		u.kept = &r
	}
}

func (u *Uploader) CarryUpstreamIn(load func() ([]byte, error), save func([]byte) error) {
	u.saveCarried = save
	b, err := load()
	if err != nil {
		return
	}
	var r keptRecord
	if json.Unmarshal(b, &r) == nil && r.Upstream != nil && len(r.Plaintext) > 0 {
		u.carry = r.commit()
	}
}

func (r *keptRecord) commit() *UpstreamCommit {
	ref := r.Upstream
	return &UpstreamCommit{Plaintext: r.Plaintext, Source: ref.Source, Digest: ref.Digest, Merge: ref.Merge, Deferred: ref.Deferred}
}

func (u *Uploader) keepRecord(r *keptRecord) {
	if r == nil || u.saveRecord == nil {
		return
	}
	u.kept = r
	b, err := json.Marshal(r)
	if err == nil {
		err = u.saveRecord(b)
	}
	if err != nil {
		logger.Logf("uploader: keep a copy of the upstream record: %v", err)
	}
}

func (u *Uploader) recordCopy(e *chain.IntelligentData) *UpstreamCommit {
	if e == nil || u.kept == nil || u.kept.Data != rootHexOf(*e) {
		return nil
	}
	return u.kept.commit()
}

func (u *Uploader) fetchRecord(ctx context.Context, st chainState) {
	e := findChainEntry(st.entries, UpstreamRole)
	if u.home == nil || u.saveRecord == nil || e == nil || !pointerOf(e.DataDescription).V2() || u.recordCopy(e) != nil {
		return
	}
	sealedKey, err := st.sealedKey(e)
	if err == nil {
		var dataKey []byte
		if dataKey, err = dataplane.OpenDataKey(sealedKey, u.agentSealPriv, u.agentKEM); err == nil {
			var up *UpstreamCommit
			if up, err = u.recordOnChain(ctx, e, dataKey); err == nil {
				u.keepRecord(recordOf(*e, up))
				return
			}
		}
	}
	logger.Logf("uploader: the upstream record cannot be read for a copy on the disk: %v", err)
}

// CarryUpstream has every commit without a record of its own carry up until
// the chain names it (its merge id and digest): a merge whose commit's
// outcome is unknown (its transaction still pending) leaves its merged files
// on disk, and a drift commit made from them must not name the record before
// the merge. It is kept on the disk (CarryUpstreamIn), so the next boot of
// this container carries it too. nil drops it: the merge was taken back.
func (u *Uploader) CarryUpstream(up *UpstreamCommit) {
	u.carryMu.Lock()
	defer u.carryMu.Unlock()
	u.setCarry(up)
}

func (u *Uploader) setCarry(up *UpstreamCommit) {
	if u.carry == up {
		return
	}
	u.carry = up
	if u.saveCarried == nil {
		return
	}
	var b []byte
	var err error
	if up != nil {
		b, err = json.Marshal(&keptRecord{Plaintext: up.Plaintext,
			Upstream: &upstreamRef{Source: up.Source, Digest: up.Digest, Merge: up.Merge, Deferred: up.Deferred}})
	}
	if err == nil {
		err = u.saveCarried(b)
	}
	if err != nil {
		logger.Logf("uploader: keep the upstream record of a merge that is not on chain: %v", err)
	}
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
			u.setCarry(nil)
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
