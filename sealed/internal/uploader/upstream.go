package uploader

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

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

// upstreamEntry returns the upstream entry the update carries, with its
// sealed key: a new one built from up (or from the record CarryUpstream
// set), else the one on chain as it is, else none.
func (u *Uploader) upstreamEntry(
	ctx context.Context,
	up *UpstreamCommit,
	chainEntries []chain.IntelligentData,
	chainSealedKeys map[[32]byte][]byte,
	rekey bool,
) (*chain.IntelligentData, []byte, error) {
	onChain := findChainEntry(chainEntries, UpstreamRole)
	if up != nil {
		u.CarryUpstream(nil)
	} else if c := u.carried(onChain); c != nil {
		logger.Logf("uploader.Apply: carrying the upstream record of merge %s, whose own commit has not been seen on chain", c.Merge)
		up = c
	}
	// LEGACY(ecies-data-key): the record moves with the roles. One that does
	// not open (its blob gone from storage, say) stays as it is: nothing in
	// it is worth stopping the others for (merge starts over without it).
	var moved pendingKey
	basis := basisOf(onChain)
	moves := rekey && movable(onChain, chainSealedKeys)
	if moves {
		k, oldKey, b, err := u.rekeyOf(onChain, chainSealedKeys)
		if err == nil && up == nil {
			up, err = u.upstreamOnChain(ctx, onChain, oldKey)
		}
		if err != nil {
			logger.Logf("uploader.Rekey: the upstream record keeps its data key: %v", err)
			moves = false
		} else {
			moved, basis = k, b
		}
	}
	if up == nil {
		if onChain == nil {
			return nil, nil, nil
		}
		sk, ok := chainSealedKeys[onChain.DataHash]
		if !ok {
			return nil, nil, fmt.Errorf("uploader.Apply: role %q has iData but no sealedKey", UpstreamRole)
		}
		if !u.onV1(onChain) {
			return onChain, sk, nil
		}
		dataKey, err := dataplane.OpenDataKey(sk, u.agentSealPriv, u.agentKEM)
		if err != nil {
			return nil, nil, fmt.Errorf("uploader.Apply: unseal data_key: %w", err)
		}
		moved, err := u.moveUpstream(ctx, onChain, dataKey)
		if err != nil {
			return nil, nil, fmt.Errorf("uploader.Apply: move the upstream record: %w", err)
		}
		return moved, sk, nil
	}
	if len(up.Plaintext) == 0 || up.Source == "" || up.Digest == "" {
		return nil, nil, fmt.Errorf("uploader.Apply: incomplete upstream record")
	}
	dataKey, sealedKey := moved.dataKey, moved.sealedKey
	if !moves {
		var err error
		if dataKey, sealedKey, err = u.resolveKey(UpstreamRole, onChain, chainSealedKeys); err != nil {
			return nil, nil, err
		}
	}
	sum := sha256.Sum256(up.Plaintext)
	contentHash := hex.EncodeToString(sum[:])
	if e, ok := u.pending.leaf(UpstreamRole, basis, contentHash); ok {
		logger.Logf("uploader.Apply: %s reuses the blob an earlier attempt uploaded (0x%x)", UpstreamRole, e.DataHash)
		return &e, sealedKey, nil
	}
	e, err := u.pushLeafWith(ctx, UpstreamRole, up.Plaintext, dataKey, &upstreamRef{Source: up.Source, Digest: up.Digest, Merge: up.Merge, Deferred: up.Deferred})
	if err != nil {
		return nil, nil, err
	}
	u.pending.keepLeaf(UpstreamRole, basis, contentHash, e)
	return &e, sealedKey, nil
}
