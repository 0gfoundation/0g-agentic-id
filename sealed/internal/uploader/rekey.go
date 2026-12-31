package uploader

// LEGACY(ecies-data-key): this file, and every piece marked so (`git grep -n
// 'LEGACY(ecies-data-key)'`). A data key sealed with ECIES is exposed: a
// quantum computer opens the sealedKey the chain shows, whatever the same key
// is sealed with later. Rekey gives each such role a new data key, sealed in
// the hybrid form, and encrypts and uploads its content again under it. Once
// no agent on any chain has an ECIES sealedKey, all of it goes.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

// ErrRekeyFunds is Rekey's when the seal wallet does not hold what the whole
// move takes. Nothing was uploaded or sent.
var ErrRekeyFunds = errors.New("the seal wallet cannot pay for moving to new data keys")

// Rekey moves the agent off ECIES data keys, in one update with whatever else
// drifted: all of it reaches the chain or none. plaintexts are every role's
// content, as for Apply. left is how many entries still have an ECIES key
// after it (a role whose content could not be read keeps its own). It does
// nothing, and reads only the chain, when there is none to move. The caller
// keeps it from running beside another Apply (watcher.Exclusive).
func (u *Uploader) Rekey(ctx context.Context, plaintexts func() map[string][]byte) (left int, err error) {
	if !u.sealsHybrid() {
		return 0, nil
	}
	n, err := u.eciesEntries(ctx)
	if err != nil || n == 0 {
		return n, err
	}
	contents := plaintexts()
	plan, err := u.planRekey(ctx, contents)
	if err != nil {
		return n, err
	}
	// A wallet that cannot be read does not stop the move: a step that
	// cannot pay fails by itself.
	if f, err := u.CommitFunds(ctx, plan); err == nil && f.Short() {
		return n, fmt.Errorf("%w: it holds %s OG and needs about %s OG", ErrRekeyFunds, FormatOG(f.Balance), FormatOG(f.Need))
	}
	logger.Logf("uploader.Rekey: %d entries have an ECIES data key; uploading %d blobs under new keys", n, plan.Uploads)
	if err := u.apply(ctx, func() map[string][]byte { return contents }, nil, applyMode{rekey: true}); err != nil {
		return n, err
	}
	return u.eciesEntries(ctx)
}

func (u *Uploader) movesAndRekeys(entries []chain.IntelligentData) bool {
	return u.sealsHybrid() && u.home != nil && (u.untold || slices.ContainsFunc(entries, func(e chain.IntelligentData) bool {
		return u.keeps(roleOf(e.DataDescription)) && u.onV1(&e)
	}))
}

func (u *Uploader) eciesEntries(ctx context.Context) (n int, err error) {
	st, err := u.readChain(ctx)
	if err != nil {
		return 0, fmt.Errorf("uploader.Rekey: %w", err)
	}
	for i := range st.entries {
		if movable(&st.entries[i], st.keys) {
			n++
		}
	}
	return n, nil
}

// movable reports whether entry's data key is an ECIES one.
func movable(entry *chain.IntelligentData, keys map[[32]byte][]byte) bool {
	if entry == nil {
		return false
	}
	sealedKey, ok := keys[entry.DataHash]
	return ok && !hybridkem.IsHybrid(sealedKey)
}

// planRekey counts what the move sends, with what else drifted.
func (u *Uploader) planRekey(ctx context.Context, plaintexts map[string][]byte) (CommitPlan, error) {
	st, err := u.readChain(ctx)
	if err != nil {
		return CommitPlan{}, fmt.Errorf("uploader.Rekey: %w", err)
	}
	p, err := u.decide(ctx, plaintexts, nil, st, applyMode{rekey: true}, nil)
	if err != nil {
		return CommitPlan{}, fmt.Errorf("uploader.Rekey: %w", err)
	}
	return p.CommitPlan, nil
}

// rekeyOf returns the data key entry's role moves to, with its sealed form,
// and the old one, which still opens what is committed. The new key is kept
// until an update lands, like a new role's (pendingUploads), under basis:
// what is uploaded under it is never taken for a blob under the old key.
func (u *Uploader) rekeyOf(entry *chain.IntelligentData, keys map[[32]byte][]byte) (k pendingKey, oldKey []byte, basis string, err error) {
	role := roleOf(entry.DataDescription)
	oldKey, err = dataplane.OpenDataKey(keys[entry.DataHash], u.agentSealPriv, u.agentKEM)
	if err != nil {
		return k, nil, "", fmt.Errorf("uploader.Rekey: open %s's data key: %w", role, err)
	}
	basis = basisOf(entry) + "/rekey"
	k, err = u.newKey(role + "\x00" + basis)
	return k, oldKey, basis, err
}

// committedBlob downloads and decrypts a blob encrypted under oldKey.
func (u *Uploader) committedBlob(ctx context.Context, root [32]byte, at dataplane.Location, oldKey []byte) ([]byte, error) {
	ct, err := u.storage.Download(ctx, root, at)
	if err != nil {
		return nil, fmt.Errorf("download: %w", outOfReach{err})
	}
	return dataplane.Decrypt(ct, oldKey)
}

// committedEntry is the content of a committed manifest entry.
func (u *Uploader) committedEntry(ctx context.Context, ptr manifest.StoragePtr, at dataplane.Location, oldKey []byte) ([]byte, error) {
	var d onChainDescription
	d.StoragePtr.RootHash = ptr.RootHash
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	root, err := rootOf(string(b))
	if err != nil {
		return nil, err
	}
	return u.committedBlob(ctx, root, at, oldKey)
}

// recordOnChain is the committed upstream record as a new commit of it, for
// a move to a new key or to the agent's own storage account.
func (u *Uploader) recordOnChain(ctx context.Context, entry *chain.IntelligentData, oldKey []byte) (*UpstreamCommit, error) {
	if up := u.recordCopy(entry); up != nil {
		return up, nil
	}
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	var d onChainDescription
	if err := json.Unmarshal([]byte(entry.DataDescription), &d); err != nil {
		return nil, err
	}
	if d.Upstream == nil {
		return nil, errors.New("its description names no source")
	}
	root, err := rootOf(entry.DataDescription)
	if err != nil {
		return nil, err
	}
	pt, err := u.committedBlob(ctx, root, u.locationOf(entry), oldKey)
	if err != nil {
		return nil, err
	}
	return &UpstreamCommit{Plaintext: pt, Source: d.Upstream.Source, Digest: d.Upstream.Digest,
		Merge: d.Upstream.Merge, Deferred: d.Upstream.Deferred}, nil
}
