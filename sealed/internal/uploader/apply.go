package uploader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/hybridkem"
	"seal-verify/internal/logger"
)

// Apply is the canonical "sync chain to disk" entry point. Called once per
// watcher tick. Wholesale-replacement semantics: constructs newDatas
// strictly from the adapter's declared roles' disk content, so any chain
// entry whose role is outside adapter.Roles() (legacy mint-only roles like
// `persona`, an old `framework` binding) gets dropped automatically. The one
// exception is sealed's own `upstream` record (upstream.go), carried
// verbatim with its sealed key.
//
// Per declared role, comparing the plaintext on disk to chainSnapshot:
//
//   - disk == sha256(Defaults(role)): omit from newDatas. §16.10
//     invariant: "plaintext = defaults ↔ no chain entry".
//   - disk == chain plaintext (cached chainSnapshot.ContentHash): reuse
//     the existing chain.IntelligentData verbatim — no encryption, no
//     0g-storage upload, no new sealedKey. Bandwidth + storage savings
//     compound to ~zero waste on every all-stable tick.
//   - disk != chain: encrypt with reused (or fresh) data_key, upload
//     ciphertext to 0g-storage, build fresh chain.IntelligentData.
//
// data_key reuse: if a role is already on chain we unseal the existing
// data_key (essential for manifest mode, where child blobs reference
// each other via storage_ptr encoded with the role-level key). New roles
// generate a fresh key.
//
// If the constructed newDatas array exactly equals current chainEntries
// (same set of role → DataHash bindings), the tx is skipped — saves gas
// when watcher polls find no actual change.
//
// Failure handling: any error (encrypt, 0g-storage upload, chain.Update)
// returns immediately without mutating the agent's state. The next tick will
// re-compute and retry — because chainSnapshot is unchanged on failure, the
// drift signal persists and Apply is naturally re-invoked. What the failed
// attempt already uploaded is kept (pending.go) and reused by the retry, so
// a blob is paid for once.
//
// plaintexts: caller (watcher tick) has already invoked adapter.EvolutionFor
// for every declared role this tick to seed currentSnapshot for /hello.
// It passes that same map in here so Apply doesn't re-read disk.
func (u *Uploader) Apply(ctx context.Context, plaintexts map[string][]byte) error {
	return u.ApplyWith(ctx, plaintexts, nil)
}

// ApplyWith is Apply that, when up is set, also replaces the upstream record
// with up in the same update transaction (an upstream merge commits the
// merged content and the record of what it merged together). The caller
// keeps it from running beside another Apply (watcher.Exclusive).
func (u *Uploader) ApplyWith(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit) error {
	return u.apply(ctx, plaintexts, up, applyMode{})
}

func (u *Uploader) HandInLast(ctx context.Context, plaintexts map[string][]byte) error {
	return u.apply(ctx, plaintexts, nil, applyMode{last: true})
}

func (u *Uploader) OnHandIn(f func(contentHashes map[string]string)) { u.handingIn = f }

// applyMode: last is the commit of a container told to stop; with rekey every
// role with an ECIES data key moves to a new one in the same update (rekey.go).
type applyMode struct{ last, rekey bool }

// apply is ApplyWith in one of these modes.
func (u *Uploader) apply(ctx context.Context, plaintexts map[string][]byte, up *UpstreamCommit, mode applyMode) error {
	chainEntries, err := u.chain.IntelligentDatasOf(ctx, u.tokenID)
	if err != nil {
		return fmt.Errorf("uploader.Apply: read chain entries: %w", err)
	}
	chainSealedKeys, err := u.chain.SealedKeysOf(ctx, u.tokenID)
	if err != nil {
		return fmt.Errorf("uploader.Apply: read sealedKeysOf: %w", err)
	}

	// Lock every declared role for the duration so a concurrent Apply
	// (e.g. a future caller besides the watcher tick) can't race.
	for _, r := range u.adapter.Roles() {
		lock := u.lockFor(r.Name)
		lock.Lock()
		defer lock.Unlock()
	}

	base := chainEntries
	if err := u.fits(ctx, plaintexts, up, chainEntries, chainSealedKeys, mode.rekey); err != nil {
		return fmt.Errorf("uploader.Apply: %w", err)
	}
	if chainEntries, err = u.bringHome(ctx, chainEntries, chainSealedKeys); err != nil {
		return fmt.Errorf("uploader.Apply: %w", err)
	}

	type outcome struct {
		role        string
		contentHash string
		dataHash    string // 0x... when on chain after this tx; "" when role was dropped
	}
	var outcomes []outcome

	newEntries := make([]chain.IntelligentData, 0, len(u.adapter.Roles()))
	newSealedKeys := make([][]byte, 0, len(u.adapter.Roles()))

	for _, r := range u.adapter.Roles() {
		plaintext, ok := plaintexts[r.Name]
		if !ok {
			// Caller didn't compute plaintext for this role (EvolutionFor
			// likely failed this tick). Conservatively preserve chain
			// entry if it exists — otherwise omit.
			if chainEntry := findChainEntry(chainEntries, r.Name); chainEntry != nil {
				sk, ok := chainSealedKeys[chainEntry.DataHash]
				if !ok {
					return fmt.Errorf("uploader.Apply: role %q has iData but no sealedKey", r.Name)
				}
				newEntries = append(newEntries, *chainEntry)
				newSealedKeys = append(newSealedKeys, sk)
			}
			continue
		}

		contentSum := sha256.Sum256(plaintext)
		contentHashHex := hex.EncodeToString(contentSum[:])
		defaultSum := sha256.Sum256(u.adapter.Defaults(r.Name))
		isDefault := contentSum == defaultSum

		chainEntry := findChainEntry(chainEntries, r.Name)
		away := u.onV1(chainEntry)
		moves := mode.rekey && movable(chainEntry, chainSealedKeys) // LEGACY(ecies-data-key)

		switch {
		case isDefault:
			// §16.10: defaults plaintext → no chain entry. Omit. If chain
			// did have it, the omission drops it on the next chain.Update.
			if chainEntry != nil {
				outcomes = append(outcomes, outcome{r.Name, contentHashHex, ""})
			}

		case u.known(r.Name, chainEntry) && u.agent.ChainEntry(r.Name).ContentHash == contentHashHex && !away && !moves:
			// In sync with chain. Reuse the existing entry verbatim — no
			// new encryption, no new storage upload, sealedKey unchanged.
			sk, ok := chainSealedKeys[chainEntry.DataHash]
			if !ok {
				return fmt.Errorf("uploader.Apply: role %q has iData but no sealedKey", r.Name)
			}
			newEntries = append(newEntries, *chainEntry)
			newSealedKeys = append(newSealedKeys, sk)

		default:
			// Diverged from chain. Encrypt + upload + build fresh entry,
			// unless an earlier attempt that did not reach the chain built
			// it already for this plaintext (pending.go).
			var dataKey, sealedKey, oldKey []byte
			basis := basisOf(chainEntry)
			if moves { // LEGACY(ecies-data-key)
				var k pendingKey
				k, oldKey, basis, err = u.rekeyOf(chainEntry, chainSealedKeys)
				dataKey, sealedKey = k.dataKey, k.sealedKey
			} else {
				dataKey, sealedKey, err = u.resolveKey(r.Name, chainEntry, chainSealedKeys)
			}
			if err != nil {
				return err
			}
			kid := keyID(dataKey)
			leaf := u.shapeOf(r.Name) != framework.DirectoryManifest
			newEntry, reused := u.pending.leaf(r.Name, basis, contentHashHex)
			if reused {
				logger.Logf("uploader.Apply: %s reuses the blob an earlier attempt uploaded (0x%x)", r.Name, newEntry.DataHash)
			} else if e, ok := u.uploaded.whole(r.Name, kid, contentHashHex); ok && leaf {
				// This content was uploaded before in this boot (uploaded.go).
				newEntry, reused = e, true
				logger.Logf("uploader.Apply: %s reuses the blob uploaded earlier for this content (0x%x)", r.Name, newEntry.DataHash)
			}
			if !reused {
				if leaf {
					newEntry, err = u.pushLeaf(ctx, r.Name, plaintext, dataKey)
				} else {
					newEntry, err = u.pushManifest(ctx, r.Name, plaintext, dataKey, chainEntry, basis, oldKey, away)
				}
				if err != nil {
					return err
				}
				if chainEntry == nil || newEntry.DataHash != chainEntry.DataHash {
					u.pending.keepLeaf(r.Name, basis, contentHashHex, newEntry)
				}
				if leaf {
					u.uploaded.keepWhole(r.Name, kid, contentHashHex, newEntry)
				}
			}
			newEntries = append(newEntries, newEntry)
			newSealedKeys = append(newSealedKeys, sealedKey)
			outcomes = append(outcomes, outcome{
				role:        r.Name,
				contentHash: contentHashHex,
				dataHash:    "0x" + hex.EncodeToString(newEntry.DataHash[:]),
			})
		}
	}

	// The upstream record goes through as it is, or as up replaces it.
	upEntry, upSealedKey, err := u.upstreamEntry(ctx, up, chainEntries, chainSealedKeys, mode.rekey)
	if err != nil {
		return err
	}
	if upEntry != nil {
		newEntries = append(newEntries, *upEntry)
		newSealedKeys = append(newSealedKeys, upSealedKey)
	}

	// Any other chain entry whose role isn't declared in adapter.Roles() is
	// naturally absent from newEntries (the loop above never visits it).
	// Log the drops so the audit trail is legible.
	for _, e := range chainEntries {
		role := roleOf(e.DataDescription)
		if !u.isDeclared(role) && role != UpstreamRole {
			logger.Logf("uploader.Apply: dropping legacy chain role %q", role)
		}
	}

	// Skip the tx if computed state equals current chain state. A role that
	// drifted only in form (a manifest whose held entries resolve to exactly
	// what is committed: pushManifest then returns the chain entry itself)
	// is still recorded, so its new plaintext hash counts as in sync and the
	// next tick does not resolve it again.
	if entriesEqual(newEntries, base) && !(u.untold && u.committer != nil) {
		for _, o := range outcomes {
			u.agent.RecordChainUpload(o.role, o.contentHash, o.dataHash)
		}
		return nil
	}

	if u.commitGate != nil {
		if err := u.commitGate(); err != nil {
			// Commits stop here (the agent belongs to another owner, say):
			// nothing uploaded for them is to be reused.
			u.pending.reset()
			u.uploaded.reset()
			return fmt.Errorf("uploader.Apply: %w", err)
		}
	}
	u.keyGas = keyGasOf(newSealedKeys, chainSealedKeys)
	logger.Logf("uploader.Apply: submitting wholesale update tx (%d entries, %d state changes)",
		len(newEntries), len(outcomes))
	if u.handingIn != nil {
		hashes := make(map[string]string, len(outcomes))
		for _, o := range outcomes {
			if o.dataHash != "" {
				hashes[o.role] = o.contentHash
			}
		}
		u.handingIn(hashes)
	}
	if err := u.commit(ctx, base, newEntries, newSealedKeys, mode.last); err != nil {
		return err
	}
	u.untold = false
	u.keepManifestsOf(newEntries)
	// Everything kept for a retry is on chain now.
	u.pending.reset()

	// Sync chainSnapshot for every role whose state changed (added,
	// rebuilt, or dropped).
	for _, o := range outcomes {
		u.agent.RecordChainUpload(o.role, o.contentHash, o.dataHash)
	}
	return nil
}

// resolveKey decides whether to reuse the chain entry's existing data_key
// (essential for manifest mode child-blob continuity) or mint a fresh one.
// A key minted for a role with no chain entry is kept until the role is on
// chain, so a retry seals the key its earlier uploads were encrypted with.
// Returns (dataKey, sealedKey, err).
func (u *Uploader) resolveKey(
	role string,
	chainEntry *chain.IntelligentData,
	chainSealedKeys map[[32]byte][]byte,
) ([]byte, []byte, error) {
	if chainEntry != nil {
		sealedKey, ok := chainSealedKeys[chainEntry.DataHash]
		if !ok {
			return nil, nil, fmt.Errorf("uploader.Apply: chain inconsistency (no sealedKey for existing iData)")
		}
		dataKey, err := dataplane.OpenDataKey(sealedKey, u.agentSealPriv, u.agentKEM)
		if err != nil {
			return nil, nil, fmt.Errorf("uploader.Apply: unseal data_key: %w", err)
		}
		return dataKey, sealedKey, nil
	}
	k, err := u.newKey(role)
	return k.dataKey, k.sealedKey, err
}

// newKey returns the data key kept under name (a role, or a role's move to a
// new key: rekeyOf), minting and sealing it the first time.
func (u *Uploader) newKey(name string) (pendingKey, error) {
	if k, ok := u.pending.key(name); ok {
		return k, nil
	}
	dataKey, err := dataplane.NewDataKey()
	if err != nil {
		return pendingKey{}, fmt.Errorf("uploader.Apply: new data_key: %w", err)
	}
	var sealedKey []byte
	if u.sealsHybrid() {
		sealedKey, err = hybridkem.Seal(u.agentSealPub, u.agentKEM.Public(), hybridkem.ContextDataKey, dataKey)
	} else { // LEGACY(ecies-data-key)
		sealedKey, err = dataplane.SealDataKey(dataKey, u.agentSealPub)
	}
	if err != nil {
		return pendingKey{}, fmt.Errorf("uploader.Apply: seal data_key: %w", err)
	}
	k := pendingKey{dataKey: dataKey, sealedKey: sealedKey}
	u.pending.keepKey(name, k)
	return k, nil
}

// isDeclared returns true if role is one of adapter.Roles().
func (u *Uploader) isDeclared(role string) bool {
	for _, r := range u.adapter.Roles() {
		if r.Name == role {
			return true
		}
	}
	return false
}

// findChainEntry returns a pointer to the chainEntries element matching
// role, or nil. Linear scan; chain typically has <10 entries so this is
// cheap relative to chain RPC.
func findChainEntry(entries []chain.IntelligentData, role string) *chain.IntelligentData {
	for i := range entries {
		if roleOf(entries[i].DataDescription) == role {
			return &entries[i]
		}
	}
	return nil
}

// entriesEqual reports whether two iData arrays are pairwise identical in
// role + DataHash (order-insensitive). Used as the no-op short-circuit
// inside Apply to skip identical chain.Update txs.
func entriesEqual(a, b []chain.IntelligentData) bool {
	if len(a) != len(b) {
		return false
	}
	indexed := make(map[string][32]byte, len(a))
	for _, e := range a {
		indexed[roleOf(e.DataDescription)] = e.DataHash
	}
	for _, e := range b {
		bh, ok := indexed[roleOf(e.DataDescription)]
		if !ok || !bytes.Equal(bh[:], e.DataHash[:]) {
			return false
		}
	}
	return true
}
