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
	"seal-verify/internal/manifest"
)

// pushFiles uploads what sortFiles found nowhere in the agent's storage, and
// then the manifest that names every file.
//
// The plaintext from adapter.EvolutionFor contains a manifest whose
// entries[].storage_ptr fields are zero — adapter doesn't know storage
// roots, only content. sortFiles fills in the pointers of the blobs that are
// stored already; this fills in the rest.
//
// Final on-chain dataDescription points to the FILLED manifest's storage
// root, not the empty-ptr version. The watcher-facing contentHash (sha256
// of the empty-ptr plaintext) is what RecordChainUpload records; the two
// values are intentionally different — see ARCHITECTURE.zh.md §5 (push_leaf
// vs push_manifest).
//
// The data key is the role-level key (reused across all blobs under this role
// so a manifest entry's storage_ptr from a prior push still decrypts).
//
// LEGACY(ecies-data-key): oldKey is set when the role moves to dataKey from it
// (rekey.go): the committed manifest opens with oldKey, and no blob it names
// is reused. A held entry's committed version is encrypted again.
func (u *Uploader) pushFiles(ctx context.Context, w *work) (chain.IntelligentData, error) {
	b, f := w.build, w.build.files
	stored := map[string]manifest.StoragePtr{}
	gone := map[string]bool{}
	changed := false
	for _, i := range f.fresh {
		e := &w.next.Entries[i]
		if p, ok := stored[e.ContentHash]; ok {
			e.StoragePtr = p
			continue
		}
		var ct []byte
		var err error
		if f.carried[e.Path] {
			if ct, err = u.committedFile(ctx, e.StoragePtr, f.at, b); err != nil {
				err = unreadable{fmt.Errorf("move %s entry %s: %w", w.role, e.Path, err)}
				if u.home == nil || !u.replaceable(ctx, err) {
					return chain.IntelligentData{}, err
				}
				if u.mayComeBack(sha256.Sum256([]byte(w.role+e.Path+e.ContentHash)), err, heldWait) {
					return chain.IntelligentData{}, &Waiting{err}
				}
				logger.Logf("uploader.Apply: %v; the file is over its size limit and its saved version is gone, so it is left out", err)
				gone[e.Path] = true
				continue
			}
		} else {
			content, err := u.adapter.LoadEntry(ctx, w.role, e.Path)
			if err != nil {
				return chain.IntelligentData{}, fmt.Errorf("LoadEntry[%s] %s: %w", w.role, e.Path, err)
			}
			if hash := manifest.HashHex(content); hash != e.ContentHash {
				changed = true
				e.ContentHash, e.Size = hash, len(content)
				if s := f.seen.EntryByPath(e.Path); s != nil {
					s.ContentHash, s.Size = e.ContentHash, e.Size
				}
			}
			if ct, err = dataplane.Encrypt(content, b.dataKey); err != nil {
				return chain.IntelligentData{}, fmt.Errorf("encrypt %s entry %s: %w", w.role, e.Path, err)
			}
		}
		root, err := u.put(ctx, ct)
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("upload %s entry %s: %w", w.role, e.Path, err)
		}
		e.StoragePtr = manifest.StoragePtr{RootHash: "0x" + hex.EncodeToString(root[:]), Size: len(ct)}
		stored[e.ContentHash] = e.StoragePtr
		u.pending.keepBlob(w.role, e.Path, b.basis, e.ContentHash, e.StoragePtr)
		u.uploaded.keepEntry(w.role, b.kid, e.ContentHash, e.StoragePtr)
	}
	if len(gone) > 0 {
		kept := w.next.Entries[:0]
		for _, e := range w.next.Entries {
			if !gone[e.Path] {
				kept = append(kept, e)
			}
		}
		w.next.Entries = kept
	}
	if changed {
		seen, err := f.seen.Marshal()
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("marshal manifest for %s: %w", w.role, err)
		}
		w.hash = sha256Hex(seen)
	}

	// Marshal with all storage_ptrs filled in. This is the "stored" form
	// (what goes into 0g-storage); distinct from the drift form (empty
	// storage_ptrs) the watcher hashes.
	filled, err := w.next.Marshal()
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("marshal filled manifest for %s: %w", w.role, err)
	}
	mCT, err := dataplane.Encrypt(filled, b.dataKey)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("encrypt manifest for %s: %w", w.role, err)
	}
	mRoot, err := u.put(ctx, mCT)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("upload manifest for %s: %w", w.role, err)
	}

	desc := onChainDescription{
		Role: w.role,
		StoragePtr: storagePtr{
			RootHash: "0x" + hex.EncodeToString(mRoot[:]),
			Indexer:  u.indexerURL,
			Size:     len(mCT),
			Storage:  u.storageTag,
		},
		Encryption: "AES-GCM-256",
	}
	if u.plaintextCommitments {
		c, err := manifestCommitment(b.dataKey, w.role, w.next)
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("commitment for %s: %w", w.role, err)
		}
		desc.Commitments = commitmentsOf(c)
	}
	descJSON, err := json.Marshal(desc)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("marshal dataDescription: %w", err)
	}
	entry := chain.IntelligentData{
		DataDescription: string(descJSON),
		DataHash:        mRoot,
	}
	u.uploaded.keepWhole(w.role, b.kid, sha256Hex(filled), entry)
	u.manifests[mRoot] = w.next
	return entry, nil
}

func (u *Uploader) committedFile(ctx context.Context, p manifest.StoragePtr, at dataplane.Location, b *building) ([]byte, error) {
	if b.oldKey != nil { // LEGACY(ecies-data-key)
		content, err := u.committedEntry(ctx, p, at, b.oldKey)
		if err != nil {
			return nil, err
		}
		return dataplane.Encrypt(content, b.dataKey)
	}
	hash, err := hashOf(p.RootHash)
	if err != nil {
		return nil, err
	}
	ct, err := u.storage.Download(ctx, hash, at)
	if err != nil {
		return nil, outOfReach{err}
	}
	return ct, nil
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func rootHexOf(e chain.IntelligentData) string { return "0x" + hex.EncodeToString(e.DataHash[:]) }

// resolveHeld replaces each held entry of m (manifest.Held: an entry over
// its size limit, whose committed version is to be kept) with the entry for
// the same path in old, the manifest committed on chain. A held entry with
// no committed version is left out — there is nothing on chain to keep, and
// it is committed once it is back under the limit — and logged once.
func resolveHeld(role string, m, old *manifest.Manifest) map[string]bool {
	kept, held := m.Entries[:0], map[string]bool{}
	for _, e := range m.Entries {
		if !e.IsHeld() {
			kept = append(kept, e)
			continue
		}
		if old != nil {
			if prior := old.EntryByPath(e.Path); prior != nil && !prior.IsHeld() {
				kept = append(kept, *prior)
				held[e.Path] = true
				continue
			}
		}
		logger.Once("uploader.held-new:"+role+e.Path, "uploader: %s entry %q is over its size limit and has no saved version; it is left out until it is back under the limit", role, e.Path)
	}
	m.Entries = kept
	return held
}

// fetchOldManifest downloads the prior manifest blob referenced by
// oldEntry and decrypts it with the role's data_key. Returns the parsed
// Manifest so pushManifest can look up per-entry storage_ptrs for reuse.
func (u *Uploader) fetchOldManifest(
	ctx context.Context,
	oldEntry *chain.IntelligentData,
	dataKey []byte,
) (*manifest.Manifest, error) {
	if m := u.manifests[oldEntry.DataHash]; m != nil {
		return m, nil
	}
	root, err := rootOf(oldEntry.DataDescription)
	if err != nil {
		return nil, err
	}
	ciphertext, err := u.storage.Download(ctx, root, u.locationOf(oldEntry))
	if err != nil {
		return nil, fmt.Errorf("download manifest blob: %w", outOfReach{err})
	}
	delete(u.missed, oldEntry.DataHash)
	plaintext, err := dataplane.Decrypt(ciphertext, dataKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt manifest blob: %w", err)
	}
	m, err := manifest.Unmarshal(plaintext)
	if err != nil {
		return nil, err
	}
	u.manifests[oldEntry.DataHash] = m
	return m, nil
}
