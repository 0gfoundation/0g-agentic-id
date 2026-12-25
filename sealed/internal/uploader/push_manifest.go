package uploader

import (
	"bytes"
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

// pushManifest is the Push helper for Shape == DirectoryManifest.
//
// The plaintext from adapter.EvolutionFor contains a manifest whose
// entries[].storage_ptr fields are zero — adapter doesn't know storage
// roots, only content. This helper fills them in by either reusing the
// prior storage_ptr (when content_hash is unchanged from chain's old
// manifest) or by uploading a fresh content blob.
//
// Final on-chain dataDescription points to the FILLED manifest's storage
// root, not the empty-ptr version. The watcher-facing contentHash (sha256
// of the empty-ptr plaintext) is computed by the caller in Push and is
// what RecordChainUpload records; the two values are intentionally
// different — see ARCHITECTURE.zh.md §5 (push_leaf vs push_manifest).
//
// data_key is the role-level key (reused across all blobs under this role
// so a manifest entry's storage_ptr from a prior push still decrypts).
//
// LEGACY(ecies-data-key): oldKey is set when the role moves to dataKey from it
// (rekey.go): the committed manifest opens with oldKey, and no blob it names
// is reused. A held entry's committed version is encrypted again.
func (u *Uploader) pushManifest(
	ctx context.Context,
	role string,
	plaintext []byte,
	dataKey []byte,
	oldEntry *chain.IntelligentData,
	basis string,
	oldKey []byte,
	away bool,
) (chain.IntelligentData, error) {
	newManifest, err := manifest.Unmarshal(plaintext)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("parse new manifest for %s: %w", role, err)
	}

	// Old manifest is optional: nil on first push for this role, present
	// on every subsequent push. Without it, every entry is treated as "new".
	var oldManifest *manifest.Manifest
	if oldEntry != nil {
		openWith := dataKey
		if oldKey != nil {
			openWith = oldKey
		}
		oldManifest, err = u.fetchOldManifest(ctx, oldEntry, openWith)
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("fetch prior manifest for %s: %w", role, err)
		}
	}

	held := resolveHeld(role, newManifest, oldManifest)
	moves := oldKey != nil
	anew := moves || away

	// What the committed manifest references is encrypted with this key
	// too: an entry whose content moved to another path, or a later commit
	// that comes back to this one, reuses it (uploaded.go).
	kid := keyID(dataKey)
	if oldManifest != nil && !anew {
		for _, e := range oldManifest.Entries {
			if !e.IsHeld() {
				u.uploaded.keepEntry(role, kid, e.ContentHash, e.StoragePtr)
			}
		}
		if prior, err := oldManifest.Marshal(); err == nil {
			u.uploaded.keepWhole(role, kid, sha256Hex(prior), *oldEntry)
		}
	}

	reused, fresh := 0, 0
	for i := range newManifest.Entries {
		e := &newManifest.Entries[i]
		if away && !moves && held[e.Path] {
			ptr, ok := u.pending.blob(role, e.Path, basis, e.ContentHash)
			if !ok {
				if ptr, err = u.carryBlob(ctx, e.StoragePtr, u.locationOf(oldEntry)); err != nil {
					return chain.IntelligentData{}, fmt.Errorf("move %s entry %s: %w", role, e.Path, err)
				}
				u.pending.keepBlob(role, e.Path, basis, e.ContentHash, ptr)
			}
			e.StoragePtr = ptr
			fresh++
			continue
		}
		if oldManifest != nil && !anew {
			if oldE := oldManifest.EntryByPath(e.Path); oldE != nil && oldE.ContentHash == e.ContentHash {
				e.StoragePtr = oldE.StoragePtr
				reused++
				continue
			}
		}
		// Uploaded by an earlier attempt that did not reach the chain.
		if ptr, ok := u.pending.blob(role, e.Path, basis, e.ContentHash); ok {
			e.StoragePtr = ptr
			reused++
			continue
		}
		// Uploaded earlier in this boot, at this path or another.
		if ptr, ok := u.uploaded.entry(role, kid, e.ContentHash); ok {
			e.StoragePtr = ptr
			reused++
			continue
		}
		var content []byte
		var err error
		if moves && held[e.Path] {
			content, err = u.committedEntry(ctx, e.StoragePtr, u.locationOf(oldEntry), oldKey)
		} else {
			content, err = u.adapter.LoadEntry(ctx, role, e.Path)
		}
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("LoadEntry[%s] %s: %w", role, e.Path, err)
		}
		ct, err := dataplane.Encrypt(content, dataKey)
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("encrypt %s entry %s: %w", role, e.Path, err)
		}
		root, err := u.storage.Upload(ctx, ct)
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("upload %s entry %s: %w", role, e.Path, err)
		}
		e.StoragePtr = manifest.StoragePtr{
			RootHash: "0x" + hex.EncodeToString(root[:]),
			Size:     len(ct),
		}
		u.pending.keepBlob(role, e.Path, basis, e.ContentHash, e.StoragePtr)
		u.uploaded.keepEntry(role, kid, e.ContentHash, e.StoragePtr)
		fresh++
	}

	// Marshal with all storage_ptrs filled in. This is the "stored" form
	// (what goes into 0g-storage); distinct from the drift form (empty
	// storage_ptrs) the watcher hashes.
	filled, err := newManifest.Marshal()
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("marshal filled manifest for %s: %w", role, err)
	}
	// Nothing changed on chain's side (the drift was only a held entry
	// standing for its committed version): keep the committed manifest blob
	// rather than upload an identical one and send a transaction for it.
	if oldManifest != nil && fresh == 0 && !anew {
		if prior, err := oldManifest.Marshal(); err == nil && bytes.Equal(prior, filled) {
			return *oldEntry, nil
		}
	}
	// The same manifest was uploaded before in this boot (every entry where
	// it was then): commit that blob again.
	filledSum := sha256Hex(filled)
	if fresh == 0 {
		if prior, ok := u.uploaded.whole(role, kid, filledSum); ok {
			u.manifests[prior.DataHash] = newManifest
			logger.Logf("uploader.Apply: %s reuses the manifest uploaded earlier for this content (%s)", role, rootHexOf(prior))
			return prior, nil
		}
	}
	mCT, err := dataplane.Encrypt(filled, dataKey)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("encrypt manifest for %s: %w", role, err)
	}
	mRoot, err := u.storage.Upload(ctx, mCT)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("upload manifest for %s: %w", role, err)
	}

	desc := onChainDescription{
		Role: role,
		StoragePtr: storagePtr{
			RootHash: "0x" + hex.EncodeToString(mRoot[:]),
			Indexer:  u.indexerURL,
			Size:     len(mCT),
			Storage:  u.storageTag,
		},
		Encryption: "AES-GCM-256",
	}
	if u.plaintextCommitments {
		c, err := manifestCommitment(dataKey, role, newManifest)
		if err != nil {
			return chain.IntelligentData{}, fmt.Errorf("commitment for %s: %w", role, err)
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
	u.uploaded.keepWhole(role, kid, filledSum, entry)
	u.manifests[mRoot] = newManifest
	return entry, nil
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
		logger.Once("uploader.held-new:"+role+e.Path, "uploader: %s entry %q is over its size limit and was never committed; it is left out until it is back under the limit", role, e.Path)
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
		return nil, fmt.Errorf("download manifest blob: %w", err)
	}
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
