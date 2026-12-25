package uploader

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
)

type Home interface {
	Account() string
	Holds(ctx context.Context, hash [32]byte) (bool, error)
	Served(hash [32]byte) (account string, ok bool)
	MaxBytes() int64
}

type v2Home struct{ v2 dataplane.V2 }

func (h v2Home) Account() string { return h.v2.Write.Account }

func (h v2Home) Served(hash [32]byte) (string, bool) { return dataplane.AccountOf(hash) }

func (h v2Home) Holds(ctx context.Context, hash [32]byte) (bool, error) {
	return h.v2.Holds(ctx, hash)
}

func (h v2Home) MaxBytes() int64 { return h.v2.MaxBytes }

func pointerOf(desc string) dataplane.Pointer {
	var d onChainDescription
	if err := json.Unmarshal([]byte(desc), &d); err != nil {
		return dataplane.Pointer{}
	}
	return d.StoragePtr
}

func (u *Uploader) locationOf(e *chain.IntelligentData) dataplane.Location {
	return pointerOf(e.DataDescription).Location(u.fallbackIndexer)
}

func (u *Uploader) onV1(e *chain.IntelligentData) bool {
	return e != nil && u.home != nil && !u.stuck[e.DataHash] && !pointerOf(e.DataDescription).V2()
}

func (u *Uploader) known(role string, e *chain.IntelligentData) bool {
	return e != nil && u.agent.ChainEntry(role).DataHash == rootHexOf(*e)
}

func (u *Uploader) keeps(role string) bool { return u.isDeclared(role) || role == UpstreamRole }

func (u *Uploader) Behind(ctx context.Context) (string, error) {
	entries, err := u.chain.IntelligentDatasOf(ctx, u.tokenID)
	if err != nil {
		return "", fmt.Errorf("read chain entries: %w", err)
	}
	for i := range entries {
		e := &entries[i]
		role := roleOf(e.DataDescription)
		switch {
		case !u.keeps(role):
			continue
		case u.isDeclared(role) && !u.known(role, e):
			return role + " on chain is not what this container wrote or read", nil
		case u.onV1(e):
			return role + " is still on the old storage", nil
		}
		if u.home == nil || !pointerOf(e.DataDescription).V2() {
			continue
		}
		held, err := u.home.Holds(ctx, e.DataHash)
		if err != nil {
			return "", fmt.Errorf("where %s is stored: %w", role, err)
		}
		if !held {
			return role + " is not in the agent's own storage account", nil
		}
	}
	if u.untold && u.committer != nil {
		return "the attestor has no list of what is in the agent's own storage account", nil
	}
	return "", nil
}

func (u *Uploader) copyHere(ctx context.Context, hash [32]byte, at dataplane.Location) error {
	held, err := u.home.Holds(ctx, hash)
	if err != nil || held {
		return err
	}
	ct, err := u.storage.Download(ctx, hash, at)
	if err != nil {
		return err
	}
	got, err := u.storage.Upload(ctx, ct)
	if err != nil {
		return err
	}
	if got != hash {
		return fmt.Errorf("the copy of 0x%x is stored as 0x%x", hash, got)
	}
	return nil
}

func (u *Uploader) copyEntry(ctx context.Context, e *chain.IntelligentData, sealedKey []byte) error {
	held, err := u.home.Holds(ctx, e.DataHash)
	if err != nil || held {
		return err
	}
	at := u.locationOf(e)
	if role := roleOf(e.DataDescription); role != UpstreamRole && u.shapeOf(role) == framework.DirectoryManifest {
		dataKey, err := dataplane.UnsealDataKey(sealedKey, u.agentSealPriv)
		if err != nil {
			return err
		}
		m, err := u.fetchOldManifest(ctx, e, dataKey)
		if err != nil {
			return err
		}
		for _, c := range u.keepChildren(e.DataHash, m) {
			hash, err := hashOf(c.RootHash)
			if err != nil {
				return err
			}
			if err := u.copyHere(ctx, hash, at); err != nil {
				return err
			}
		}
	}
	return u.copyHere(ctx, e.DataHash, at)
}

func (u *Uploader) bringHome(ctx context.Context, entries []chain.IntelligentData, keys map[[32]byte][]byte) ([]chain.IntelligentData, error) {
	if u.home == nil {
		return entries, nil
	}
	here := make([]chain.IntelligentData, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		role := roleOf(e.DataDescription)
		if u.keeps(role) && pointerOf(e.DataDescription).V2() {
			if err := u.copyEntry(ctx, e, keys[e.DataHash]); err != nil {
				if role != UpstreamRole || ctx.Err() != nil {
					return nil, fmt.Errorf("copy %s into the agent's own storage account: %w", role, err)
				}
				logger.Logf("uploader.Apply: the upstream record 0x%x cannot be read (%v); it is another agent's or lost, and left out", e.DataHash, err)
				continue
			}
		}
		here = append(here, *e)
	}
	return here, nil
}

func (u *Uploader) carryBlob(ctx context.Context, p manifest.StoragePtr, at dataplane.Location) (manifest.StoragePtr, error) {
	hash, err := hashOf(p.RootHash)
	if err != nil {
		return manifest.StoragePtr{}, err
	}
	ct, err := u.storage.Download(ctx, hash, at)
	if err != nil {
		return manifest.StoragePtr{}, err
	}
	root, err := u.storage.Upload(ctx, ct)
	if err != nil {
		return manifest.StoragePtr{}, err
	}
	return manifest.StoragePtr{RootHash: "0x" + hex.EncodeToString(root[:]), Size: len(ct)}, nil
}

func (u *Uploader) moveUpstream(ctx context.Context, e *chain.IntelligentData, dataKey []byte) (*chain.IntelligentData, error) {
	ct, err := u.storage.Download(ctx, e.DataHash, u.locationOf(e))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		logger.Logf("uploader.Apply: the upstream record 0x%x cannot be read (%v); it stays as it is on chain until the next start", e.DataHash, err)
		u.stuck[e.DataHash] = true
		return e, nil
	}
	pt, err := dataplane.Decrypt(ct, dataKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt the upstream record: %w", err)
	}
	var d onChainDescription
	if err := json.Unmarshal([]byte(e.DataDescription), &d); err != nil {
		return nil, fmt.Errorf("parse the upstream record's dataDescription: %w", err)
	}
	sum := sha256.Sum256(pt)
	basis, contentHash := basisOf(e), hex.EncodeToString(sum[:])
	if kept, ok := u.pending.leaf(UpstreamRole, basis, contentHash); ok {
		return &kept, nil
	}
	moved, err := u.pushLeafWith(ctx, UpstreamRole, pt, dataKey, d.Upstream)
	if err != nil {
		return nil, err
	}
	u.pending.keepLeaf(UpstreamRole, basis, contentHash, moved)
	return &moved, nil
}

const (
	sealedBlobExtra   = 12 + 16
	manifestEntryRoom = 160
)

func (u *Uploader) expectedBytes(plaintexts map[string][]byte, entries []chain.IntelligentData, up *UpstreamCommit) int64 {
	var total int64
	for _, r := range u.adapter.Roles() {
		plaintext, ok := plaintexts[r.Name]
		if !ok {
			if e := findChainEntry(entries, r.Name); e != nil {
				total += int64(pointerOf(e.DataDescription).Size)
				for _, c := range u.children[e.DataHash] {
					total += int64(c.Size)
				}
			}
			continue
		}
		if sha256.Sum256(plaintext) == sha256.Sum256(u.adapter.Defaults(r.Name)) {
			continue
		}
		total += int64(len(plaintext)) + sealedBlobExtra
		if r.Shape != framework.DirectoryManifest {
			continue
		}
		if m, err := manifest.Unmarshal(plaintext); err == nil {
			for _, e := range m.Entries {
				total += int64(e.Size) + sealedBlobExtra + manifestEntryRoom
			}
		}
	}
	if up != nil {
		total += int64(len(up.Plaintext)) + sealedBlobExtra
	} else if e := findChainEntry(entries, UpstreamRole); e != nil {
		total += int64(pointerOf(e.DataDescription).Size)
	}
	return total
}

func (u *Uploader) fits(bytes int64) error {
	if u.home == nil || u.home.MaxBytes() <= 0 || bytes <= u.home.MaxBytes() {
		return nil
	}
	logger.Logf("uploader.Apply: the agent's data takes %d bytes, its storage card pays for %d", bytes, u.home.MaxBytes())
	return &dataplane.Refused{Reason: TooMuchData}
}

const TooMuchData = "max_bytes"

func hashOf(root string) ([32]byte, error) {
	raw, err := hex.DecodeString(trim0x(root))
	if err != nil || len(raw) != 32 {
		return [32]byte{}, fmt.Errorf("invalid storage_ptr.root_hash %q", root)
	}
	return [32]byte(raw), nil
}

func trim0x(s string) string {
	if len(s) >= 2 && s[:2] == "0x" {
		return s[2:]
	}
	return s
}
