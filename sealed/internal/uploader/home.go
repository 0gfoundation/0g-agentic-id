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

type Home interface {
	Account() string
	Holds(ctx context.Context, hash [32]byte) (bool, error)
	Served(hash [32]byte) (account string, ok bool)
}

type v2Home struct{ v2 dataplane.V2 }

func (h v2Home) Account() string { return h.v2.Write.Account }

func (h v2Home) Served(hash [32]byte) (string, bool) { return dataplane.AccountOf(hash) }

func (h v2Home) Holds(ctx context.Context, hash [32]byte) (bool, error) {
	return h.v2.Holds(ctx, hash)
}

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

func (u *Uploader) away(ctx context.Context, e *chain.IntelligentData) (bool, error) {
	if e == nil || u.home == nil || u.stuck[e.DataHash] {
		return false, nil
	}
	if !pointerOf(e.DataDescription).V2() {
		return true, nil
	}
	held, err := u.home.Holds(ctx, e.DataHash)
	if err != nil {
		return false, fmt.Errorf("where %s is stored: %w", roleOf(e.DataDescription), err)
	}
	return !held, nil
}

func (u *Uploader) known(role string, e *chain.IntelligentData) bool {
	return e != nil && u.agent.ChainEntry(role).DataHash == rootHexOf(*e)
}

func (u *Uploader) Behind(ctx context.Context) (string, error) {
	entries, err := u.chain.IntelligentDatasOf(ctx, u.tokenID)
	if err != nil {
		return "", fmt.Errorf("read chain entries: %w", err)
	}
	for i := range entries {
		role := roleOf(entries[i].DataDescription)
		if u.isDeclared(role) && !u.known(role, &entries[i]) {
			return role + " on chain is not what this container wrote or read", nil
		}
		if !u.isDeclared(role) && role != UpstreamRole {
			continue
		}
		away, err := u.away(ctx, &entries[i])
		if err != nil {
			return "", err
		}
		if away {
			return role + " is not in the agent's storage account", nil
		}
	}
	return "", nil
}

func (u *Uploader) carryBlob(ctx context.Context, p manifest.StoragePtr, at dataplane.Location) (manifest.StoragePtr, error) {
	raw, err := hex.DecodeString(trim0x(p.RootHash))
	if err != nil || len(raw) != 32 {
		return manifest.StoragePtr{}, fmt.Errorf("invalid storage_ptr.root_hash %q", p.RootHash)
	}
	ct, err := u.storage.Download(ctx, [32]byte(raw), at)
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

func trim0x(s string) string {
	if len(s) >= 2 && s[:2] == "0x" {
		return s[2:]
	}
	return s
}
