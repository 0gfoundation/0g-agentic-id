package uploader

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/framework"
	"seal-verify/internal/manifest"
)

type File struct {
	Account string `json:"account"`
	Hash    string `json:"hash"`
	Size    int    `json:"size"`
}

type Commit struct {
	AgentID    *big.Int
	Base       []chain.IntelligentData
	Entries    []chain.IntelligentData
	SealedKeys [][]byte
	Files      []File
	Last       bool
}

type Committer interface {
	Commit(ctx context.Context, c Commit) (common.Hash, error)
}

var ErrUnsettled = errors.New("the attestor may still send this commit")

const commitFailed = "uploader.Apply: commit: "

type Later struct {
	After time.Duration
	Why   string
}

func (l *Later) Error() string { return fmt.Sprintf("%s; again in %s", l.Why, l.After) }

func (u *Uploader) SetCommitter(c Committer) { u.committer = c }

func (u *Uploader) commit(ctx context.Context, base, entries []chain.IntelligentData, sealedKeys [][]byte, last bool) error {
	if u.committer == nil {
		if _, err := u.chain.Update(ctx, u.tokenID, entries, sealedKeys, u.agentSealPriv); err != nil {
			return fmt.Errorf("uploader.Apply: chain.Update: %w", err)
		}
		return nil
	}
	files, err := u.filesOf(ctx, entries, sealedKeys)
	if err != nil {
		return fmt.Errorf("uploader.Apply: the files of the commit: %w", err)
	}
	var bytes int64
	for _, f := range files {
		bytes += int64(f.Size)
	}
	if err := u.fits(bytes); err != nil {
		return fmt.Errorf("uploader.Apply: %w", err)
	}
	if _, err := u.committer.Commit(ctx, Commit{AgentID: u.tokenID, Base: base, Entries: entries, SealedKeys: sealedKeys, Files: files, Last: last}); err != nil {
		return fmt.Errorf("%s%w", commitFailed, err)
	}
	return nil
}

func (u *Uploader) filesOf(ctx context.Context, entries []chain.IntelligentData, sealedKeys [][]byte) ([]File, error) {
	files, seen := []File{}, map[string]bool{}
	add := func(account, hash string, size int) {
		if id := account + "\x00" + hash; !seen[id] {
			seen[id] = true
			files = append(files, File{Account: account, Hash: hash, Size: size})
		}
	}
	for i := range entries {
		e := &entries[i]
		p := pointerOf(e.DataDescription)
		if !p.V2() {
			continue
		}
		role := roleOf(e.DataDescription)
		account, err := u.accountOf(ctx, e.DataHash)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", role, err)
		}
		add(account, "0x"+hex.EncodeToString(e.DataHash[:]), p.Size)
		if role == UpstreamRole || u.shapeOf(role) != framework.DirectoryManifest {
			continue
		}
		children, ok := u.children[e.DataHash]
		if !ok {
			key, err := dataplane.UnsealDataKey(sealedKeys[i], u.agentSealPriv)
			if err != nil {
				return nil, err
			}
			m, err := u.fetchOldManifest(ctx, e, key)
			if err != nil {
				return nil, err
			}
			children = u.keepChildren(e.DataHash, m)
		}
		for _, c := range children {
			add(account, c.RootHash, c.Size)
		}
	}
	return files, nil
}

func (u *Uploader) accountOf(ctx context.Context, hash [32]byte) (string, error) {
	if u.home == nil {
		return "", errors.New("on 0G Storage v2, and this boot has no storage account")
	}
	if account, ok := u.home.Served(hash); ok {
		return account, nil
	}
	held, err := u.home.Holds(ctx, hash)
	switch {
	case err != nil:
		return "", err
	case held:
		return u.home.Account(), nil
	default:
		return "", errors.New("its file is in no storage account of this agent")
	}
}

func (u *Uploader) keepChildren(root [32]byte, m *manifest.Manifest) []manifest.StoragePtr {
	out := make([]manifest.StoragePtr, 0, len(m.Entries))
	for _, e := range m.Entries {
		if e.StoragePtr.RootHash != "" {
			out = append(out, e.StoragePtr)
		}
	}
	u.children[root] = out
	return out
}
