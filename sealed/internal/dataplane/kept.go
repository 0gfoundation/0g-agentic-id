package dataplane

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/0gfoundation/0g-storage-client/core"

	"seal-verify/internal/logger"
)

type Keeper func(ctx context.Context, root string) ([]byte, error)

var kept struct {
	sync.RWMutex
	roots map[string]bool
	ask   Keeper
}

func Kept(roots []string, ask Keeper) {
	kept.Lock()
	defer kept.Unlock()
	kept.roots, kept.ask = map[string]bool{}, ask
	for _, root := range roots {
		kept.roots[strings.ToLower(root)] = true
	}
}

func isKept(root string) bool {
	kept.RLock()
	defer kept.RUnlock()
	return kept.ask != nil && kept.roots[strings.ToLower(root)]
}

func downloadKept(ctx context.Context, root string, at Location) (blob []byte, err error) {
	for i := range at.attempts() {
		if i > 0 {
			if err := keptPause(ctx, i); err != nil {
				return nil, err
			}
		}
		if blob, ok := fromKeeper(ctx, root); ok {
			return blob, nil
		}
		if blob, err = fromStorage(ctx, root, at.Indexer, 1); err == nil || ctx.Err() != nil {
			return blob, err
		}
	}
	return nil, err
}

var (
	fromStorage = downloadV1
	keptPause   = func(ctx context.Context, attempt int) error { return backoff(ctx, min(attempt, 3)) }
)

func fromKeeper(ctx context.Context, root string) ([]byte, bool) {
	kept.RLock()
	ask := kept.ask
	kept.RUnlock()
	if ask == nil {
		return nil, false
	}
	blob, err := ask(ctx, root)
	if err == nil {
		err = hasRoot(blob, root)
	}
	if err != nil {
		logger.Logf("the attestor keeps %s and did not hand it over (%v); reading it from the storage", root, err)
		return nil, false
	}
	return blob, true
}

func hasRoot(blob []byte, root string) error {
	data, err := core.NewDataInMemory(blob)
	if err != nil {
		return err
	}
	tree, err := core.MerkleTree(data)
	if err != nil {
		return err
	}
	if got := tree.Root().Hex(); !strings.EqualFold(got, root) {
		return fmt.Errorf("its root is %s", got)
	}
	return nil
}
