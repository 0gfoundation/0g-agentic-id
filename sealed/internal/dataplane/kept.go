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

func fromKeeper(ctx context.Context, root string) ([]byte, bool) {
	kept.RLock()
	ask, has := kept.ask, kept.roots[strings.ToLower(root)]
	kept.RUnlock()
	if ask == nil || !has {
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
