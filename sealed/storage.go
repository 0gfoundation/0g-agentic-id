package main

import (
	"context"
	"errors"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

const (
	commitsByAttestor = "attestor"
)

var (
	checkFirst  = 30 * time.Second
	checkAtMost = 30 * time.Minute
	lastAgain   = 2 * time.Second
)

func useStorage(raw []byte) error {
	if len(raw) == 0 {
		dataplane.UseV2(nil)
		logger.Logf("OK   storage: 0G Storage v1 (indexer)")
		return nil
	}
	v2, err := dataplane.ParseStorage(raw)
	if err != nil {
		return err
	}
	dataplane.UseV2(v2)
	logger.Logf("OK   storage: 0G Storage v2 through relayer %s (chain %d), account %s, %d more to read", v2.Relayer, v2.ChainID, v2.Write.Account, len(v2.Read))
	return nil
}

func storageOr(err error, otherwise string) string {
	var refused *dataplane.Refused
	if errors.As(err, &refused) {
		return refused.Error()
	}
	return otherwise
}

func keepChain(ctx context.Context, w *watcher.Watcher, behind func(context.Context) (string, error), commit func(context.Context, map[string][]byte)) {
	wait := checkFirst
	for {
		w.Exclusive(func() {
			why, err := behind(ctx)
			switch {
			case err != nil:
				logger.Logf("storage: cannot tell what is on chain: %v", err)
			case why != "":
				logger.Logf("storage: %s; committing", why)
				commit(ctx, w.Read(ctx))
			default:
				wait = checkAtMost
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, checkAtMost)
	}
}

func handInLast(ctx context.Context, w *watcher.Watcher, handIn func(context.Context, map[string][]byte) error) {
	if ctx.Err() != nil {
		return
	}
	w.Exclusive(func() {
		plaintexts := w.Read(ctx)
		for {
			err := handIn(ctx, plaintexts)
			if err == nil {
				return
			}
			logger.Logf("stop: the last save: %v", err)
			var later *uploader.Later
			if !errors.As(err, &later) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(later.After, lastAgain)):
			}
		}
	})
}
