package main

import (
	"context"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
)

const (
	storageConfigAttempts = 3
	storageConfigPause    = 2 * time.Second
	storageConfigTimeout  = 15 * time.Second
)

func configureStorage(attestorURL string) {
	v2 := storageV2Of(attestorURL, dataplane.AdvertisedV2, storageConfigPause)
	dataplane.UseV2(v2)
	if v2 == nil {
		logger.Logf("OK   storage: 0G Storage v1 (indexer)")
		return
	}
	logger.Logf("OK   storage: 0G Storage v2 through relayer %s (chain %d, StoragePayouts %s)", v2.Relayer, v2.ChainID, v2.Payouts.Hex())
}

func storageV2Of(attestorURL string, fetch func(context.Context, string) (*dataplane.V2, error), pause time.Duration) *dataplane.V2 {
	var err error
	for i := 0; i < storageConfigAttempts; i++ {
		if i > 0 {
			time.Sleep(pause)
		}
		ctx, cancel := context.WithTimeout(context.Background(), storageConfigTimeout)
		var v2 *dataplane.V2
		v2, err = fetch(ctx, attestorURL)
		cancel()
		if err == nil {
			return v2
		}
	}
	logger.Logf("WARN storage: the attestor's storage_v2 could not be read (%v); uploads use 0G Storage v1", err)
	return nil
}
