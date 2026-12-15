package main

import (
	"context"
	"sync"
	"time"

	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
)

const (
	storageConfigAttempts = 3
	storageConfigPause    = 2 * time.Second
	storageConfigTimeout  = 15 * time.Second
	storageRecheck        = 10 * time.Minute
)

type storageChoice struct {
	attestorURL string
	fetch       func(context.Context, string) (*dataplane.V2, error)
	every       time.Duration
	now         func() time.Time

	mu      sync.Mutex
	checked time.Time
}

func configureStorage(attestorURL string) *storageChoice {
	return newStorageChoice(attestorURL, dataplane.AdvertisedV2, time.Now, storageConfigPause)
}

func newStorageChoice(attestorURL string, fetch func(context.Context, string) (*dataplane.V2, error), now func() time.Time, pause time.Duration) *storageChoice {
	s := &storageChoice{attestorURL: attestorURL, fetch: fetch, every: storageRecheck, now: now}
	v2 := storageV2Of(attestorURL, fetch, pause)
	s.checked = now()
	dataplane.UseV2(v2)
	if v2 == nil {
		logger.Logf("OK   storage: 0G Storage v1 (indexer)")
		return s
	}
	logger.Logf("OK   storage: 0G Storage v2 through relayer %s (chain %d, StoragePayouts %s)", v2.Relayer, v2.ChainID, v2.Payouts.Hex())
	return s
}

func (s *storageChoice) current(ctx context.Context) *dataplane.V2 {
	if v2 := dataplane.ActiveV2(); v2 != nil {
		return v2
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v2 := dataplane.ActiveV2(); v2 != nil {
		return v2
	}
	now := s.now()
	if now.Sub(s.checked) < s.every {
		return nil
	}
	s.checked = now
	ctx, cancel := context.WithTimeout(ctx, storageConfigTimeout)
	defer cancel()
	v2, err := s.fetch(ctx, s.attestorURL)
	if err != nil {
		logger.Logf("WARN storage: the attestor's storage_v2 could not be read (%v); uploads stay on 0G Storage v1", err)
		return nil
	}
	if v2 == nil {
		return nil
	}
	dataplane.UseV2(v2)
	logger.Logf("OK   storage: the attestor now advertises 0G Storage v2; reads and uploads use relayer %s (chain %d, StoragePayouts %s) from now on", v2.Relayer, v2.ChainID, v2.Payouts.Hex())
	return v2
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
