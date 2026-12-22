package main

// LEGACY(ecies-data-key): the move off ECIES data keys, once per agent, at a
// confirmed start (internal/uploader/rekey.go).

import (
	"context"
	"errors"
	"time"

	"seal-verify/internal/logger"
	"seal-verify/internal/uploader"
	"seal-verify/internal/watcher"
)

// rekeyWaits is how long to wait before each attempt of one boot. The first
// leaves the boot's own work alone; what still fails after the last waits for
// the next boot. A wallet that cannot pay costs nothing to try (Rekey checks
// before it uploads), and it may be funded meanwhile.
var rekeyWaits = []time.Duration{time.Minute, 10 * time.Minute, time.Hour, 6 * time.Hour}

// rekeySettlePoll is how often to look whether this sealed is confirmed: one
// still on trial can go back to a version that opens no hybrid key.
const rekeySettlePoll = time.Second

func runRekey(ctx context.Context, upload *uploader.Uploader, w *watcher.Watcher, ownerLocked func() bool, committed func()) {
	sleep := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-w.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	for !sealedSettled.Load() {
		if !sleep(rekeySettlePoll) {
			return
		}
	}
	for _, wait := range rekeyWaits {
		if !sleep(wait) {
			return
		}
		var left int
		var err error
		w.Exclusive(func() {
			if ownerLocked() {
				err = errors.New("the agent now belongs to another owner")
				return
			}
			moved := false
			left, err = upload.Rekey(ctx, func() map[string][]byte {
				moved = true
				return w.Read(ctx)
			})
			if err == nil && moved {
				committed()
			}
		})
		switch {
		case err != nil:
			logger.Logf("rekey: %v; the agent keeps its data keys for now", err)
		case left > 0:
			logger.Logf("rekey: %d entries still have an ECIES data key", left)
		default:
			logger.Logf("OK   rekey: every data key on chain is sealed post-quantum")
			return
		}
	}
}
