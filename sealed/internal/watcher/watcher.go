// Package watcher periodically polls the framework adapter for each
// dimension's current state, hashes the result, and updates
// state.currentSnapshot when drift is detected.
//
// This is the "agent -> state" half of the evolution pipeline:
//
//	watcher (this) -> state.UpdateCurrentSnapshot -> (proxy /hello picks up new hash)
//	                                        ↓
//	                                    evaluator decides upload
//	                                        ↓
//	                                    uploader -> state.RecordChainUpload
//
// Watcher does NOT decide whether to upload -- that's the evaluator's job.
// Watcher's only mutation is state.UpdateCurrentSnapshot. Logging in state's
// UpdateCurrentSnapshot makes drift visible without watcher needing to log.
package watcher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/state"
)

// Default polling interval. 30s is a balance between detection latency
// (typical evolution event = dashboard click -> ~5-30s for filesystem
// changes to settle) and adapter call overhead (npm version probe + reads).
const DefaultInterval = 30 * time.Second

// Config tunes watcher behaviour. Zero-value is replaced with defaults.
type Config struct {
	// Interval between poll cycles. Default: 30s.
	Interval time.Duration

	// OnDrift, if non-nil, is invoked exactly once per tick whenever
	// at least one role's disk hash differs from chainSnapshot
	// (current != chain). Receives the full plaintext map captured
	// this tick so the handler can route framework drift specially
	// AND call uploader.Apply with the same plaintexts without re-
	// reading disk. drifted is the subset of roles that triggered
	// the fire; handler decides what to do with each.
	//
	// No fire on stable ticks (all roles in sync). Errors thrown by
	// the callback are the caller's responsibility — watcher just
	// dispatches.
	OnDrift func(plaintexts map[string][]byte, drifted []string)
}

func (c *Config) applyDefaults() {
	if c.Interval == 0 {
		c.Interval = DefaultInterval
	}
}

// Watcher polls the framework adapter on a tick and feeds drift into state.
type Watcher struct {
	adapter framework.Framework
	agent   *state.Agent
	cfg     Config

	stopCh chan struct{}
	once   sync.Once
	// doneCh closes when Run returns, after any tick in progress has
	// finished, OnDrift included.
	doneCh chan struct{}

	// tickMu is held for a whole tick, OnDrift included, and by Exclusive,
	// so a commit made outside the watcher never interleaves with one of
	// its ticks. lastErr is guarded by it.
	tickMu sync.Mutex

	// lastErr is the EvolutionFor error last logged per role. A role can
	// fail the same way on every tick for as long as its cause lasts (a
	// leaf role's file over its size limit keeps the role at its committed
	// version until the agent shrinks it), so the error is logged when it
	// first appears or changes, and its clearing is logged once.
	lastErr map[string]string
}

// Exclusive runs f while no tick runs: one in progress finishes first, and
// none starts until f returns. An upstream merge commits through it
// (internal/merge), so its update and the watcher's never interleave, and
// the next tick reads what the merge left. f may call Read.
func (w *Watcher) Exclusive(f func()) {
	w.tickMu.Lock()
	defer w.tickMu.Unlock()
	f()
}

// Hold holds ticks off from now until release is called, like Exclusive
// for work that runs elsewhere: taken before Run starts, the first tick
// waits for it. Boot settles a merge apply a previous sealed left unended
// this way (main.go), beside the rest of the boot.
func (w *Watcher) Hold() (release func()) {
	w.tickMu.Lock()
	var once sync.Once
	return func() { once.Do(w.tickMu.Unlock) }
}

// Read reads every role as a tick does, advances currentSnapshot, and
// returns the plaintexts: what a commit made now writes (uploader.Apply). A
// role whose read fails is left out, so its committed version stands. Call
// it inside Exclusive.
func (w *Watcher) Read(ctx context.Context) map[string][]byte {
	plaintexts, _ := w.read(ctx)
	return plaintexts
}

// New constructs a Watcher. cfg is normalized to defaults internally.
func New(adapter framework.Framework, agent *state.Agent, cfg Config) *Watcher {
	cfg.applyDefaults()
	return &Watcher{
		adapter: adapter,
		agent:   agent,
		cfg:     cfg,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
		lastErr: map[string]string{},
	}
}

// holdPoll is how often a tick held off by Exclusive or Hold looks again.
const holdPoll = 200 * time.Millisecond

// Run blocks until ctx is cancelled or Stop is called. Spawn it in a
// goroutine; main.go does this once after the agent is up. Call it once.
func (w *Watcher) Run(ctx context.Context) {
	defer close(w.doneCh)
	logger.Logf("watcher: started (interval=%s, dims=%v)", w.cfg.Interval, w.dimsToPoll())
	ticker := time.NewTicker(w.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Logf("watcher: context cancelled, stopping")
			return
		case <-w.stopCh:
			logger.Logf("watcher: stop requested, stopping")
			return
		case <-ticker.C:
		}
		w.tick(ctx)
	}
}

// Stop signals Run to exit. Idempotent. A tick already in progress runs to
// its end; Done reports when Run has returned.
func (w *Watcher) Stop() {
	w.once.Do(func() { close(w.stopCh) })
}

// Done is closed once Run has returned.
func (w *Watcher) Done() <-chan struct{} {
	return w.doneCh
}

// dimsToPoll returns the role names this watcher should poll on every
// tick — exactly the role set the adapter declares (path-driven; see
// sealed/ARCHITECTURE.zh.md §6). "framework" is included by adapter.Roles(),
// not prepended separately, since it's just one role among others now.
func (w *Watcher) dimsToPoll() []string {
	roles := w.adapter.Roles()
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, r.Name)
	}
	return out
}

// tick runs a single poll cycle: for each declared role, read disk via
// EvolutionFor, hash it, advance currentSnapshot, and remember the
// plaintext. After visiting every role, fire OnDrift exactly once with
// the (plaintexts, drifted) pair if anything actually diverged from
// chainSnapshot.
//
// One summary log line per tick — drift roles marked with `!`.
func (w *Watcher) tick(ctx context.Context) {
	// Held off (Exclusive, Hold: a merge's apply and commit, or the boot
	// settling one), the tick waits — but not past a stop, so Run returns
	// and a shutdown does not wait out its budget on a held watcher.
	for !w.tickMu.TryLock() {
		select {
		case <-ctx.Done():
			return
		case <-w.stopCh:
			return
		case <-time.After(holdPoll):
		}
	}
	defer w.tickMu.Unlock()
	plaintexts, results := w.read(ctx)

	var parts []string
	var driftedRoles []string
	for _, r := range results {
		marker := ""
		if r.drifted {
			marker = "!"
			driftedRoles = append(driftedRoles, r.dim)
		}
		parts = append(parts, fmt.Sprintf("%s%s=%s/%dB", marker, r.dim, r.hash[:8], r.size))
	}
	if len(driftedRoles) > 0 {
		logger.Logf("watcher: tick -- %d drifted: %s", len(driftedRoles), strings.Join(parts, " "))
	} else {
		logger.Logf("watcher: tick -- stable: %s", strings.Join(parts, " "))
	}

	// Single dispatch after logging so the summary always lands even if
	// the callback panics.
	if w.cfg.OnDrift != nil && len(driftedRoles) > 0 {
		w.cfg.OnDrift(plaintexts, driftedRoles)
	}
}

// dimResult is one role's read in a tick.
type dimResult struct {
	dim     string
	hash    string
	size    int
	drifted bool
}

// read reads every declared role through EvolutionFor, advances
// currentSnapshot, and returns the plaintexts and the per-role results.
// Caller holds tickMu.
func (w *Watcher) read(ctx context.Context) (map[string][]byte, []dimResult) {
	results := make([]dimResult, 0, 5)
	plaintexts := make(map[string][]byte, 5)

	for _, dim := range w.dimsToPoll() {
		bytes, err := w.adapter.EvolutionFor(ctx, dim)
		if err != nil {
			if errors.Is(err, framework.ErrUnsupportedDim) {
				continue
			}
			// The role is left out of this tick: its committed version stands.
			if msg := err.Error(); w.lastErr[dim] != msg {
				w.lastErr[dim] = msg
				logger.Logf("watcher: EvolutionFor[%s] error (role kept at its committed version until this clears): %v", dim, err)
			}
			continue
		}
		if _, failed := w.lastErr[dim]; failed {
			delete(w.lastErr, dim)
			logger.Logf("watcher: EvolutionFor[%s] recovered", dim)
		}
		hash := sha256Hex(bytes)
		drifted := w.agent.UpdateCurrentSnapshot(dim, hash)
		results = append(results, dimResult{dim, hash, len(bytes), drifted})
		plaintexts[dim] = bytes
	}
	return plaintexts, results
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
