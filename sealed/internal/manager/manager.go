// Package manager owns the agent process lifecycle: spawn, liveness probe,
// restart-on-death with backoff, and a max-retries threshold that escalates
// to PhaseFailed.
//
// The manager intentionally does NOT contain framework knowledge — all
// process-control primitives live behind the Adapter interface.
//
// Lifecycle invariants:
//
//   - Exactly one restart attempt sequence is in flight at any moment
//     (atomic guard via inFlight bool).
//   - On successful (re-)start, manager re-arms state.Agent with the same
//     identity material that was passed to the initial Start (sealID, owner,
//     dataHashes, agentConfig). Only Upstream + Secret change.
//   - On exhausted retries, state.Phase transitions to Failed and the
//     OnFailed callback (if set) fires once. The HTTP server keeps running
//     so /healthz and /log remain reachable for diagnostics.
package manager

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/state"
)

// Adapter is the minimal subset of framework.Framework the manager needs,
// extended with MonitorExit so the manager can observe agent process death
// without polling.
type Adapter interface {
	framework.Framework
	MonitorExit(onExit func(err error))
}

// Config tunes supervisor behaviour. Zero-value Config is replaced with
// sensible defaults at construction time (see New).
type Config struct {
	// LivenessProbeInterval is how often manager calls Adapter.Liveness.
	// Default: 5s.
	LivenessProbeInterval time.Duration

	// BackoffSeq is the per-attempt delay before each restart attempt.
	// Index 0 is the delay before attempt #1. Last entry is reused once the
	// sequence is exhausted (so a long-running restart loop keeps the final
	// delay rather than dropping back to zero).
	// Default: 1s, 2s, 4s, 8s, 16s, 30s, 60s.
	BackoffSeq []time.Duration

	// MaxRetries caps how many restart attempts run before giving up and
	// transitioning to PhaseFailed. Default: 5. Negative value = retry forever.
	MaxRetries int

	// GracefulStopTimeout is passed to Adapter.Stop during restart. Default: 10s.
	GracefulStopTimeout time.Duration

	// OnFailed is invoked once when the manager exhausts retries and
	// transitions to PhaseFailed. Pass an attestor reporter call here.
	OnFailed func(err error)
	// OnRecovered is invoked after a restart or reload brought a process
	// up: a confirmed start, which clears an earlier failure.
	OnRecovered func()
}

func (c *Config) applyDefaults() {
	if c.LivenessProbeInterval == 0 {
		c.LivenessProbeInterval = 5 * time.Second
	}
	if len(c.BackoffSeq) == 0 {
		c.BackoffSeq = []time.Duration{
			1 * time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			16 * time.Second,
			30 * time.Second,
			60 * time.Second,
		}
	}
	if c.MaxRetries == 0 {
		c.MaxRetries = 5
	}
	if c.GracefulStopTimeout == 0 {
		c.GracefulStopTimeout = 10 * time.Second
	}
}

// StartParams bundles everything manager needs to (re-)arm state on a fresh
// Start call. The agent identity material (priv, sealID, owner) is captured
// once at the initial Start and replayed on every successful restart. iData
// snapshots live in state.Agent and are managed by the bootstrap (seed) +
// watcher (current) + uploader (chain) — manager does not touch them.
//
// Framework-specific configuration is NOT in this struct: the manager talks
// to the adapter through the abstract framework.Framework interface and
// never inspects the framework's config shape.
type StartParams struct {
	Runtime       framework.RuntimeContext
	AgentSealPriv []byte
	SealID        string
	Owner         string

	// PreStart runs immediately before EVERY adapter.Start — the first one,
	// a Reload, and a crash-restart alike. main.go points it at the settings
	// render.
	//
	// It is a hook rather than a field on Runtime because Runtime is
	// captured once and replayed verbatim on every restart: anything routed
	// through it is frozen at container boot, so a configuration change
	// applied at runtime would be silently reverted by the next restart.
	// That is exactly what happened to the owner's thinking level, which used
	// to ride RuntimeContext.OwnerThinking.
	//
	// Re-rendering on every start also makes the config file self-repairing:
	// the platform owns those bytes, so a file the agent corrupted is rebuilt
	// rather than leaving the agent unable to start until a container reset.
	//
	// An error here aborts the start, same as an adapter.Start error.
	PreStart func(context.Context) error
}

// Manager wires an Adapter to the shared agent state, supervised.
type Manager struct {
	adapter Adapter
	agent   *state.Agent
	cfg     Config

	// Saved at the first Start; replayed on each restart.
	params StartParams

	// inFlight ensures only one restart sequence runs at a time. It also
	// guards against a stale liveness goroutine triggering a restart when
	// MonitorExit already started one.
	inFlight atomic.Bool

	// stopCh is closed by Stop() to signal liveness loop to exit. Liveness
	// loops created during a restart are tied to the same channel, so
	// Stop tears down everything.
	stopCh chan struct{}
	once   sync.Once

	// Supervision runs under the manager's own context (base, ended by
	// Stop), one generation at a time: hookLifecycle ends the previous
	// generation's liveness loop and makes its exit callback a no-op, so
	// one loop watches the one process, whoever started it.
	base       context.Context
	baseCancel context.CancelFunc
	lifeMu     sync.Mutex
	lifeCancel context.CancelFunc
	lifeGen    atomic.Uint64
	// liveLoops counts running liveness loops (tests).
	liveLoops atomic.Int32
	// reloadAsked is set by a Reload skipped for a restart under way. Each
	// restart attempt renders what was asked before it began; before giving
	// up, a restart tries once more if a reload was asked after its last
	// attempt rendered.
	reloadAsked atomic.Bool
}

// New constructs a Manager. Adapter must already have its Restore calls
// completed (config in place). cfg is normalized to defaults internally.
func New(adapter Adapter, agent *state.Agent, cfg Config) *Manager {
	cfg.applyDefaults()
	base, cancel := context.WithCancel(context.Background())
	return &Manager{
		adapter:    adapter,
		agent:      agent,
		cfg:        cfg,
		stopCh:     make(chan struct{}),
		base:       base,
		baseCancel: cancel,
	}
}

// Start launches the agent process, arms shared state, and begins
// supervision. It returns when the initial Adapter.Start succeeds; the
// manager then runs liveness probing + restart-on-failure in goroutines.
//
// If Adapter.Start returns an error on the very first attempt, no restart
// is attempted — that's a hard config issue (binary missing, port in use,
// etc.) and the caller should treat it as a fatal startup failure.
func (m *Manager) Start(ctx context.Context, params StartParams) error {
	m.params = params

	if err := m.preStart(ctx); err != nil {
		return err
	}
	res, err := m.adapter.Start(ctx, params.Runtime)
	if err != nil {
		return err
	}
	m.armState(res)
	m.hookLifecycle()
	logger.Logf("manager: agent armed, supervision active (probe=%s, max_retries=%d)",
		m.cfg.LivenessProbeInterval, m.cfg.MaxRetries)
	return nil
}

// Stop terminates supervision and the agent process, for good: a reload or
// crash-restart under way ends first (or ctx ends the wait), and none
// starts the agent again afterwards. The shared agent state is left as it
// is, because sealed's stop (shutdown.go) lets a commit the watcher has
// under way finish with it. Idempotent.
func (m *Manager) Stop(ctx context.Context) { m.StopWithin(ctx, m.cfg.GracefulStopTimeout) }

// StopWithin is Stop that kills the framework after graceful.
func (m *Manager) StopWithin(ctx context.Context, graceful time.Duration) {
	m.once.Do(func() {
		close(m.stopCh)
		m.baseCancel()
	})
	// Closing stopCh and ending the base context end a crash-restart's
	// backoff wait; holding inFlight, never released, makes every later
	// Reload and restart a no-op.
	for !m.inFlight.CompareAndSwap(false, true) {
		select {
		case <-ctx.Done():
			_ = m.adapter.Stop(ctx, graceful)
			return
		case <-time.After(stopPollInterval):
		}
	}
	_ = m.adapter.Stop(ctx, graceful)
}

// stopPollInterval is how often Stop checks whether a reload or restart
// under way has finished.
const stopPollInterval = 50 * time.Millisecond

// ErrStopped is Reload's answer once Stop has run: nothing is started again.
var ErrStopped = errors.New("manager: stopped")

// Reload stops the running agent and re-spawns it. Used by the watcher
// when a framework dim drift requires the binary on disk to actually
// take effect (Node modules already loaded in memory don't get swapped
// in-place by an npm install). Args / runtime context are replayed from
// the StartParams captured at the initial Start.
//
// Concurrent Reload + auto-restart attempts coalesce on inFlight (same
// guard as restart()). After Stop it does nothing: skipped, or ErrStopped.
func (m *Manager) Reload(ctx context.Context) error {
	if !m.inFlight.CompareAndSwap(false, true) {
		logger.Logf("manager: reload requested while another (re-)start is in flight, or after Stop; skipping (a restart under way starts again on it)")
		m.reloadAsked.Store(true)
		return nil
	}
	defer m.inFlight.Store(false)
	if m.stopping() {
		return ErrStopped
	}

	logger.Logf("manager: reload — stopping current process")
	if err := m.adapter.Stop(ctx, m.cfg.GracefulStopTimeout); err != nil {
		return fmt.Errorf("reload stop: %w", err)
	}
	logger.Logf("manager: reload — spawning replacement")
	if err := m.preStart(ctx); err != nil {
		m.agent.SetPhase(state.PhaseFailed)
		return fmt.Errorf("reload pre-start: %w", err)
	}
	res, err := m.startAgain(ctx)
	if errors.Is(err, ErrStopped) {
		return err
	}
	if err != nil {
		m.agent.SetPhase(state.PhaseFailed)
		return fmt.Errorf("reload start: %w", err)
	}
	m.armState(res)
	// Supervision outlives the caller: a reload asked for by a request (a
	// settings push, a model key) leaves the new process watched once that
	// request is done (hookLifecycle uses the manager's own context).
	m.hookLifecycle()
	m.recovered()
	logger.Logf("manager: reload complete; back to Running")
	return nil
}

func (m *Manager) startAgain(ctx context.Context) (framework.StartResult, error) {
	if m.stopping() {
		return framework.StartResult{}, ErrStopped
	}
	res, err := m.adapter.Start(ctx, m.params.Runtime)
	if err == nil && m.stopping() {
		_ = m.adapter.Stop(ctx, 0)
		return framework.StartResult{}, ErrStopped
	}
	return res, err
}

func (m *Manager) stopping() bool {
	select {
	case <-m.stopCh:
		return true
	default:
		return false
	}
}

// Busy reports a start, reload or restart under way: a Reload asked for
// now is skipped.
func (m *Manager) Busy() bool { return m.inFlight.Load() }

// preStart runs the caller's pre-start hook, if any. Kept separate so all
// three start paths (initial, reload, crash-restart) share one call site and
// none can be added later without it.
func (m *Manager) preStart(ctx context.Context) error {
	if m.params.PreStart == nil {
		return nil
	}
	return m.params.PreStart(ctx)
}

// ── Internal lifecycle ──────────────────────────────────────────────────────

func (m *Manager) armState(res framework.StartResult) {
	// Identity / runtime fields. Snapshot data is seeded separately by
	// bootstrap (via SeedChainSnapshot) and updated at runtime by the watcher
	// (UpdateCurrentSnapshot) — manager doesn't touch snapshots on (re-)start.
	m.agent.Set(
		m.params.AgentSealPriv,
		res.Upstream,
		m.params.SealID,
		m.params.Owner,
		m.params.Runtime.AgentID,
		m.params.Runtime.FrameworkHash,
		m.params.Runtime.ChainID,
		m.params.Runtime.ContractAddr,
		m.params.Runtime.VerifiedFeedbackAddr,
	)
}

// hookLifecycle wires up the death watcher + liveness probe for a freshly
// (re-)started process. Each successful Start replaces the previous hooks:
// the previous generation's liveness loop ends and its exit callback does
// nothing.
//
// Liveness probe is the source of truth for "agent is unreachable". Process
// exit (cmd.Wait returning) is treated as a hint, not a verdict:
//
//   - non-zero exit  → real crash; restart immediately (don't wait for probe)
//   - exit 0         → may be a framework-internal restart that fork-exec'd a
//     child to take over the socket. Defer to the
//     liveness probe; if the child actually took over,
//     probe stays green and we don't compete.
//
// Without this distinction we would race such a self-restart and crashloop
// the agent (each spawn briefly listens, then exits 0 to hand off to a child
// we don't track, but our restart preempts it).
func (m *Manager) hookLifecycle() {
	m.lifeMu.Lock()
	if m.lifeCancel != nil {
		m.lifeCancel()
	}
	ctx, cancel := context.WithCancel(m.base)
	m.lifeCancel = cancel
	gen := m.lifeGen.Add(1)
	m.lifeMu.Unlock()

	m.adapter.MonitorExit(func(err error) {
		if m.lifeGen.Load() != gen {
			return // a process this generation does not watch
		}
		if err != nil {
			logger.Logf("manager: process exited with error: %v", err)
			go m.tryRestart(ctx)
			return
		}
		logger.Logf("manager: process exited cleanly; deferring to liveness probe")
	})

	go m.runLivenessLoop(ctx)
}

func (m *Manager) recovered() {
	if m.cfg.OnRecovered != nil {
		m.cfg.OnRecovered()
	}
}

func (m *Manager) runLivenessLoop(ctx context.Context) {
	m.liveLoops.Add(1)
	defer m.liveLoops.Add(-1)
	ticker := time.NewTicker(m.cfg.LivenessProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
		}
		// Skip probing while a restart is in flight — adapter.Liveness will
		// fail anyway during the gap, no need for noise.
		if m.inFlight.Load() {
			continue
		}
		if err := m.adapter.Liveness(ctx); err != nil {
			if ctx.Err() != nil {
				return // a later generation watches a newer process
			}
			logger.Logf("manager: liveness probe failed: %v", err)
			go m.tryRestart(ctx)
			return // a fresh liveness loop is started by hookLifecycle on success
		}
	}
}

// tryRestart guarantees only one restart sequence runs at a time. If a
// concurrent caller (e.g. liveness probe + MonitorExit firing on the same
// process death) tries to start one, only the first wins.
func (m *Manager) tryRestart(ctx context.Context) {
	if !m.inFlight.CompareAndSwap(false, true) {
		return
	}
	defer m.inFlight.Store(false)
	m.restart(ctx)
}

func (m *Manager) restart(ctx context.Context) {
	if ctx.Err() != nil {
		return // superseded: a later generation watches a newer process
	}
	m.agent.SetPhase(state.PhaseRestarting)
	logger.Logf("manager: entering Restarting phase")

	var lastErr error
	extra := 0         // attempts granted to reloads asked during an attempt
	discarded := false // the previous attempt started a process on a stale render
	for attempt := 1; m.cfg.MaxRetries < 0 || attempt <= m.cfg.MaxRetries+extra; attempt++ {
		backoff := m.backoffFor(attempt - 1)
		if discarded {
			backoff = 0 // not a crash to pace: replace the stale process now
		}
		discarded = false
		if m.cfg.MaxRetries < 0 {
			logger.Logf("manager: restart attempt %d after %s", attempt, backoff)
		} else {
			logger.Logf("manager: restart attempt %d/%d after %s", attempt, m.cfg.MaxRetries+extra, backoff)
		}

		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-time.After(backoff):
		}

		// Best-effort stop in case the adapter still holds a stale process.
		_ = m.adapter.Stop(ctx, m.cfg.GracefulStopTimeout)

		// This attempt renders whatever a reload asked for so far.
		m.reloadAsked.Store(false)
		if err := m.preStart(ctx); err != nil {
			logger.Logf("manager: restart attempt %d: pre-start failed: %v", attempt, err)
			lastErr = err
		} else if res, err := m.startAgain(ctx); err != nil {
			logger.Logf("manager: restart attempt %d failed: %v", attempt, err)
			lastErr = err
		} else if m.reloadAsked.Load() {
			// Started on what was rendered before a reload was asked: start
			// again on what it asked for (the next attempt stops this one).
			logger.Logf("manager: a reload was asked during attempt %d; starting again on it", attempt)
			extra++
			discarded = true
			continue
		} else {
			m.armState(res)
			m.hookLifecycle()
			m.recovered()
			logger.Logf("manager: restart attempt %d succeeded; back to Running", attempt)
			return
		}
		// A reload asked for after the last attempt rendered: one more, on it.
		if m.cfg.MaxRetries >= 0 && attempt == m.cfg.MaxRetries+extra && m.reloadAsked.Load() {
			logger.Logf("manager: a reload was asked during the last attempt; one more")
			extra++
		}
	}

	if lastErr == nil {
		lastErr = errors.New("max retries exceeded with no specific adapter error")
	}
	logger.Logf("manager: max retries (%d) exceeded; entering Failed: %v", m.cfg.MaxRetries+extra, lastErr)
	m.agent.SetPhase(state.PhaseFailed)
	if m.cfg.OnFailed != nil {
		m.cfg.OnFailed(lastErr)
	}
}

// backoffFor returns the delay for the (i+1)-th attempt. Beyond the sequence
// length the last value is reused — so an infinite-retry config doesn't drop
// back to zero.
func (m *Manager) backoffFor(i int) time.Duration {
	if i >= len(m.cfg.BackoffSeq) {
		i = len(m.cfg.BackoffSeq) - 1
	}
	if i < 0 {
		return 0
	}
	return m.cfg.BackoffSeq[i]
}
