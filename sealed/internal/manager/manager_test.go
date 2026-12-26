package manager

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"seal-verify/internal/framework"
	"seal-verify/internal/platform"
	"seal-verify/internal/settings"
	"seal-verify/internal/state"
)

// fakeAdapter is a controllable Adapter for unit tests. Each method can be
// overridden via callbacks; absence of an override returns the corresponding
// default zero value / nil.
type fakeAdapter struct {
	mu sync.Mutex

	startCalls    int32
	stopCalls     int32
	livenessCalls int32

	startFn    func(rt framework.RuntimeContext) (framework.StartResult, error)
	stopFn     func() error
	livenessFn func() error

	exitCB func(err error)
}

func (f *fakeAdapter) Name() string { return "fake" }
func (f *fakeAdapter) FrameworkFacts() platform.FrameworkFacts {
	return platform.FrameworkFacts{Home: "~/.fake/", Tracked: []platform.PathNote{{Path: "~/.fake/state", Note: "fake"}}}
}
func (f *fakeAdapter) Version(ctx context.Context) (string, error) { return "1.0", nil }
func (f *fakeAdapter) Roles() []framework.RoleSpec {
	return []framework.RoleSpec{{Name: "config", Shape: framework.Leaf}}
}
func (f *fakeAdapter) Defaults(string) []byte                                  { return nil }
func (f *fakeAdapter) Restore(ctx context.Context, dim string, p []byte) error { return nil }
func (f *fakeAdapter) HandleLegacy(context.Context, string, []byte) error      { return nil }
func (f *fakeAdapter) EvolutionFor(ctx context.Context, dim string) ([]byte, error) {
	return nil, nil
}
func (f *fakeAdapter) LoadEntry(context.Context, string, string) ([]byte, error) {
	return nil, framework.ErrUnsupportedDim
}
func (f *fakeAdapter) RestoreEntry(context.Context, string, string, []byte) error {
	return framework.ErrUnsupportedDim
}
func (f *fakeAdapter) Readiness(ctx context.Context) error           { return nil }
func (f *fakeAdapter) AuthResponse(ctx context.Context) (any, error) { return map[string]any{}, nil }

func (f *fakeAdapter) RenderSettings(context.Context, settings.Resolved) error { return nil }

func (f *fakeAdapter) Start(ctx context.Context, rt framework.RuntimeContext) (framework.StartResult, error) {
	atomic.AddInt32(&f.startCalls, 1)
	if f.startFn != nil {
		return f.startFn(rt)
	}
	return framework.StartResult{Upstream: "http://127.0.0.1:0", PID: 0}, nil
}

func (f *fakeAdapter) Stop(ctx context.Context, gracefulTimeout time.Duration) error {
	atomic.AddInt32(&f.stopCalls, 1)
	if f.stopFn != nil {
		return f.stopFn()
	}
	return nil
}

func (f *fakeAdapter) Liveness(ctx context.Context) error {
	atomic.AddInt32(&f.livenessCalls, 1)
	if f.livenessFn != nil {
		return f.livenessFn()
	}
	return nil
}

func (f *fakeAdapter) MonitorExit(onExit func(err error)) {
	f.mu.Lock()
	f.exitCB = onExit
	f.mu.Unlock()
}

// triggerExit manually fires the registered exit callback (simulating a
// process death).
func (f *fakeAdapter) triggerExit(err error) {
	f.mu.Lock()
	cb := f.exitCB
	f.mu.Unlock()
	if cb != nil {
		cb(err)
	}
}

// ── Tests ───────────────────────────────────────────────────────────────────

func TestBackoffFor(t *testing.T) {
	m := New(&fakeAdapter{}, state.New(), Config{})
	cases := []struct {
		i    int
		want time.Duration
	}{
		{0, 1 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{6, 60 * time.Second},
		{7, 60 * time.Second}, // beyond seq -> last
		{99, 60 * time.Second},
		{-1, 0},
	}
	for _, c := range cases {
		got := m.backoffFor(c.i)
		if got != c.want {
			t.Errorf("backoffFor(%d): got %s want %s", c.i, got, c.want)
		}
	}
}

func TestStart_AppliesDefaults(t *testing.T) {
	m := New(&fakeAdapter{}, state.New(), Config{})
	if m.cfg.LivenessProbeInterval != 5*time.Second {
		t.Errorf("default LivenessProbeInterval = %s; want 5s", m.cfg.LivenessProbeInterval)
	}
	if m.cfg.MaxRetries != 5 {
		t.Errorf("default MaxRetries = %d; want 5", m.cfg.MaxRetries)
	}
	if len(m.cfg.BackoffSeq) != 7 {
		t.Errorf("default BackoffSeq len = %d; want 7", len(m.cfg.BackoffSeq))
	}
}

func TestStart_FirstAttemptError_NoRetry(t *testing.T) {
	// First start failure should bubble up, not trigger restart loop.
	bootErr := errors.New("binary missing")
	a := &fakeAdapter{
		startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
			return framework.StartResult{}, bootErr
		},
	}
	m := New(a, state.New(), Config{
		LivenessProbeInterval: 10 * time.Millisecond,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
	})
	err := m.Start(context.Background(), StartParams{})
	if !errors.Is(err, bootErr) {
		t.Errorf("got err %v; want %v", err, bootErr)
	}
	if atomic.LoadInt32(&a.startCalls) != 1 {
		t.Errorf("expected exactly 1 start call on initial failure, got %d", a.startCalls)
	}
}

func TestRestart_OnExit_WithinThreshold(t *testing.T) {
	// Start succeeds; trigger exit; expect 1 restart attempt then steady state.
	startCh := make(chan struct{}, 5)
	a := &fakeAdapter{
		startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
			startCh <- struct{}{}
			return framework.StartResult{Upstream: "http://x"}, nil
		},
	}
	ag := state.New()
	m := New(a, ag, Config{
		LivenessProbeInterval: 1 * time.Hour, // disable probe noise for this test
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
	})
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	<-startCh // initial Start

	// Trigger one process death.
	a.triggerExit(errors.New("crashed"))

	// Wait for the restart Start.
	select {
	case <-startCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected restart Start, got start_calls=%d", atomic.LoadInt32(&a.startCalls))
	}

	// State should be Running again.
	time.Sleep(20 * time.Millisecond)
	if p := ag.Phase(); p != state.PhaseRunning {
		t.Errorf("phase after successful restart = %v; want PhaseRunning", p)
	}
}

func TestRestart_ExhaustsRetries_EntersFailed(t *testing.T) {
	bootErr := errors.New("permanent failure")
	startCount := int32(0)
	a := &fakeAdapter{
		startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
			n := atomic.AddInt32(&startCount, 1)
			if n == 1 {
				// First start succeeds (the initial Start).
				return framework.StartResult{Upstream: "http://x"}, nil
			}
			// All restart attempts fail.
			return framework.StartResult{}, bootErr
		},
	}
	failedCh := make(chan error, 1)
	ag := state.New()
	m := New(a, ag, Config{
		LivenessProbeInterval: 1 * time.Hour,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
		OnFailed: func(err error) {
			failedCh <- err
		},
	})
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	a.triggerExit(errors.New("died"))

	select {
	case err := <-failedCh:
		if !errors.Is(err, bootErr) {
			t.Errorf("OnFailed err = %v; want wrap of %v", err, bootErr)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected OnFailed within timeout; start_calls=%d phase=%v",
			atomic.LoadInt32(&startCount), ag.Phase())
	}
	if p := ag.Phase(); p != state.PhaseFailed {
		t.Errorf("phase after exhausted retries = %v; want PhaseFailed", p)
	}
	// 1 initial start + 3 restart attempts = 4
	if got := atomic.LoadInt32(&startCount); got != 4 {
		t.Errorf("expected 4 start calls (1 initial + 3 retries); got %d", got)
	}
}

func TestRestart_DoubleTriggerCoalesces(t *testing.T) {
	// Both liveness probe and MonitorExit firing concurrently must NOT cause
	// two parallel restart sequences.
	startCh := make(chan struct{}, 10)
	a := &fakeAdapter{
		startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
			startCh <- struct{}{}
			return framework.StartResult{Upstream: "http://x"}, nil
		},
	}
	ag := state.New()
	m := New(a, ag, Config{
		LivenessProbeInterval: 1 * time.Hour,
		BackoffSeq:            []time.Duration{20 * time.Millisecond}, // long enough for race window
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
	})
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	<-startCh

	// Fire two restarts back-to-back; only one should win.
	go m.tryRestart(context.Background())
	go m.tryRestart(context.Background())

	// Allow time for both to attempt and the winner's restart to complete.
	time.Sleep(80 * time.Millisecond)

	// Drain start channel.
	count := 0
loop:
	for {
		select {
		case <-startCh:
			count++
		default:
			break loop
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 restart Start, got %d (double-trigger guard failed)", count)
	}
}

func TestStop_HaltsLivenessLoop(t *testing.T) {
	probeCount := int32(0)
	a := &fakeAdapter{
		livenessFn: func() error {
			atomic.AddInt32(&probeCount, 1)
			return nil
		},
	}
	m := New(a, state.New(), Config{
		LivenessProbeInterval: 5 * time.Millisecond,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
	})
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	prev := atomic.LoadInt32(&probeCount)
	m.Stop(context.Background())
	time.Sleep(30 * time.Millisecond)
	post := atomic.LoadInt32(&probeCount)
	if post-prev > 1 {
		t.Errorf("liveness loop kept probing after Stop: prev=%d post=%d", prev, post)
	}
}

// After Stop nothing starts the agent again: not a reload (the drift
// handler's), not a crash-restart.
func TestStop_NothingStartsAfterward(t *testing.T) {
	a := &fakeAdapter{}
	m := New(a, state.New(), Config{
		LivenessProbeInterval: time.Hour,
		BackoffSeq:            []time.Duration{time.Millisecond},
		MaxRetries:            3,
	})
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	m.Stop(context.Background())
	_ = m.Reload(context.Background())
	a.triggerExit(errors.New("killed"))
	time.Sleep(30 * time.Millisecond)
	if n := atomic.LoadInt32(&a.startCalls); n != 1 {
		t.Fatalf("Start called %d times, want only the first", n)
	}
}

// A reload under way when Stop is called ends first, and starts nothing.
func TestStop_WaitsForAReloadUnderWay(t *testing.T) {
	var mu sync.Mutex
	var order []string
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	inReload := make(chan struct{})
	release := make(chan struct{})
	var reloading atomic.Bool
	a := &fakeAdapter{
		stopFn: func() error {
			if reloading.CompareAndSwap(true, false) {
				close(inReload)
				<-release
			}
			note("stop")
			return nil
		},
		startFn: func(framework.RuntimeContext) (framework.StartResult, error) {
			note("start")
			return framework.StartResult{Upstream: "http://127.0.0.1:0"}, nil
		},
	}
	m := New(a, state.New(), Config{LivenessProbeInterval: time.Hour, MaxRetries: 1})
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	reloading.Store(true)
	go func() { _ = m.Reload(context.Background()) }()
	<-inReload

	stopped := make(chan struct{})
	go func() {
		m.Stop(context.Background())
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while the reload was under way")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after the reload finished")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"start", "stop", "stop"}
	if len(order) != len(want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order %v, want %v", order, want)
		}
	}
}

func TestStop_ARestartItCannotWaitForLeavesNothingRunning(t *testing.T) {
	for _, during := range []string{"the stop of a reload", "the start of a reload", "the start after a crash"} {
		var running atomic.Int32
		var again atomic.Bool
		under, release := make(chan struct{}), make(chan struct{})
		holdOnce := sync.Once{}
		hold := func() { holdOnce.Do(func() { close(under); <-release }) }
		a := &fakeAdapter{
			stopFn: func() error {
				if again.Load() && during == "the stop of a reload" {
					hold()
				}
				running.Store(0)
				return nil
			},
			startFn: func(framework.RuntimeContext) (framework.StartResult, error) {
				if again.Load() && during != "the stop of a reload" {
					hold()
				}
				running.Store(1)
				return framework.StartResult{Upstream: "http://127.0.0.1:0"}, nil
			},
		}
		m := New(a, state.New(), Config{LivenessProbeInterval: time.Hour, BackoffSeq: []time.Duration{time.Millisecond}, MaxRetries: 3})
		if err := m.Start(context.Background(), StartParams{}); err != nil {
			t.Fatal(err)
		}
		again.Store(true)
		if during == "the start after a crash" {
			a.triggerExit(errors.New("killed"))
		} else {
			go func() { _ = m.Reload(context.Background()) }()
		}
		<-under
		soon, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		done := make(chan struct{})
		go func() { m.StopWithin(soon, time.Second); close(done) }()
		<-soon.Done()
		cancel()
		close(release)
		<-done
		for deadline := time.Now().Add(2 * time.Second); m.Busy() && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		if running.Load() != 0 {
			t.Fatalf("a stop during %s: the agent runs again", during)
		}
	}
}

// Stop leaves the shared agent state alone: sealed's stop lets a commit the
// watcher has under way finish with it.
func TestStop_KeepsAgentState(t *testing.T) {
	const seal = "0x5ea1"
	agent := state.New()
	agent.SeedChainSnapshot("config", "abc", "0xroot")
	m := New(&fakeAdapter{}, agent, Config{LivenessProbeInterval: time.Hour})
	if err := m.Start(context.Background(), StartParams{SealID: seal}); err != nil {
		t.Fatal(err)
	}
	m.Stop(context.Background())
	if got := agent.ChainEntry("config"); got.ContentHash != "abc" || got.DataHash != "0xroot" {
		t.Fatalf("chain snapshot after Stop = %+v, want it kept", got)
	}
	if _, _, gotSeal, _, _ := agent.Snapshot(); gotSeal != seal {
		t.Fatalf("sealID after Stop = %q, want %q", gotSeal, seal)
	}
}

// PreStart must run before EVERY spawn, not just the first. Anything that
// only runs on the initial Start is frozen at container boot — which is how
// the owner's thinking level used to get reverted by the next harness
// restart, since it rode the replayed RuntimeContext.
func TestPreStartRunsBeforeEveryStart(t *testing.T) {
	fake := &fakeAdapter{}
	agent := state.New()
	m := New(fake, agent, Config{MaxRetries: 1, LivenessProbeInterval: time.Hour})

	var calls int
	var order []string
	fake.startFn = func(framework.RuntimeContext) (framework.StartResult, error) {
		order = append(order, "start")
		return framework.StartResult{Upstream: "http://127.0.0.1:0"}, nil
	}

	err := m.Start(context.Background(), StartParams{
		PreStart: func(context.Context) error {
			calls++
			order = append(order, "pre")
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := m.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if calls != 2 {
		t.Fatalf("PreStart ran %d times, want 2 (initial + reload)", calls)
	}
	want := []string{"pre", "start", "pre", "start"}
	if len(order) != len(want) {
		t.Fatalf("call order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("call order = %v, want %v — PreStart must precede each spawn", order, want)
		}
	}
}

// A failing PreStart must abort the start rather than spawning against a
// configuration that was never rendered.
func TestPreStartFailureAbortsStart(t *testing.T) {
	fake := &fakeAdapter{}
	m := New(fake, state.New(), Config{MaxRetries: 1, LivenessProbeInterval: time.Hour})

	started := false
	fake.startFn = func(framework.RuntimeContext) (framework.StartResult, error) {
		started = true
		return framework.StartResult{Upstream: "http://127.0.0.1:0"}, nil
	}

	err := m.Start(context.Background(), StartParams{
		PreStart: func(context.Context) error { return errors.New("render failed") },
	})
	if err == nil {
		t.Fatal("expected Start to fail when PreStart does")
	}
	if started {
		t.Fatal("adapter.Start must not run after a failed PreStart")
	}
}

// armState passes the serve-proof fields to state.Agent.Set as adjacent
// positional strings (…, chainID, identityAddr, validator). A swap there would
// still compile and silently make every proof unredeemable, so pin the whole
// RuntimeContext → armState → state.Agent path with distinct values, on the
// initial Start and again after a Reload replays the captured params.
func TestArmState_ProofFieldsFromRuntime(t *testing.T) {
	agent := state.New()
	m := New(&fakeAdapter{}, agent, Config{MaxRetries: 1, LivenessProbeInterval: time.Hour})
	const (
		agentID       = "42"
		frameworkHash = "0x4444444444444444444444444444444444444444444444444444444444444444"
		chainID       = "16602"
		identityAddr  = "0x00000000000000000000000000000000000000A9"
		validator     = "0x00000000000000000000000000000000000000B7"
		sealID        = "0x5ea1"
		owner         = "0x00000000000000000000000000000000000000C1"
	)
	err := m.Start(context.Background(), StartParams{
		AgentSealPriv: []byte{0x01},
		SealID:        sealID,
		Owner:         owner,
		Runtime: framework.RuntimeContext{
			AgentID:              agentID,
			FrameworkHash:        frameworkHash,
			ChainID:              chainID,
			ContractAddr:         identityAddr,
			VerifiedFeedbackAddr: validator,
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop(context.Background())

	check := func(when string) {
		t.Helper()
		gotChain, gotIdentity, gotValidator := agent.ProofDomain()
		if gotChain != chainID || gotIdentity != identityAddr || gotValidator != validator {
			t.Fatalf("%s: ProofDomain = (%q, %q, %q), want (%q, %q, %q)",
				when, gotChain, gotIdentity, gotValidator, chainID, identityAddr, validator)
		}
		gotAgentID, gotFw := agent.ProofIdentity()
		if gotAgentID != agentID || gotFw != frameworkHash {
			t.Fatalf("%s: ProofIdentity = (%q, %q), want (%q, %q)", when, gotAgentID, gotFw, agentID, frameworkHash)
		}
		if _, _, gotSeal, gotOwner, _ := agent.Snapshot(); gotSeal != sealID || gotOwner != owner {
			t.Fatalf("%s: Snapshot sealID/owner = (%q, %q), want (%q, %q)", when, gotSeal, gotOwner, sealID, owner)
		}
	}
	check("after Start")
	if err := m.Reload(context.Background()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	check("after Reload")
}

// A reload whose caller's context ends with the call (a settings push, a
// model key) still leaves the new process supervised, by one liveness loop
// however many reloads ran: a later crash is restarted, once.
func TestReloadSupervisesBeyondTheCallersContext(t *testing.T) {
	startCh := make(chan struct{}, 32)
	a := &fakeAdapter{
		startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
			startCh <- struct{}{}
			return framework.StartResult{Upstream: "http://x"}, nil
		},
	}
	m := New(a, state.New(), Config{
		LivenessProbeInterval: 5 * time.Millisecond,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
	})
	defer m.Stop(context.Background())
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	<-startCh
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		if err := m.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		cancel()
		<-startCh
	}
	time.Sleep(30 * time.Millisecond)
	if n := m.liveLoops.Load(); n != 1 {
		t.Fatalf("%d liveness loops after five reloads", n)
	}
	a.triggerExit(errors.New("crashed"))
	select {
	case <-startCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a crash after a reload under an ended context was not restarted")
	}
	time.Sleep(30 * time.Millisecond)
	if n := len(startCh); n != 0 {
		t.Fatalf("one crash restarted %d extra times", n)
	}
	if n := m.liveLoops.Load(); n != 1 {
		t.Fatalf("%d liveness loops after the restart", n)
	}
}

// A crash restarted reports the recovery.
func TestRestartReportsRecovery(t *testing.T) {
	startCh := make(chan struct{}, 4)
	a := &fakeAdapter{startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
		startCh <- struct{}{}
		return framework.StartResult{Upstream: "http://x"}, nil
	}}
	var recovered atomic.Int32
	m := New(a, state.New(), Config{
		LivenessProbeInterval: 1 * time.Hour,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
		OnRecovered:           func() { recovered.Add(1) },
	})
	defer m.Stop(context.Background())
	if err := m.Start(context.Background(), StartParams{}); err != nil {
		t.Fatal(err)
	}
	<-startCh
	if recovered.Load() != 0 {
		t.Fatal("the first start is not a recovery")
	}
	a.triggerExit(errors.New("crashed"))
	<-startCh
	time.Sleep(20 * time.Millisecond)
	if recovered.Load() != 1 {
		t.Fatalf("a restarted crash reported %d recoveries", recovered.Load())
	}
}

// A reload asked for while the last restart attempt runs is not lost: the
// restart tries once more, on what the reload asked for.
func TestReloadDuringTheLastAttemptIsTried(t *testing.T) {
	var fixed atomic.Bool
	inLast := make(chan struct{})
	release := make(chan struct{})
	var starts atomic.Int32
	a := &fakeAdapter{startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
		n := starts.Add(1)
		switch {
		case n == 1:
			return framework.StartResult{Upstream: "http://x"}, nil
		case n == 4: // the last of three attempts: the owner fixes it meanwhile
			close(inLast)
			<-release
			return framework.StartResult{}, errors.New("still broken")
		case fixed.Load():
			return framework.StartResult{Upstream: "http://x"}, nil
		default:
			return framework.StartResult{}, errors.New("broken")
		}
	}}
	var failed atomic.Int32
	ag := state.New()
	m := New(a, ag, Config{
		LivenessProbeInterval: 1 * time.Hour,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
		OnFailed:              func(error) { failed.Add(1) },
	})
	defer m.Stop(context.Background())
	var rendered atomic.Int32
	if err := m.Start(context.Background(), StartParams{PreStart: func(context.Context) error {
		rendered.Add(1)
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	a.triggerExit(errors.New("crashed"))
	<-inLast
	fixed.Store(true)
	if err := m.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(release)
	deadline := time.Now().Add(500 * time.Millisecond)
	for ag.Phase() != state.PhaseRunning && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ag.Phase() != state.PhaseRunning || failed.Load() != 0 || starts.Load() != 5 {
		t.Fatalf("phase %v, failed %d, starts %d", ag.Phase(), failed.Load(), starts.Load())
	}
}

// A reload asked for while a restart attempt starts, and that attempt
// succeeds: the framework is started again on what the reload asked for.
func TestReloadDuringASuccessfulAttemptIsApplied(t *testing.T) {
	inAttempt := make(chan struct{})
	release := make(chan struct{})
	var starts atomic.Int32
	a := &fakeAdapter{startFn: func(rt framework.RuntimeContext) (framework.StartResult, error) {
		if starts.Add(1) == 2 { // the restart's first attempt
			close(inAttempt)
			<-release
		}
		return framework.StartResult{Upstream: "http://x"}, nil
	}}
	var version, rendered atomic.Int32
	ag := state.New()
	m := New(a, ag, Config{
		LivenessProbeInterval: 1 * time.Hour,
		BackoffSeq:            []time.Duration{1 * time.Millisecond},
		MaxRetries:            3,
		GracefulStopTimeout:   1 * time.Millisecond,
	})
	defer m.Stop(context.Background())
	if err := m.Start(context.Background(), StartParams{PreStart: func(context.Context) error {
		rendered.Store(version.Load())
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	a.triggerExit(errors.New("crashed"))
	<-inAttempt
	version.Store(1)
	if err := m.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(release)
	deadline := time.Now().Add(500 * time.Millisecond)
	for (ag.Phase() != state.PhaseRunning || starts.Load() < 3) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ag.Phase() != state.PhaseRunning || rendered.Load() != 1 || starts.Load() != 3 {
		t.Fatalf("phase %v, rendered version %d, starts %d", ag.Phase(), rendered.Load(), starts.Load())
	}
}
