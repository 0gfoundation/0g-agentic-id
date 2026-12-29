package main

import (
	"strings"
	"sync"
	"time"

	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
)

// statusFlushTimeout bounds the report a sealed sends before it exits
// (statusReporter.Flush).
const statusFlushTimeout = 30 * time.Second

// Runtime status reporting model.
//
// sealed's `/status` reports to attestor used to be a binary running/error
// flag driven by two separate sources: handleDrift posted "error" on
// 5 consecutive upload.Apply failures, and runHeartbeat unconditionally
// re-posted "running" every 5 minutes — so a real error would get
// silently overwritten by the next heartbeat.
//
// This file introduces a 3-level severity model that both sources read
// from / write to as a single source of truth:
//
//	running   all good (default)
//	warning   owner-recoverable condition, agent itself is operational
//	          (e.g., agent wallet has insufficient funds for the
//	          drift-publish transaction — only owner can fix by funding
//	          the address)
//	error     the agent itself cannot serve (its framework stopped, the
//	          agent belongs to another owner); the attestor shows it
//	          offline
//
// A failed commit of the agent's data to chain is a warning, never an error:
// the agent runs and answers, only its data is not on chain yet
// (commitFailureStatus, commitretry.go). handleDrift shows it at once when
// the seal wallet cannot pay (severityOf), after failureEscalateAt
// consecutive failures otherwise. Heartbeat reflects the current state.

// runtimeStatus is the single source of truth for what the next /status
// report (drift, heartbeat, or recovery) should declare. Zero value is
// {"running", ""} which matches the implicit pre-refactor behaviour.
type runtimeStatus struct {
	mu      sync.Mutex
	level   string // "running" | "warning" | "error"
	message string
	// pinned is an owner-recoverable condition for the life of this boot
	// (today: an owner-supplied sealed key that did not apply, so the agent
	// cannot call its model), cleared only once a model key from the
	// credential set is in use. While
	// the runtime itself is "running", it shows as a "warning" with this
	// message, so a later drift success or heartbeat cannot report the
	// agent healthy. A real warning or error still takes precedence.
	pinned string
	// settingsIssue is why the settings this boot runs on give the agent
	// no usable model (e.g. a clone whose new owner has not written any).
	// It shows like pinned, after it, until a settings push applies.
	settingsIssue     string
	supervisorFailure string
	// modelKeyIssue is why the framework is stopped: the model key the
	// settings choose cannot be used (modelkey.go). Cleared once a key
	// renders, whichever start path rendered it.
	modelKeyIssue string
	notReady      string
	saveIssue     string
	startsAgain   string
	lost          string
	lostUntil     time.Time
	lossUntold    bool
	// ownerChanged is set while the agent belongs to an owner other than the
	// one this container was started for: the container no longer serves it.
	ownerChanged string
}

var currentStatus = &runtimeStatus{level: "running"}

// effective is what a /status report should declare. Caller holds mu.
func (s *runtimeStatus) effective() (string, string) {
	level, message := s.withoutTheLoss()
	switch {
	case !s.showsTheLoss():
		return level, message
	case level == "running":
		return "warning", s.lost
	case message == "":
		return level, s.lost
	default:
		return level, message + "; " + s.lost
	}
}

func (s *runtimeStatus) showsTheLoss() bool {
	return s.ownerChanged == "" && time.Now().Before(s.lostUntil)
}

func (s *runtimeStatus) withoutTheLoss() (string, string) {
	if s.ownerChanged != "" {
		return "error", s.ownerChanged
	}
	if s.startsAgain != "" {
		return "starting", s.startsAgain
	}
	// Before a supervisor failure: the restarts it gave up on failed over
	// the model key, and this says so.
	if s.modelKeyIssue != "" {
		return "error", s.modelKeyIssue
	}
	if s.supervisorFailure != "" {
		return "error", s.supervisorFailure
	}
	if s.level == "running" && s.pinned != "" {
		return "warning", s.pinned
	}
	if s.level == "running" && s.settingsIssue != "" {
		return "warning", s.settingsIssue
	}
	if s.level == "running" && s.notReady != "" {
		return "warning", s.notReady
	}
	if s.level == "running" && s.saveIssue != "" {
		return "warning", s.saveIssue
	}
	return s.level, s.message
}

// Get returns the current effective level + message snapshot.
func (s *runtimeStatus) Get() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.effective()
}

func (s *runtimeStatus) Tell(send func(level, message string) bool) bool {
	s.mu.Lock()
	level, message := s.effective()
	tellsTheLoss := s.lossUntold && s.showsTheLoss()
	s.mu.Unlock()
	if !send(level, message) {
		return false
	}
	if tellsTheLoss {
		s.mu.Lock()
		s.lossUntold = false
		s.mu.Unlock()
		_ = framework.RemoveState(untoldLossFile)
	}
	return true
}

// Set replaces the current level + message. Returns the previous
// effective level so callers can decide whether the transition warrants
// pushing a /status report immediately (rather than waiting for the next
// heartbeat); they report Get(), which accounts for a pinned warning.
func (s *runtimeStatus) Set(level, message string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, _ := s.effective()
	s.level = level
	s.message = message
	return prev
}

// Pin sets (or, with "", clears) the pinned warning described on
// runtimeStatus and reports whether it changed. The message must carry no
// secret values.
func (s *runtimeStatus) Pin(message string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.pinned != message
	s.pinned = message
	return changed
}

func (s *runtimeStatus) NotReady(message string) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed = s.notReady != message
	s.notReady = message
	return changed
}

func (s *runtimeStatus) SaveIssue(message string) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed = s.saveIssue != message
	s.saveIssue = message
	return changed
}

func (s *runtimeStatus) Lost(message string, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lost, s.lostUntil, s.lossUntold = message, until, true
}

func (s *runtimeStatus) LossUntold() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lossUntold
}

func (s *runtimeStatus) StartsAgain(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startsAgain = message
}

// OwnerChanged sets (or, with "", clears) the owner-change error described
// on runtimeStatus and returns the previous effective level.
func (s *runtimeStatus) OwnerChanged(message string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, _ := s.effective()
	s.ownerChanged = message
	return prev
}

// ModelKeyIssue sets (or, with "", clears) the model key error described on
// runtimeStatus and reports whether it changed. The message must carry no
// secret values.
func (s *runtimeStatus) ModelKeyIssue(message string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.modelKeyIssue != message
	s.modelKeyIssue = message
	return changed
}

// statusReporter sends the effective status from one goroutine, reading it
// when it sends: reports leave in order and the last one is current.
type statusReporter struct {
	nudge chan struct{}
	flush chan chan struct{}
}

func newStatusReporter(send func(level, message string) bool) *statusReporter {
	r := &statusReporter{nudge: make(chan struct{}, 1), flush: make(chan chan struct{})}
	go func() {
		for {
			select {
			case <-r.nudge:
				currentStatus.Tell(send)
			case sent := <-r.flush:
				currentStatus.Tell(send)
				close(sent)
			}
		}
	}()
	return r
}

// Soon asks for a report; asks while one is pending fold into it.
func (r *statusReporter) Soon() {
	select {
	case r.nudge <- struct{}{}:
	default:
	}
}

// Flush sends a report and returns once it has left, or after timeout: for a
// sealed about to exit, whose pending Soon would otherwise go with it. It
// waits for a report already under way; a Soon still pending may be sent
// after it, which reads the same current status.
func (r *statusReporter) Flush(timeout time.Duration) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	sent := make(chan struct{})
	select {
	case r.flush <- sent:
	case <-deadline.C:
		logger.Logf("WARN status: the report before exit did not start within %v", timeout)
		return
	}
	select {
	case <-sent:
	case <-deadline.C:
		logger.Logf("WARN status: the report before exit did not finish within %v", timeout)
	}
}

// SettingsIssue sets (or, with "", clears) the settings warning described
// on runtimeStatus and returns the previous effective level. The message
// must carry no secret values.
func (s *runtimeStatus) SettingsIssue(message string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, _ := s.effective()
	s.settingsIssue = message
	return prev
}

// severityOf tells an owner-recoverable commit failure ("warning":
// insufficient funds, etc., shown to the owner at once) from any other
// ("error": possibly transient, shown after failureEscalateAt failures).
// Either way the agent's status is a warning (commitFailureStatus).
//
// nil error → "running" (caller's success path).
func severityOf(err error) string {
	if err == nil {
		return "running"
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "insufficient funds"),
		strings.Contains(s, "insufficient balance"):
		return "warning"
	// A near-empty seal wallet doesn't always fail as "insufficient
	// funds" — eth_estimateGas can cap the gas budget at what the
	// balance affords, and execution then runs out of gas mid-way,
	// surfacing as a bare, reasonless revert. The only caller of
	// severityOf is upload.Apply's drift-publish tx (signed by this
	// agent's own seal wallet), so a data-less revert here is the same
	// owner-recoverable condition as the funds-check above, just a
	// different shape. Confirmed by reproducing byte-for-byte against a
	// 0.0008 OG balance (fails) vs 0.0058 OG (succeeds) with the same
	// 0g-storage-client build and params (then via its CLI; uploads now
	// run through the same client's SDK, inside sealed).
	case strings.Contains(s, "execution reverted; data: 0x"):
		return "warning"
	// Future owner-recoverable patterns slot in here without changing
	// the rest of the pipeline:
	//   strings.Contains(s, "api key") → bad/expired LLM provider key
	//   strings.Contains(s, "rate limit") → provider throttling
	//   strings.Contains(s, "quota") → provider quota exhausted
	default:
		return "error"
	}
}

// summarizeError trims long multi-line error strings down to the single
// most informative line. The full error is still in the sealed log; this
// is what we hand to the attestor / UI.
//
// Heuristic: pick the last non-empty line of the error string. Storage
// upload errors (dataplane.Upload) are already one line, "0g-storage
// upload: <cause>" with the SDK's cause flattened onto it, so they pass
// through whole; the SDK's own log lines go to the sealed log instead.
// Multi-line errors end with their cause, as the `0g-storage-client` CLI's
// output did when uploads ran through it (a final `FATA[...]` line).
func summarizeError(err error) string {
	if err == nil {
		return ""
	}
	raw := err.Error()
	// Fast path: single-line errors don't need trimming.
	if !strings.Contains(raw, "\n") {
		return raw
	}
	lines := strings.Split(raw, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return raw
}

// SupervisorFailed survives unrelated upload successes. Only a confirmed
// process restart may clear it, otherwise heartbeats would revive a dead agent.
func (s *runtimeStatus) SupervisorFailed(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.supervisorFailure = message
}
func (s *runtimeStatus) SupervisorRecovered() (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed = s.supervisorFailure != ""
	s.supervisorFailure = ""
	return changed
}
