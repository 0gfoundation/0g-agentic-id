package merge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/chain"
	"seal-verify/internal/framework"
	"seal-verify/internal/logger"
	"seal-verify/internal/manifest"
	"seal-verify/internal/privsep"
	"seal-verify/internal/uploader"
)

// Chain is the chain reads a merge makes (*chain.Client).
type Chain interface {
	MergeAllowed(ctx context.Context, gate common.Address, cloneAgentID *big.Int) (*big.Int, bool, error)
	IntelligentDatasOf(ctx context.Context, agentID *big.Int) ([]chain.IntelligentData, error)
	SealedKeysOf(ctx context.Context, tokenID *big.Int) (map[[32]byte][]byte, error)
	BlockNumber(ctx context.Context) (uint64, error)
	TokenExistsAt(ctx context.Context, tokenID *big.Int, block uint64) (bool, error)
	IntelligentDatasOfAt(ctx context.Context, agentID, block *big.Int) ([]chain.IntelligentData, error)
	SealedKeysListAt(ctx context.Context, tokenID, block *big.Int) ([][]byte, error)
}

// Blobs downloads one ciphertext from 0g-storage (dataplane.Download).
type Blobs func(ctx context.Context, root [32]byte, indexer string) ([]byte, error)

// Files is the adapter itself: the merged result is written through it
// (Restore, RestoreEntry, RemoveEntry), so each file lands where and as the
// framework's own restore puts it, owned by the agent; a rollback reads the
// files it replaces through it, unscrubbed.
type Files interface {
	framework.Framework
	framework.EntryRemover
}

// Deps is what a Service works with; main.go wires it.
type Deps struct {
	Chain    Chain
	Attestor Attestor
	Blobs    Blobs
	// CloneID is this agent's agentId.
	CloneID *big.Int
	// SealPriv is agent_seal_priv: it opens the data keys sealed to this
	// clone. It never leaves sealed.
	SealPriv []byte
	// FallbackIndexer is used for a blob whose description names none.
	FallbackIndexer string
	// Committed is the clone's roles as the watcher commits them
	// (scrub.Wrap of the adapter): what "ours" is.
	Committed framework.Framework
	Files     Files
	Tasks     framework.TaskRunner
	// Exclusive runs f with the watcher's ticks held off (watcher.Exclusive).
	Exclusive func(f func())
	// Commit commits every role as it is on disk now, with up, in one update
	// transaction (uploader.ApplyWith over watcher.Read). It is called inside
	// Exclusive.
	Commit func(ctx context.Context, up *uploader.UpstreamCommit) error
	// Funds reads the seal wallet against the step a failed commit stopped
	// at (uploader.FundsFor). nil: a failure is judged by its error alone.
	Funds func(ctx context.Context, commitErr error) (uploader.WalletFunds, error)
}

// ErrBusy is Start's answer while a merge runs.
var ErrBusy = errors.New("a merge is in progress")

// Tunables; vars so tests run quickly.
var (
	// pollEvery is how often the merge task is read.
	pollEvery = 10 * time.Second
	// pollGiveUp ends a merge whose task cannot be read for this long.
	pollGiveUp = 30 * time.Minute
	// commitRetries are the waits before each retry of a failed commit.
	commitRetries = []time.Duration{10 * time.Second, 30 * time.Second}
	// pullTimeout bounds the check, the pull and the staging together. The
	// task is waited for without a bound (it may wait for the owner), and
	// the commit runs as the watcher's does: each storage upload and chain
	// call bounds itself.
	pullTimeout = 30 * time.Minute
	now         = time.Now
)

// errChanged is a merge refused because a unit changed under it.
var errChanged = errors.New("files changed during the merge; run merge again")

// Service runs one upstream merge at a time and keeps the last one's
// status.
type Service struct {
	deps Deps

	mu      sync.Mutex
	last    persisted
	have    bool
	running bool
}

// New builds the service. Nothing runs at construction, so a merge the
// status file names as running was interrupted by a restart of sealed: it
// is marked failed, its task archived and every merge's files removed.
func New(deps Deps) *Service {
	s := &Service{deps: deps}
	p, ok := loadStatus()
	if ok {
		s.last, s.have = p, true
		if st := p.Status; !st.State.Terminal() {
			s.last.Status.State = StateFailed
			s.last.Status.Reason = fmt.Sprintf("interrupted: sealed restarted while the merge was %s; run merge again", st.State)
			s.last.Status.UpdatedAt = now().Unix()
			saveStatus(s.last)
			logger.Logf("merge %s: interrupted by a restart of sealed (it was %s)", st.MergeID, st.State)
			if st.TaskID != "" && deps.Tasks != nil {
				go func(id string) {
					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					defer cancel()
					if err := deps.Tasks.ArchiveTask(ctx, id); err != nil {
						logger.Logf("merge: archive the interrupted merge task %s: %v", id, err)
					}
				}(st.TaskID)
			}
		}
	}
	if err := privsep.RemoveAll(PendingRoot); err != nil {
		logger.Logf("merge: remove %s: %v", PendingRoot, err)
	}
	if ok && deps.Tasks != nil && isMergeWorkspace(p.Workspace, deps.Tasks.TaskHome()) {
		if err := privsep.RemoveAll(p.Workspace); err != nil {
			logger.Logf("merge: remove %s: %v", p.Workspace, err)
		}
	}
	return s
}

// Start begins a merge and returns its first status; ErrBusy (with the
// running merge's status) while one runs.
func (s *Service) Start() (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return s.last.Status, ErrBusy
	}
	id, err := newID()
	if err != nil {
		return Status{}, err
	}
	t := now().Unix()
	l := newLayout(id, s.deps.Tasks.TaskHome())
	s.last = persisted{Status: Status{MergeID: id, State: StateChecking, StartedAt: t, UpdatedAt: t}, Workspace: l.workspace}
	s.have, s.running = true, true
	saveStatus(s.last)
	logger.Logf("merge %s: started by the owner", id)
	go s.run(id, l)
	return s.last.Status, nil
}

// Last returns the current or last merge's status; false when none ran.
func (s *Service) Last() (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Status, s.have
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Service) update(f func(*Status)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.last.Status)
	s.last.Status.UpdatedAt = now().Unix()
	saveStatus(s.last)
}

func (s *Service) setState(st State) {
	s.update(func(x *Status) { x.State = st })
	logger.Logf("merge %s: %s", s.mergeID(), st)
}

func (s *Service) mergeID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.Status.MergeID
}

// outcome is how a merge ended.
type outcome struct {
	state   State
	reason  string
	summary string
}

func failed(format string, args ...any) outcome {
	return outcome{state: StateFailed, reason: fmt.Sprintf(format, args...)}
}

// run runs one merge to its end, removes its files, and records the end.
func (s *Service) run(id string, l layout) {
	var out outcome
	func() {
		defer func() {
			if r := recover(); r != nil {
				out = failed("internal error: %v", r)
			}
		}()
		out = s.merge(context.Background(), id, l)
	}()
	for _, err := range removeMergeFiles(l, s.deps.Tasks.TaskHome()) {
		logger.Logf("merge %s: clean up: %v", id, err)
	}
	s.mu.Lock()
	st := &s.last.Status
	st.State, st.Reason = out.state, out.reason
	if out.summary != "" {
		st.Summary = out.summary
	}
	st.UpdatedAt = now().Unix()
	s.running = false
	saveStatus(s.last)
	s.mu.Unlock()
	if out.reason != "" {
		logger.Logf("merge %s: %s: %s", id, out.state, out.reason)
	} else {
		logger.Logf("merge %s: %s", id, out.state)
	}
}

// plan is a merge's units with what they need to be staged.
type plan struct {
	units  []Unit
	held   []string
	notes  []string
	theirs map[string]*opened
	base   map[string]*opened
}

func (p *plan) counts() UnitCounts {
	var c UnitCounts
	for _, u := range p.units {
		if u.Case.ForAgent() {
			c.Agent++
		} else {
			c.Auto++
		}
	}
	return c
}

func (s *Service) merge(ctx context.Context, id string, l layout) outcome {
	d := s.deps
	outer := ctx
	ctx, cancel := context.WithTimeout(outer, pullTimeout)
	defer cancel()

	// ── check ──
	gate, err := d.Attestor.CloneGate(ctx)
	if err != nil {
		return failed("check: %v", err)
	}
	source, allowed, err := d.Chain.MergeAllowed(ctx, gate, d.CloneID)
	if err != nil {
		return failed("check: %v", err)
	}
	if source.Sign() == 0 {
		return failed("this agent has no recorded clone source (CloneGate.mergeAllowed)")
	}
	s.update(func(x *Status) { x.SourceAgentID = source.String() })
	if !allowed {
		return failed("merge not allowed: the clone policy of source agent %s does not let this clone's owner merge (CloneGate.mergeAllowed)", source)
	}

	// ── pull ──
	s.setState(StatePulling)
	tv, err := s.fetchTheirs(ctx, source)
	if err != nil {
		return failed("pull: %v", err)
	}
	rec, recNote, err := s.readRecord(ctx)
	if err != nil {
		return failed("pull: %v", err)
	}
	var notes []string
	if recNote != "" {
		notes = append(notes, recNote)
	}
	if rec != nil && rec.SourceAgentID != source.String() {
		notes = append(notes, fmt.Sprintf("The clone's upstream record names agent %s, not its source %s, so the merge starts from the clone's data at its mint.", rec.SourceAgentID, source))
		rec = nil
	}
	if rec != nil {
		if hashes, err := rec.Hashes(); err == nil && Digest(hashes) == Digest(tv.hashes) {
			return outcome{state: StateNothingNew, summary: fmt.Sprintf("the clone already has source agent %s's current version", source)}
		}
	}
	base := s.baseOf(ctx, rec, tv)
	if base.note != "" {
		notes = append(notes, base.note)
	}
	p, err := s.plan(ctx, tv, base)
	if err != nil {
		if errors.Is(err, errChanged) {
			return failed("%v", err)
		}
		return failed("pull: %v", err)
	}
	p.notes = append(notes, p.notes...)
	if len(p.held) > 0 {
		p.notes = append(p.notes, fmt.Sprintf("Not merged, the clone's copy being over its size limit: %s.", strings.Join(p.held, ", ")))
	}
	note := strings.Join(p.notes, " ")
	counts := p.counts()
	s.update(func(x *Status) { x.Units, x.Note = &counts, note })
	record, err := NewRecord(source, tv.items, tv.block).Commit()
	if err != nil {
		return failed("record: %v", err)
	}

	// ── merge ──
	summary := fmt.Sprintf("nothing in the persona, skills or memory needed merging; the upstream record now names source agent %s's current version", source)
	if len(p.units) > 0 {
		if err := s.stage(ctx, id, source.String(), l, p, note); err != nil {
			if errors.Is(err, errChanged) {
				return failed("%v", err)
			}
			return failed("stage: %v", err)
		}
		taskID := "task-merge-" + id
		s.update(func(x *Status) { x.State, x.TaskID = StateMerging, taskID })
		logger.Logf("merge %s: merging (%d auto, %d for the agent; task %s)", id, counts.Auto, counts.Agent, taskID)
		err := d.Tasks.CreateTask(ctx, framework.TaskSpec{
			ID:           taskID,
			Title:        "Merge upstream agent " + source.String(),
			Workspace:    l.workspace,
			Instructions: taskInstructions,
			Prompt:       taskPrompt(source.String(), l, counts, note),
			OutcomeTools: []string{"raise_question", "report_complete"},
			Metadata:     map[string]string{"kind": "upstream-merge", "merge_id": id},
		})
		if err != nil {
			return failed("create the merge task: %v", err)
		}
		out, ok := s.wait(outer, taskID)
		if !ok {
			return out
		}
		summary = out.summary
	}

	// ── apply ──
	s.setState(StateApplying)
	var applyErr error
	d.Exclusive(func() { applyErr = s.apply(outer, l, p, record) })
	if applyErr != nil {
		if errors.Is(applyErr, errChanged) {
			return failed("%v", applyErr)
		}
		return failed("apply: %v", applyErr)
	}
	return outcome{state: StateCommitted, summary: summary}
}

// plan builds the three-way plan of every tracked role.
func (s *Service) plan(ctx context.Context, tv *theirsVersion, base baseVersion) (*plan, error) {
	p := &plan{theirs: map[string]*opened{}, base: map[string]*opened{}}
	for _, role := range TrackedRoles {
		tRef := tv.refs[role]
		sides := RoleSides{Role: role, Base: map[string]string{}, Theirs: map[string]string{}}
		var bRef *roleRef
		switch {
		case !base.known:
			sides.BaseState = BaseMissing
		default:
			bRef = base.refs[role]
			switch {
			case bRef == nil && tRef == nil:
				continue // absent at base and now: the upstream did not change it
			case bRef == nil:
				sides.BaseState = BaseKnown // the role had nothing at base
			case tRef != nil && tRef.DataHash == bRef.DataHash:
				continue // the upstream did not change the role
			case bRef.Key == nil && tRef == nil && !base.fromMint:
				sides.BaseState = BaseRemovedRole
			case bRef.Key == nil:
				sides.BaseState = BaseMissing
				p.notes = append(p.notes, fmt.Sprintf("%s has no base (its key is not available), so every %s unit that differs is for the agent.", role, role))
			default:
				o, err := s.open(ctx, bRef)
				if err != nil {
					sides.BaseState = BaseMissing
					p.notes = append(p.notes, fmt.Sprintf("%s has no base (%v), so every %s unit that differs is for the agent.", role, err, role))
					break
				}
				sides.Base, p.base[role] = o.units, o
			}
		}
		if sides.BaseState == BaseRemovedRole {
			p.notes = append(p.notes, fmt.Sprintf("The upstream no longer has %s; nothing of it is changed unless the agent decides so.", role))
		}
		if tRef != nil {
			o, err := s.open(ctx, tRef)
			if err != nil {
				return nil, fmt.Errorf("source %s: %w", role, err)
			}
			sides.Theirs, p.theirs[role] = o.units, o
		}
		ours, held, err := s.oursUnits(ctx, role)
		if errors.Is(err, errTooLargeRole) {
			p.held = append(p.held, unitName(role, ""))
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read the clone's %s: %w", role, err)
		}
		sides.Ours = ours
		var heldPaths []string
		for path := range held {
			if sides.Theirs[path] != sides.Base[path] || sides.BaseState != BaseKnown {
				heldPaths = append(heldPaths, unitName(role, path))
			}
			delete(sides.Base, path)
			delete(sides.Theirs, path)
		}
		sort.Strings(heldPaths)
		p.held = append(p.held, heldPaths...)
		p.units = append(p.units, PlanRole(sides)...)
	}
	return p, nil
}

// stage writes the pending area (each unit's base, theirs and ours copies,
// root-owned and read-only to the agent), the result tree (agent-owned,
// filled with what code decided) and CHANGES.md.
func (s *Service) stage(ctx context.Context, id, sourceID string, l layout, p *plan, note string) error {
	if err := privsep.MkdirAll(l.pending, 0o755); err != nil {
		return err
	}
	// The agent traverses PendingRoot to reach the area, whatever the umask
	// made it.
	if err := privsep.Chmod(PendingRoot, 0o755); err != nil {
		return err
	}
	if err := privsep.MkdirAll(l.resultRoot(), 0o755); err != nil {
		return err
	}
	for _, u := range p.units {
		var theirs, ours []byte
		var err error
		if u.Base != "" && p.base[u.Role] != nil {
			b, err := s.unitContent(ctx, p.base[u.Role], u.Path)
			if err != nil {
				return fmt.Errorf("base: %w", err)
			}
			if err := writeUnit(l.side(sideBase, u.Role, u.Path), u.Path, b); err != nil {
				return err
			}
		}
		if u.Theirs != "" {
			if theirs, err = s.unitContent(ctx, p.theirs[u.Role], u.Path); err != nil {
				return fmt.Errorf("theirs: %w", err)
			}
			if err := writeUnit(l.side(sideTheirs, u.Role, u.Path), u.Path, theirs); err != nil {
				return err
			}
		}
		if u.Ours != "" {
			if ours, err = s.oursContent(ctx, u.Role, u.Path); err != nil {
				return fmt.Errorf("ours: %w", err)
			}
			if manifest.HashHex(ours) != u.Ours {
				return errChanged
			}
			if err := writeUnit(l.side(sideOurs, u.Role, u.Path), u.Path, ours); err != nil {
				return err
			}
		}
		prefill, present := ours, u.Ours != ""
		if u.Case == CaseTake {
			prefill, present = theirs, u.Theirs != ""
		}
		if present {
			if err := writeUnit(l.result(u.Role, u.Path), u.Path, prefill); err != nil {
				return err
			}
		}
	}
	if err := sealTree(l.pending); err != nil {
		return err
	}
	return privsep.WriteFile(l.changes(), []byte(changesDoc(id, sourceID, l, p.units, note, p.held)), 0o644)
}

// wait reads the task until it ends: done (ok, with its report), or failed
// or archived. A task waiting for the owner (needs-input) or resting is
// waited for.
func (s *Service) wait(ctx context.Context, taskID string) (outcome, bool) {
	var lastErr string
	var failingSince time.Time
	for {
		st, err := s.deps.Tasks.Task(ctx, taskID)
		if err != nil {
			if failingSince.IsZero() {
				failingSince = now()
			}
			if msg := err.Error(); msg != lastErr {
				lastErr = msg
				logger.Logf("merge: read task %s: %v", taskID, err)
			}
			if now().Sub(failingSince) >= pollGiveUp {
				return failed("the merge task could not be read for %s: %v", pollGiveUp, err), false
			}
		} else {
			failingSince, lastErr = time.Time{}, ""
			switch st.State {
			case "done":
				return outcome{summary: st.Summary}, true
			case "failed":
				reason := st.Reason
				if reason == "" {
					reason = "error"
				}
				return failed("the merge task failed (%s)", reason), false
			case "archived":
				return failed("the merge task was archived before it finished"), false
			}
		}
		select {
		case <-ctx.Done():
			return failed("%v", ctx.Err()), false
		case <-time.After(pollEvery):
		}
	}
}

// liveWrite is one unit the apply step writes, with what it replaces.
type liveWrite struct {
	u           Unit
	content     []byte
	present     bool
	prev        []byte
	prevPresent bool
}

// apply writes the result units that differ from the clone's into its live
// role directories and commits them with the new upstream record in one
// update. Called inside Exclusive. A unit that changed since the plan
// refuses the whole merge before anything is written; a commit that fails
// (after its retries) puts the written units back, unless the chain shows
// the new record landed (recordOnChain).
func (s *Service) apply(ctx context.Context, l layout, p *plan, record *uploader.UpstreamCommit) error {
	current := map[string]map[string]string{}
	for _, u := range p.units {
		if _, ok := current[u.Role]; ok {
			continue
		}
		units, _, err := s.oursUnits(ctx, u.Role)
		if err != nil {
			if errors.Is(err, errTooLargeRole) {
				return errChanged
			}
			return fmt.Errorf("read the clone's %s: %w", u.Role, err)
		}
		current[u.Role] = units
	}
	for _, u := range p.units {
		if current[u.Role][u.Path] != u.Ours {
			return errChanged
		}
	}

	var writes []*liveWrite
	for _, u := range p.units {
		content, present, err := readUnit(l.result(u.Role, u.Path), u.Role, u.Path)
		if err != nil {
			return fmt.Errorf("result %s: %w", unitRel(u.Role, u.Path), err)
		}
		got := ""
		if present {
			got = manifest.HashHex(content)
		}
		if got == u.Ours {
			continue
		}
		writes = append(writes, &liveWrite{u: u, content: content, present: present})
	}

	var done []*liveWrite
	rollback := func() {
		for i := len(done) - 1; i >= 0; i-- {
			w := done[i]
			if err := s.writeLive(ctx, w.u, w.prev, w.prevPresent); err != nil {
				logger.Logf("merge: put back %s: %v", unitRel(w.u.Role, w.u.Path), err)
			}
		}
	}
	for _, w := range writes {
		if w.u.Ours != "" {
			prev, err := s.rawContent(ctx, w.u.Role, w.u.Path)
			if err != nil {
				rollback()
				return fmt.Errorf("read the clone's %s: %w", unitRel(w.u.Role, w.u.Path), err)
			}
			w.prev, w.prevPresent = prev, true
		}
		if err := s.writeLive(ctx, w.u, w.content, w.present); err != nil {
			rollback()
			return fmt.Errorf("write %s: %w", unitRel(w.u.Role, w.u.Path), err)
		}
		done = append(done, w)
	}
	logger.Logf("merge %s: %d unit(s) written; committing", s.mergeID(), len(done))

	// A commit error can come after the transaction was sent ("wait mined"),
	// and the transaction may still land. So before each retry and before
	// putting the files back, the chain is asked: the clone's upstream entry
	// naming the new record means the commit landed, and nothing is retried
	// or put back. The files go back only when the chain shows the record
	// is not there; when the chain cannot be read, they stay.
	//
	// A seal wallet short of gas is not retried: every attempt uploads the
	// changed roles again (storage submits the wallet pays for) before the
	// update fails the same way. The owner tops the wallet up and runs the
	// merge again.
	var err error
	for i := 0; ; i++ {
		if err = s.deps.Commit(ctx, record); err == nil {
			return nil
		}
		logger.Logf("merge %s: commit: %v", s.mergeID(), err)
		short := s.walletShort(ctx, err)
		if short == "" && i < len(commitRetries) {
			time.Sleep(commitRetries[i])
		}
		landed, cerr := s.recordOnChain(ctx, record)
		switch {
		case cerr != nil:
			return fmt.Errorf("commit: %w; whether it landed could not be read (%v), so the merged files stay on disk", err, cerr)
		case landed:
			logger.Logf("merge %s: the commit landed after all (the clone's upstream entry names the new record)", s.mergeID())
			return nil
		case short != "":
			rollback()
			return fmt.Errorf("commit: %s; top it up and run merge again (the clone's files were put back)", short)
		case i >= len(commitRetries):
			rollback()
			return fmt.Errorf("commit: %w (the clone's files were put back)", err)
		}
		logger.Logf("merge %s: the new record is not on chain; trying the commit again", s.mergeID())
	}
}

// haveWant is the node's answer to a transaction the sender cannot pay for.
var haveWant = regexp.MustCompile(`insufficient funds for gas \* price \+ value: have (\d+) want (\d+)`)

// walletShort says, as the owner should read it, that the seal wallet cannot
// pay for the commit that failed with err; "" when it can or it cannot be
// told. The node's "have … want …" is taken for the update transaction
// only: the storage client's names the blob's storage fee, not the gas
// (commitretry.go, fundsShortfall).
func (s *Service) walletShort(ctx context.Context, err error) string {
	msg := err.Error()
	if m := haveWant.FindStringSubmatch(msg); m != nil && strings.Contains(msg, "chain.Update") {
		have, _ := new(big.Int).SetString(m[1], 10)
		want, _ := new(big.Int).SetString(m[2], 10)
		return fmt.Sprintf("the agent's wallet has %s OG, about %s OG is needed for the commit transaction", uploader.FormatOG(have), uploader.FormatOG(want))
	}
	if s.deps.Funds != nil {
		fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		f, ferr := s.deps.Funds(fctx, err)
		cancel()
		if ferr == nil && f.Short() {
			return fmt.Sprintf("the agent's wallet %s has %s OG, about %s OG is needed for its next transaction", f.Address.Hex(), uploader.FormatOG(f.Balance), uploader.FormatOG(f.Need))
		}
	}
	if strings.Contains(msg, "insufficient funds") {
		return fmt.Sprintf("the agent's wallet cannot pay for the commit (%v)", err)
	}
	return ""
}

// recordOnChain reports whether the clone's upstream entry on chain names
// record: its dataDescription's upstream source and digest
// (uploader.UpstreamCommit). Every merge commits a record of a version the
// clone did not have (an equal digest ends the merge as nothing-new), so a
// match is this merge's commit.
func (s *Service) recordOnChain(ctx context.Context, record *uploader.UpstreamCommit) (bool, error) {
	entries, err := s.deps.Chain.IntelligentDatasOf(ctx, s.deps.CloneID)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		var d struct {
			Role     string `json:"role"`
			Upstream *struct {
				Source string `json:"source"`
				Digest string `json:"digest"`
			} `json:"upstream"`
		}
		if json.Unmarshal([]byte(e.DataDescription), &d) != nil || d.Role != uploader.UpstreamRole || d.Upstream == nil {
			continue
		}
		if d.Upstream.Source == record.Source && strings.EqualFold(d.Upstream.Digest, record.Digest) {
			return true, nil
		}
	}
	return false, nil
}

// rawContent reads one of the clone's units as it is on disk, unscrubbed.
func (s *Service) rawContent(ctx context.Context, role, path string) ([]byte, error) {
	if path == "" {
		return s.deps.Files.EvolutionFor(ctx, role)
	}
	return s.deps.Files.LoadEntry(ctx, role, path)
}

// writeLive writes one unit into the clone's live role directory through
// the adapter, or removes it.
func (s *Service) writeLive(ctx context.Context, u Unit, content []byte, present bool) error {
	f := s.deps.Files
	switch {
	case !present || (u.Path == "" && len(content) == 0):
		return f.RemoveEntry(ctx, u.Role, u.Path)
	case u.Path == "":
		return f.Restore(ctx, u.Role, content)
	default:
		return f.RestoreEntry(ctx, u.Role, u.Path, content)
	}
}

func isTooLarge(err error) bool { return errors.Is(err, privsep.ErrTooLarge) }
